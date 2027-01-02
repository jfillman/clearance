package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/argosrc"
)

// toolSteps is every way the plugin starts helm and kustomize.
var toolSteps = [][]string{
	{"helm", "template", "x", "."},
	{"helm", "dependency", "build", "--skip-refresh"},
	{"helm", "package", "lib", "--destination", "charts"},
	{"helm", "pull", "--repo", "https://charts.example.test", "app"},
	{"kustomize", "build", "."},
	{"kustomize", "edit", "set", "namespace", "--", "x"},
}

func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func writeTool(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// imageTools puts a helm and a kustomize first on PATH, standing for the image's own, that leave a trace when they are
// started. It returns their directory and the check that neither was.
func imageTools(t *testing.T) (dir string, untouched func(what string)) {
	t.Helper()
	dir = realTemp(t)
	trace := filepath.Join(realTemp(t), "trace")
	for _, n := range []string{"helm", "kustomize"} {
		writeTool(t, dir, n, `echo "$0 $*" >> '`+trace+`'; echo "image $0"`)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir, func(what string) {
		t.Helper()
		if b, err := os.ReadFile(trace); err == nil {
			t.Fatalf("%s: the image's own tool was started: %s", what, b)
		}
	}
}

func useToolsDir(t *testing.T, dir string) {
	t.Helper()
	SetToolsDir(dir)
	t.Cleanup(func() { SetToolsDir("") })
}

// Each step by itself starts the program of the directory, with and without the filesystem sandbox, and never the image's.
func TestEveryStepStartsTheProgramOfTheToolsDirectory(t *testing.T) {
	withNetns(t, NetnsOff)
	for _, mode := range []string{NetnsOff, NetnsTry} {
		for _, step := range toolSteps {
			t.Run(mode+"/"+strings.Join(step[:2], " "), func(t *testing.T) {
				withFS(t, mode, "")
				_, untouched := imageTools(t)
				dir := realTemp(t)
				writeTool(t, dir, "helm", `echo "$0 $1"`)
				writeTool(t, dir, "kustomize", `echo "$0 $1"`)
				useToolsDir(t, dir)
				ctx, b := budgetCtx(t, DefaultLimits())
				out, err := OSRun(ctx, b.src, nil, step[0], step[1:]...)
				if want := filepath.Join(dir, step[0]) + " " + step[1] + "\n"; err != nil || string(out) != want {
					t.Fatalf("started %q (%v), want %q", out, err, want)
				}
				untouched(step[0])
			})
		}
	}
}

// The control for the test above, and the rule for unset: the tools are the ones on PATH. git always is.
func TestWithoutTheSettingTheToolsComeFromPath(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsOff, "")
	image, _ := imageTools(t)
	for _, step := range toolSteps {
		out, err := OSRun(context.Background(), t.TempDir(), nil, step[0], step[1:]...)
		if err != nil || string(out) != "image "+filepath.Join(image, step[0])+"\n" {
			t.Fatalf("%v: %q %v", step, out, err)
		}
	}
	writeTool(t, image, "git", `echo "image $0"`)
	dir := realTemp(t)
	writeTool(t, dir, "git", `echo "wrong $0"`)
	useToolsDir(t, dir)
	if out, err := OSRun(context.Background(), t.TempDir(), nil, "git", "--version"); err != nil || string(out) != "image "+filepath.Join(image, "git")+"\n" {
		t.Fatalf("git: %q %v", out, err)
	}
}

// otherArch is an executable no kernel here starts: an ELF header for a machine that does not exist.
func otherArch(t *testing.T, p string) {
	t.Helper()
	h := make([]byte, 64)
	copy(h, "\x7fELF\x02\x01\x01")
	h[16], h[18], h[19], h[20] = 2, 0xfe, 0xfe, 1
	if err := os.WriteFile(p, h, 0o755); err != nil {
		t.Fatal(err)
	}
}

// Whatever is wrong with the directory, no step takes the image's own tool: each ends with CMP-FAULT-TOOL, and the
// message names the file.
func TestABrokenToolsDirectoryNeverFallsBackToTheImagesTools(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsOff, "")
	image, untouched := imageTools(t)
	each := func(f func(dir, name string)) func(*testing.T) string {
		return func(t *testing.T) string {
			d := realTemp(t)
			f(d, "helm")
			f(d, "kustomize")
			return d
		}
	}
	for name, c := range map[string]struct {
		dir  func(*testing.T) string
		says string
	}{
		"missing":      {func(t *testing.T) string { return filepath.Join(realTemp(t), "none") }, "no such file"},
		"empty":        {func(t *testing.T) string { return realTemp(t) }, "no such file"},
		"not absolute": {func(*testing.T) string { return "tools" }, "not an absolute path"},
		"a file in its place": {func(t *testing.T) string {
			p := filepath.Join(realTemp(t), "tools")
			writeFile(t, p, "x")
			return p
		}, "not a directory"},
		"another architecture": {each(func(d, n string) { otherArch(t, filepath.Join(d, n)) }), "exec format error"},
		"not executable": {each(func(d, n string) {
			writeTool(t, d, n, "echo wrong")
			os.Chmod(filepath.Join(d, n), 0o644)
		}), "permission denied"},
		"a link to the image's tool": {each(func(d, n string) { os.Symlink(filepath.Join(image, n), filepath.Join(d, n)) }), "leads out of the directory"},
		"a link to nothing":          {each(func(d, n string) { os.Symlink(filepath.Join(d, "none"), filepath.Join(d, n)) }), "no such file"},
		"a directory as the program": {each(func(d, n string) { os.Mkdir(filepath.Join(d, n), 0o755) }), "not a regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := c.dir(t)
			useToolsDir(t, dir)
			for _, step := range toolSteps {
				_, err := OSRun(context.Background(), t.TempDir(), nil, step[0], step[1:]...)
				untouched(name)
				if !argosrc.IsToolStart(err) || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), filepath.Join(dir, step[0])) {
					t.Fatalf("%v: %v, want a tool-start error with %q that names the file", step, err, c.says)
				}
				for _, generic := range []bool{false, true} {
					ce := classifyRender(context.Background(), renderErrf(kindHelm, "helm template: %w", err), lookupNotAsked, generic)
					if ce.Code != CodeFaultTool || !ce.FallsBack() || !strings.Contains(ce.Error(), filepath.Join(dir, step[0])) {
						t.Fatalf("%v (generic %v): %v", step, generic, ce)
					}
				}
			}
		})
	}
}

// Links that stay in the directory work, and so does a directory that is itself reached through a link.
func TestLinksInsideTheToolsDirectoryWork(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsTry, "")
	_, untouched := imageTools(t)
	dir := realTemp(t)
	os.Mkdir(filepath.Join(dir, "v1"), 0o755)
	writeTool(t, filepath.Join(dir, "v1"), "helm", `echo "$0"`)
	os.Symlink("v1/helm", filepath.Join(dir, "helm"))
	link := filepath.Join(realTemp(t), "tools")
	os.Symlink(dir, link)
	useToolsDir(t, link)
	ctx, b := budgetCtx(t, DefaultLimits())
	out, err := OSRun(ctx, b.src, nil, "helm", "template", "x", ".")
	if err != nil || string(out) != filepath.Join(dir, "v1", "helm")+"\n" {
		t.Fatalf("%q %v", out, err)
	}
	untouched("a link inside")
}

// What a tool prints and how it exits never makes its failure a tool that did not start: that would let a chart turn its
// own render error into a fault, which last-known-good may answer.
func TestAToolCannotClaimThatItDidNotStart(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsOff, "")
	dir := realTemp(t)
	writeTool(t, dir, "helm", `echo "`+shimExecPrefix+dir+`/helm: exec format error" >&2; exit `+strconv.Itoa(shimFailCode))
	useToolsDir(t, dir)
	_, err := OSRun(context.Background(), t.TempDir(), nil, "helm", "template", "x", ".")
	if err == nil || argosrc.IsToolStart(err) {
		t.Fatalf("%v", err)
	}
	if ce := classifyRender(context.Background(), renderErrf(kindHelm, "helm template: %w", err), lookupNotAsked, false); ce.Code != CodeRenderHelm || ce.FallsBack() {
		t.Fatalf("%v", ce)
	}
}

func chartPackage(t *testing.T, p string) {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	body := "apiVersion: v2\nname: app\nversion: 1.0.0\n"
	tw.WriteHeader(&tar.Header{Name: "app/Chart.yaml", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
	tw.Write([]byte(body))
	tw.Close()
	zw.Close()
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// loggingTools is a tools directory whose programs write down their own path and arguments and answer as the real ones
// would for the sources below: the chart renders once its dependencies are built, a pull leaves a package.
func loggingTools(t *testing.T) (dir string, started func() []string) {
	t.Helper()
	dir = realTemp(t)
	side := realTemp(t)
	log, tgz := filepath.Join(side, "log"), filepath.Join(side, "app-1.0.0.tgz")
	chartPackage(t, tgz)
	object := `printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: %s}\n' `
	writeTool(t, dir, "helm", `echo "$0 $1 $2" >> '`+log+`'
case "$1" in
version) echo v3.19.4 ;;
pull) cp '`+tgz+`' "$3" ;;
dependency) mkdir -p charts && touch charts/built ;;
template) if [ -f needs-build ] && [ ! -f charts/built ]; then
  echo "Error: found in Chart.yaml, but missing in charts/ directory: lib" >&2; exit 1; fi
  `+object+`helm-"$(basename "$PWD")" ;;
esac`)
	writeTool(t, dir, "kustomize", `echo "$0 $1 $2" >> '`+log+`'
case "$1" in version) echo v5.8.3 ;; build) `+object+`kustomized ;; esac`)
	return dir, func() []string {
		b, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
}

// The renderer's own calls, not only the runner: one Application whose sources need every step.
func TestARenderUsesTheToolsDirectoryForEveryStep(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsOff, "")
	_, untouched := imageTools(t)
	dir, started := loggingTools(t)
	useToolsDir(t, dir)
	src := realTemp(t)
	writeFile(t, filepath.Join(src, "chart", "Chart.yaml"), "apiVersion: v2\nname: c\nversion: 1.0.0\ndependencies:\n- {name: lib, version: 1.0.0, repository: \"file://../lib\"}\n")
	writeFile(t, filepath.Join(src, "chart", "needs-build"), "")
	writeFile(t, filepath.Join(src, "lib", "Chart.yaml"), "apiVersion: v2\nname: lib\nversion: 1.0.0\n")
	writeFile(t, filepath.Join(src, "kust", "kustomization.yaml"), "resources: []\n")
	cfg := gateAPIConfig()
	cfg.SourceRepo, cfg.SourceRev, cfg.SourcePath, cfg.Revision = gitopsURL, "main", "", shaGitops
	srcs, _ := json.Marshal([]map[string]any{
		{"repoURL": gitopsURL, "path": "chart", "targetRevision": "main"},
		{"repoURL": gitopsURL, "path": "kust", "targetRevision": "main", "kustomize": map[string]any{"namePrefix": "p-"}},
		{"repoURL": "https://charts.example.test", "chart": "app", "targetRevision": "1.0.0"},
	})
	cfg.Sources = string(srcs)
	if _, err := RenderSources(context.Background(), OSRun, cfg, src); err != nil {
		t.Fatal(err)
	}
	untouched("a render")
	got := started()
	for _, want := range []string{"helm template", "helm package", "helm dependency build", "helm pull", "kustomize edit set", "kustomize build"} {
		if !slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, filepath.Join(dir, want)) }) {
			t.Errorf("%s was not started from the directory; started:\n%s", want, strings.Join(got, "\n"))
		}
	}
}

func TestParityUsesTheToolsDirectory(t *testing.T) {
	withNetns(t, NetnsOff)
	t.Cleanup(func() { SetFSSandbox("", "") })
	_, untouched := imageTools(t)
	dir, started := loggingTools(t)
	useToolsDir(t, "")
	work := t.TempDir()
	apps := filepath.Join(work, "apps.json")
	writeFile(t, apps, `{"metadata":{"name":"a"},"spec":{"destination":{"namespace":"n"},"source":{"repoURL":"https://charts.example.test","chart":"app","targetRevision":"1.0.0"}}}`)
	writeFile(t, filepath.Join(work, "argo", "a.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: helm-app}\n")
	args := []string{"--apps", apps, "--argo-dir", filepath.Join(work, "argo")}
	var out, errb bytes.Buffer
	t.Setenv(ToolsDirEnv, dir)
	if code := parityMain(args, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	untouched("parity")
	if !strings.Contains(out.String(), "tools: helm v3.19.4; kustomize v5.8.3; git ") || !strings.Contains(out.String(), "identical 1") {
		t.Fatalf("%s", out.String())
	}
	for _, want := range []string{"helm version", "kustomize version", "helm pull", "helm template"} {
		if !slices.ContainsFunc(started(), func(l string) bool { return strings.HasPrefix(l, filepath.Join(dir, want)) }) {
			t.Errorf("%s was not started from the directory: %v", want, started())
		}
	}
	// an empty directory: an error for the Application, never the image's tools; a relative one: refused at once
	t.Setenv(ToolsDirEnv, t.TempDir())
	if code := parityMain(args, &out, &errb); code != 1 {
		t.Fatalf("an empty directory: exit %d", code)
	}
	t.Setenv(ToolsDirEnv, "tools")
	if code := parityMain(args, &out, &errb); code != 2 || !strings.Contains(errb.String(), ToolsDirEnv) {
		t.Fatalf("a relative directory: exit %d\n%s", code, errb.String())
	}
	untouched("parity with a bad directory")
}

// -- the setting ---------------------------------------------------------------------------------------------------

// Only the sidecar sets the directory. What an Application can put in the plugin's environment carries Argo CD's prefixes.
func TestAnApplicationCannotSetTheToolsDirectory(t *testing.T) {
	for _, own := range []string{"", "/opt/argocd-tools"} {
		base := baseEnv()
		if own != "" {
			base[ToolsDirEnv] = own
		}
		want, err := ParseConfig(getter(base))
		if err != nil || want.ToolsDir != own {
			t.Fatalf("%q %v", want.ToolsDir, err)
		}
		for _, k := range []string{"ARGOCD_ENV_" + ToolsDirEnv, "PARAM_" + ToolsDirEnv, "PARAM_TOOLSDIR", "PARAM_TOOLS_DIR", "ARGOCD_ENV_TOOLS_DIR", "ARGOCD_APP_PARAMETERS"} {
			base[k] = "/tenant"
		}
		if got, err := ParseConfig(getter(base)); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("tenant input changed the settings (%v): tools directory %q, want %q", err, got.ToolsDir, own)
		}
	}
}

// The same through the plugin itself, as Argo CD runs it: the tenant's variables point at a directory of tools that leave a
// trace, the sidecar's at one that is empty.
func TestThePluginIgnoresATenantsToolsDirectory(t *testing.T) {
	tenant, untouched := imageTools(t)
	run := func(set map[string]string) string {
		c := exec.Command(os.Args[0], "-test.run=^$")
		c.Dir = t.TempDir()
		c.Env = []string{"CMP_TEST_MAIN=1", "PATH=" + os.Getenv("PATH"), "HOME=" + c.Dir}
		m := baseEnv()
		m["CLEARANCE_URL"], m["CLEARANCE_CMP_CACHE_DIR"] = "http://127.0.0.1:1", t.TempDir()
		m[NetnsEnv], m[FSSandboxEnv] = "off", "off"
		m["ARGOCD_ENV_"+ToolsDirEnv], m["PARAM_"+ToolsDirEnv] = tenant, tenant
		delete(m, "PARAM_CHARTREPO")
		delete(m, "PARAM_CHARTREVISION")
		for k, v := range set {
			m[k] = v
		}
		for k, v := range m {
			c.Env = append(c.Env, k+"="+v)
		}
		out, err := c.CombinedOutput()
		if err == nil {
			t.Fatalf("the run passed:\n%s", out)
		}
		return string(out)
	}
	empty := t.TempDir()
	if out := run(map[string]string{ToolsDirEnv: empty}); !strings.HasPrefix(out, "clearance-cmp: "+CodeFaultTool) || !strings.Contains(out, filepath.Join(empty, "helm")) {
		t.Fatalf("%s", out)
	}
	for _, bad := range []string{"tools", " "} {
		if out := run(map[string]string{ToolsDirEnv: bad}); !strings.HasPrefix(out, "clearance-cmp: "+CodeFaultConfig) || !strings.Contains(out, ToolsDirEnv) {
			t.Fatalf("%q: %s", bad, out)
		}
	}
	untouched("the plugin")
}

func TestAToolsDirectoryThatHoldsTheTokenIsRefused(t *testing.T) {
	for _, mode := range []string{"try", "off"} {
		dir := t.TempDir()
		m := baseEnv()
		m[FSSandboxEnv] = mode
		m["CLEARANCE_TOKEN_FILE"] = filepath.Join(dir, "sub", "token")
		for d, bad := range map[string]bool{dir: true, filepath.Join(dir, "sub"): true, "/": true, filepath.Join(dir, "tools"): false} {
			m[ToolsDirEnv] = d
			_, err := ParseConfig(getter(m))
			if (err != nil) != bad {
				t.Fatalf("%s (sandbox %s): %v", d, mode, err)
			}
			if bad {
				if ce := classifyConfig(err); ce.Code != CodeFaultConfig || !strings.Contains(ce.Error(), ToolsDirEnv) {
					t.Fatalf("%v", ce)
				}
			}
		}
	}
}

// -- the caches ----------------------------------------------------------------------------------------------------

func toolsFixture(t *testing.T) string {
	t.Helper()
	dir := realTemp(t)
	writeTool(t, dir, "helm", "echo helm")
	writeTool(t, dir, "kustomize", "echo kustomize")
	writeFile(t, filepath.Join(dir, ToolsVersionFile), "v3.5.12\n")
	return dir
}

// A cached render is served while the version file and both programs stay as they are, and never after one of them changed.
func TestAChangeInTheToolsDirectoryMissesThePreRenderCache(t *testing.T) {
	touch := func(name string) func(*testing.T, *env) {
		return func(t *testing.T, e *env) {
			at := time.Now().Add(time.Hour)
			if err := os.Chtimes(filepath.Join(e.cfg.ToolsDir, name), at, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	grow := func(name string) func(*testing.T, *env) { // the size alone
		return func(t *testing.T, e *env) {
			p := filepath.Join(e.cfg.ToolsDir, name)
			st, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			writeTool(t, e.cfg.ToolsDir, name, "echo another program")
			os.Chtimes(p, st.ModTime(), st.ModTime())
		}
	}
	version := func(text string) func(*testing.T, *env) {
		return func(t *testing.T, e *env) {
			if err := os.WriteFile(filepath.Join(e.cfg.ToolsDir, ToolsVersionFile), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		change func(*testing.T, *env)
		helms  int
	}{
		"nothing":                      {func(*testing.T, *env) {}, 1},
		"the version file":             {version("v3.5.13\n"), 2},
		"the version file, removed":    {func(_ *testing.T, e *env) { os.Remove(filepath.Join(e.cfg.ToolsDir, ToolsVersionFile)) }, 2},
		"the version file, too long":   {version(strings.Repeat("v", toolsVersionMax+1)), 2},
		"helm's time":                  {touch("helm"), 2},
		"helm's size":                  {grow("helm"), 2},
		"kustomize's time":             {touch("kustomize"), 2},
		"kustomize's size":             {grow("kustomize"), 2},
		"helm, removed":                {func(_ *testing.T, e *env) { os.Remove(filepath.Join(e.cfg.ToolsDir, "helm")) }, 2},
		"the setting, removed":         {func(_ *testing.T, e *env) { e.cfg.ToolsDir = "" }, 2},
		"the setting, another content": {func(t *testing.T, e *env) { e.cfg.ToolsDir = toolsFixture(t) }, 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := cachedEnv(t)
			e.cfg.ToolsDir = toolsFixture(t)
			e.gen(t)
			c.change(t, e)
			e.gen(t)
			if n := e.exec.count("helm", ""); n != c.helms {
				t.Fatalf("%d renders, want %d", n, c.helms)
			}
		})
	}
	t.Run("no version file is a key of its own", func(t *testing.T) {
		e := cachedEnv(t)
		e.cfg.ToolsDir = toolsFixture(t)
		os.Remove(filepath.Join(e.cfg.ToolsDir, ToolsVersionFile))
		e.gen(t)
		e.gen(t)
		if n := e.exec.count("helm", ""); n != 1 {
			t.Fatalf("%d renders, want a hit without a version file", n)
		}
	})
}

// A tools directory that broke is a fault: with last-known-good on, the render last cleared is served, whatever the
// directory was then; with none, or with last-known-good off, the render fails. The image's helm is started in no case.
func TestLastKnownGoodAnswersABrokenToolsDirectory(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsOff, "")
	_, untouched := imageTools(t)
	for name, breakIt := range map[string]func(dir string){
		"empty":                func(d string) { os.Remove(filepath.Join(d, "helm")) },
		"another architecture": func(d string) { otherArch(t, filepath.Join(d, "helm")) },
		"not executable":       func(d string) { os.Chmod(filepath.Join(d, "helm"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			e := lkgEnv(t)
			e.cfg.ToolsDir = toolsFixture(t)
			useToolsDir(t, e.cfg.ToolsDir)
			first := e.gen(t)
			fake := e.d.Exec
			e.d.Exec = func(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
				if name == "helm" {
					return OSExec(ctx, dir, name, args...)
				}
				return fake(ctx, dir, name, args...)
			}
			breakIt(e.cfg.ToolsDir)
			out, err := e.run(t)
			if err != nil || out != first || !strings.Contains(e.err.String(), "LAST-KNOWN-GOOD served") || !strings.Contains(e.err.String(), CodeFaultTool) {
				t.Fatalf("%v\n%s", err, e.err.String())
			}
			e.cfg.LKG = false
			_, err = e.run(t)
			wantCode(t, err, CodeFaultTool)
			e.cfg.LKG, e.cfg.Env = true, "never-cleared"
			_, err = e.run(t)
			if ce := wantCode(t, err, CodeFaultTool); !strings.Contains(ce.Error(), filepath.Join(e.cfg.ToolsDir, "helm")) {
				t.Fatalf("the file is not named: %v", ce)
			}
			untouched(name)
		})
	}
}

func TestReadToolsVersionStaysInTheDirectory(t *testing.T) {
	dir := toolsFixture(t)
	out := filepath.Join(t.TempDir(), "secret")
	writeFile(t, out, "3.5.13 secret")
	os.Remove(filepath.Join(dir, ToolsVersionFile))
	os.Symlink(out, filepath.Join(dir, ToolsVersionFile))
	if b, err := readToolsVersion(dir); err == nil || errors.Is(err, os.ErrNotExist) || len(b) != 0 {
		t.Fatalf("%q %v", b, err)
	}
	if _, ok := toolsKey(dir); ok {
		t.Fatal("a key without the version file's text")
	}
}
