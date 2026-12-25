package main

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"testing"
)

func put(t *testing.T, file, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tree is a Go installation, the main module and one dependency, with the packages `go list` would name.
func tree(t *testing.T) (root, goroot, dep string, pkgs []Package) {
	t.Helper()
	d := t.TempDir()
	root, goroot, dep = filepath.Join(d, "src"), filepath.Join(d, "go"), filepath.Join(d, "mod", "example.com", "dep@v1.2.0")
	put(t, filepath.Join(root, "LICENSE"), "ours")
	put(t, filepath.Join(root, "NOTICE"), "our notice")
	put(t, filepath.Join(root, "internal", "copied", "LICENSE"), "copied code")
	put(t, filepath.Join(root, "internal", "notlinked", "LICENSE"), "not in the program")
	put(t, filepath.Join(goroot, "LICENSE"), "go")
	put(t, filepath.Join(goroot, "src", "fmt", "print.go"), "package fmt")
	put(t, filepath.Join(dep, "LICENSE.txt"), "dep")
	put(t, filepath.Join(dep, "NOTICE"), "dep notice")
	put(t, filepath.Join(dep, "license_test.go"), "package dep")
	put(t, filepath.Join(dep, "internal", "flight", "LICENSE"), "code dep copied")
	put(t, filepath.Join(dep, "internal", "flight", "x", "x.go"), "package x")
	put(t, filepath.Join(dep, "unused", "LICENSE"), "a package the program does not have")
	main := &Module{Path: "example.com/main", Dir: root, Main: true}
	m := &Module{Path: "example.com/dep", Version: "v1.2.0", Dir: dep}
	return root, goroot, dep, []Package{
		{ImportPath: "unsafe", Standard: true, Dir: filepath.Join(goroot, "src")},
		{ImportPath: "fmt", Standard: true, Dir: filepath.Join(goroot, "src", "fmt")},
		{ImportPath: "example.com/main", Dir: root, Module: main},
		{ImportPath: "example.com/main/internal/copied", Dir: filepath.Join(root, "internal", "copied"), Module: main},
		{ImportPath: "example.com/dep/internal/flight/x", Dir: filepath.Join(dep, "internal", "flight", "x"), Module: m},
	}
}

func names(files map[string]string) []string {
	var out []string
	for n := range files {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func TestCollectTakesTheTextsOfWhatIsLinked(t *testing.T) {
	_, goroot, _, pkgs := tree(t)
	files, err := Collect(pkgs, goroot, "go1.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"clearance/internal/copied/LICENSE",
		"go/go1.0/LICENSE",
		"modules/example.com/dep@v1.2.0/LICENSE.txt",
		"modules/example.com/dep@v1.2.0/NOTICE",
		"modules/example.com/dep@v1.2.0/internal/flight/LICENSE",
	}
	if got := names(files); !reflect.DeepEqual(got, want) {
		t.Errorf("files:\n got %v\nwant %v", got, want)
	}
}

func TestCollectRefusesAModuleWithoutALicence(t *testing.T) {
	_, goroot, dep, pkgs := tree(t)
	if err := os.Remove(filepath.Join(dep, "LICENSE.txt")); err != nil {
		t.Fatal(err)
	}
	// A NOTICE, a license_test.go and a licence further down do not stand for the module's own.
	if _, err := Collect(pkgs, goroot, "go1.0", nil); err == nil || !strings.Contains(err.Error(), "example.com/dep@v1.2.0") {
		t.Errorf("want an error that names the module, got %v", err)
	}
	if _, err := Collect(pkgs, goroot, "go1.0", map[string]string{"example.com/dep": "a reason"}); err != nil {
		t.Errorf("a module named in exceptions: %v", err)
	}
}

func TestCollectTakesALicencesDirectory(t *testing.T) {
	_, goroot, dep, pkgs := tree(t)
	if err := os.Remove(filepath.Join(dep, "LICENSE.txt")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dep, "LICENSES", "Apache-2.0.txt"), "apache")
	put(t, filepath.Join(dep, "LICENSES", "check.go"), "package check")
	files, err := Collect(pkgs, goroot, "go1.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	if files["modules/example.com/dep@v1.2.0/LICENSES/Apache-2.0.txt"] == "" || files["modules/example.com/dep@v1.2.0/LICENSES/check.go"] != "" {
		t.Errorf("files: %v", names(files))
	}
	all := map[string]string{}
	if err := textsUnder(dep, "modules/example.com/dep@v1.2.0", true, all); err != nil || all["modules/example.com/dep@v1.2.0/LICENSES/Apache-2.0.txt"] == "" {
		t.Errorf("a finished program's module: %v, %v", names(all), err)
	}
}

func TestCollectReadsAReplacedModule(t *testing.T) {
	_, goroot, dep, pkgs := tree(t)
	last := &pkgs[len(pkgs)-1]
	last.Module = &Module{Path: "example.com/old", Version: "v1.0.0", Replace: &Module{Path: "example.com/dep", Version: "v1.2.0", Dir: dep}}
	files, err := Collect(pkgs, goroot, "go1.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	if files["modules/example.com/dep@v1.2.0/LICENSE.txt"] == "" {
		t.Errorf("the replacement's text is missing: %v", names(files))
	}
}

func TestTwoRunsWriteTheSameReadableFiles(t *testing.T) {
	_, goroot, _, pkgs := tree(t)
	read := func() map[string]string {
		files, err := Collect(pkgs, goroot, "go1.0", nil)
		if err != nil {
			t.Fatal(err)
		}
		dst, out := filepath.Join(t.TempDir(), "licenses"), map[string]string{}
		if _, err := WriteFiles(dst, files); err != nil {
			t.Fatal(err)
		}
		if err := filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			st, err := d.Info()
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dst, p)
			if d.IsDir() {
				out[rel] = st.Mode().String()
				return nil
			}
			b, err := os.ReadFile(p)
			out[rel] = st.Mode().String() + " " + string(b)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, b := read(), read()
	if !reflect.DeepEqual(a, b) {
		t.Errorf("two runs differ:\n%v\n%v", a, b)
	}
	if got := a["LICENSE"]; got != "" {
		t.Errorf("Collect wrote Clearance's own licence: %q", got)
	}
	if got := a["go/go1.0/LICENSE"]; got != "-rw-r--r-- go" { // the source is 0600
		t.Errorf("go/go1.0/LICENSE: %q", got)
	}
}

func TestModulesOfAFinishedProgram(t *testing.T) {
	own, sib := want{"example.com/tool", "v5.0.0", "h1:own="}, want{"example.com/sib", "v0.2.0", "h1:sib="}
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "example.com/a", Version: "v1.0.0", Sum: "h1:a="},
		{Path: "example.com/b", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.1.0", Sum: "h1:fork="}},
		{Path: "example.com/sib", Version: "(devel)"},
		{Path: "example.com/tool", Version: "(devel)"},
	}}
	got, err := modulesOf(info, []want{own, sib})
	if err != nil {
		t.Fatal(err)
	}
	if w := []want{own, {"example.com/a", "v1.0.0", "h1:a="}, {"example.com/fork", "v1.1.0", "h1:fork="}, sib}; !reflect.DeepEqual(got, w) {
		t.Errorf("got %v, want %v", got, w)
	}
	for _, c := range []struct {
		what, err string
		info      debug.BuildInfo
		given     []want
	}{
		{"a module without a checksum that is not given", "example.com/sib@(devel)", *info, []want{own}},
		{"a given module the program does not have", "example.com/gone", *info, []want{own, sib, {"example.com/gone", "v1.0.0", "h1:x="}}},
		{"another program", "not example.com/tool", debug.BuildInfo{Main: debug.Module{Path: "example.com/other"}}, []want{own}},
		{"another version", "v4.9.0", debug.BuildInfo{Main: debug.Module{Path: "example.com/tool", Version: "v4.9.0"}}, []want{own}},
	} {
		if _, err := modulesOf(&c.info, c.given); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: want an error with %q, got %v", c.what, c.err, err)
		}
	}
}

func TestParseProgram(t *testing.T) {
	file, given, err := parseProgram("/bin/k=example.com/k/v5@v5.8.1=h1:a+/b=,example.com/api@v0.2.0=h1:c=")
	if w := []want{{"example.com/k/v5", "v5.8.1", "h1:a+/b="}, {"example.com/api", "v0.2.0", "h1:c="}}; err != nil || file != "/bin/k" || !reflect.DeepEqual(given, w) {
		t.Errorf("got %q %v %v", file, given, err)
	}
	for _, bad := range []string{"/bin/k", "/bin/k=example.com/k", "/bin/k=example.com/k@v1", "/bin/k=example.com/k@v1=abc", "=example.com/k@v1=h1:x"} {
		if _, _, err := parseProgram(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// The test binary is a Go program with this module's stdlib, so it stands for an image's program.
func TestCheckTree(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(d, "program"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	programs, bad, err := CheckTree(d)
	if err != nil || !reflect.DeepEqual(programs, []string{"/program"}) {
		t.Fatalf("programs %v, %v", programs, err)
	}
	if s := strings.Join(bad, "\n"); !strings.Contains(s, "no /licenses/LICENSE") || !strings.Contains(s, "no licence text for the standard library") {
		t.Errorf("an image without texts: %v", bad)
	}
	if _, bad, _ = CheckTree(t.TempDir()); !strings.Contains(strings.Join(bad, "\n"), "no Go program") {
		t.Errorf("an empty image: %v", bad)
	}
}

func TestHasModule(t *testing.T) {
	d := t.TempDir()
	put(t, filepath.Join(d, "modules", "example.com", "api@v0.2.0", "LICENSE"), "x")
	for _, c := range []struct {
		mod, version string
		want         bool
	}{{"example.com/api", "v0.2.0", true}, {"example.com/api", "v0.3.0", false}, {"example.com/api", "(devel)", true}, {"example.com/ap", "(devel)", false}} {
		if got := hasModule(d, c.mod, c.version); got != c.want {
			t.Errorf("%s@%s: %v", c.mod, c.version, got)
		}
	}
}

// releaseDockerfiles are the Dockerfiles the release builds, from its own workflow, so a new image cannot be left out.
func releaseDockerfiles(t *testing.T) (root string, files []string) {
	t.Helper()
	root = filepath.Join("..", "..")
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	files = []string{"Dockerfile"} // the core's own job builds the one at the root
	for _, m := range regexp.MustCompile(`- \{name: [a-z0-9-]+, dockerfile: ([^}\s]+)\}`).FindAllStringSubmatch(string(b), -1) {
		files = append(files, m[1])
	}
	if builds := strings.Count(string(b), "uses: docker/build-push-action@"); builds != 2 || len(files) < 13 {
		t.Fatalf("release.yaml has %d image builds and names %d Dockerfiles: this test knows 2 builds and at least 13 files", builds, len(files))
	}
	return root, files
}

// readInputs makes this process read what the result depends on. `go list` is a child, so go test's result cache would not
// know that an import changed, and could replay a pass: the module's go.mod and go.sum, and every Go file of its linked packages.
func readInputs(t *testing.T, dir string, pkgs []Package) {
	t.Helper()
	files := []string{filepath.Join(dir, "go.mod"), filepath.Join(dir, "go.sum")}
	for _, p := range pkgs {
		if p.Module != nil && p.Module.Main {
			entries, err := os.ReadDir(p.Dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".go") {
					files = append(files, filepath.Join(p.Dir, e.Name()))
				}
			}
		}
	}
	for _, f := range files {
		if _, err := os.ReadFile(f); err != nil {
			t.Fatal(err)
		}
	}
}

var textsRE = regexp.MustCompile(`-goarch \$TARGETARCH (.+)`)

// Every published image's texts can be collected, for both of its platforms: a changed import that links a module without a
// licence file fails here, in a required check, and not in the release's own build.
func TestEveryPublishedImagesTextsCanBeCollected(t *testing.T) {
	root, files := releaseDockerfiles(t)
	b, err := goOutput("env", "GOROOT")
	if err != nil {
		t.Fatal(err)
	}
	goroot := strings.TrimSpace(string(b))
	std := hasLicence(goroot) // Homebrew's Go keeps its LICENSE elsewhere; the image builds use the official one
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		m := textsRE.FindStringSubmatch(string(b))
		if m == nil {
			t.Errorf("%s: no tools/licenses run", f)
			continue
		}
		dir := root
		if _, err := os.Stat(filepath.Join(root, filepath.Dir(f), "go.mod")); err == nil {
			dir = filepath.Join(root, filepath.Dir(f)) // an image whose program is a module of its own
		}
		for _, arch := range []string{"amd64", "arm64"} {
			t.Run(f+"/"+arch, func(t *testing.T) {
				t.Parallel()
				pkgs, err := listPackages(dir, "linux", arch, strings.Fields(m[1]))
				if err != nil {
					t.Fatal(err)
				}
				readInputs(t, dir, pkgs)
				var kept []Package
				for _, p := range pkgs {
					if std || !p.Standard {
						kept = append(kept, p)
					}
				}
				files, err := Collect(kept, goroot, "go", exceptions)
				if err != nil {
					t.Fatal(err)
				}
				if os.Getenv("CI") != "" && !std {
					t.Error("the Go installation has no LICENSE: the standard library's text was not looked for")
				}
				t.Logf("%d files", len(files))
			})
		}
	}
}

// Every published image carries the texts and says its licence. tools/image-licenses.sh builds each of them and looks inside.
func TestEveryPublishedImageCarriesTheTexts(t *testing.T) {
	root, files := releaseDockerfiles(t)
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		last := s[strings.LastIndex(s, "\nFROM "):]
		if !regexp.MustCompile(`(?m)^COPY --from=build /out/licenses /licenses$`).MatchString(last) {
			t.Errorf("%s: the image does not copy /out/licenses to /licenses", f)
		}
		if !strings.Contains(last, `org.opencontainers.image.licenses="Apache-2.0"`) {
			t.Errorf("%s: the image's licence label is not Apache-2.0", f)
		}
		// The programs that are built are the programs whose texts are collected.
		built := regexp.MustCompile(`-o /out/[a-z0-9-]+ (\S+)`).FindAllStringSubmatch(s[:strings.LastIndex(s, "\nFROM ")], -1)
		texts := textsRE.FindStringSubmatch(s)
		if len(built) == 0 || texts == nil {
			t.Errorf("%s: no program, or no tools/licenses run", f)
			continue
		}
		for _, p := range built {
			if p[1] != "./tools/installtest" && !strings.Contains(" "+texts[1]+" ", " "+p[1]+" ") { // installtest is not published
				t.Errorf("%s: %s is built, but its texts are not collected (%s)", f, p[1], texts[1])
			}
		}
	}
}

// The pinned web UI release carries no texts of its libraries. The image says so until the pin moves to one that does:
// whoever moves it decides here whether WEB-UI.txt goes.
func TestTheWebUIsMissingTextsAreSaid(t *testing.T) {
	root := filepath.Join("..", "..")
	lock, err := os.ReadFile(filepath.Join(root, "web-ui.lock"))
	if err != nil {
		t.Fatal(err)
	}
	docker, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	without := regexp.MustCompile(`(?m)^version=0\.3\.0$`).Match(lock)
	said := regexp.MustCompile(`(?m)^COPY tools/licenses/WEB-UI.txt /licenses/WEB-UI.txt$`).Match(docker)
	if without != said {
		t.Errorf("web-ui.lock names a release without its libraries' texts: %v; the image says that they are missing: %v", without, said)
	}
}
