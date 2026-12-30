package argosrc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeCM = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: fake\n"

// fakeHelm answers `helm template` (and only that) so the arguments the renderer builds can be read without a helm
// binary; everything else (git) runs for real.
func fakeHelm(_ string, name string, args []string) ([]byte, bool, error) {
	if name == "helm" && len(args) > 0 && args[0] == "template" {
		return []byte(fakeCM), true, nil
	}
	return nil, false, nil
}

func manifestsOf(r *Result) string {
	if r == nil {
		return "<nil>"
	}
	return string(r.Manifests)
}

func helmRepo(t *testing.T) string {
	return gitRepo(t, map[string]string{
		"chart/Chart.yaml": chartYAML, "chart/values.yaml": "a: 1\n", "chart/templates/cm.yaml": cmTemplate,
		"env/dev.yaml": "color: blue\n", "env/dev2.yaml": "size: l\n", "env/sub/x.yaml": "x: 1\n",
		"d/a.yaml": fakeCM,
	})
}

func renderFake(t *testing.T, r *recorder, srcs ...Source) (*Result, error) {
	t.Helper()
	r.fake = fakeHelm
	return Render(context.Background(), opts(t, r), Request{AppName: "app", Namespace: "ns", Sources: srcs})
}

func argsOf(t *testing.T, r *recorder) []string {
	t.Helper()
	c := r.find("helm", "template")
	if c == nil {
		t.Fatalf("helm template was not run: %v", r.calls)
	}
	return c
}

// Every way a tenant can write a path that leaves the checkout is an error that names the source, and helm never runs.
func TestSourceFieldsThatEscapeTheCheckoutAreRefusedBeforeAnythingRuns(t *testing.T) {
	repo := helmRepo(t)
	cases := []struct {
		name string
		src  Source
		want string
	}{
		{"path with parents", Source{RepoURL: repo, Path: "../../etc"}, "the repository"},
		{"path absolute", Source{RepoURL: repo, Path: "/etc"}, "does not exist"},
		{"path that is a file", Source{RepoURL: repo, Path: "chart/Chart.yaml"}, "not a directory"},
		{"path missing", Source{RepoURL: repo, Path: "chart/nope"}, "does not exist"},
		{"value file with parents", Source{RepoURL: repo, Path: "chart", Helm: &Helm{ValueFiles: []string{"../../../../../etc/passwd"}}}, "outside repository root"},
		{"value file that is the root", Source{RepoURL: repo, Path: "chart", Helm: &Helm{ValueFiles: []string{"../"}}}, "repository root"},
		{"value file as a URL", Source{RepoURL: repo, Path: "chart", Helm: &Helm{ValueFiles: []string{"file:///etc/passwd"}}}, "remote value file"},
		{"file parameter with parents", Source{RepoURL: repo, Path: "chart", Helm: &Helm{FileParameters: []HelmFileParam{{Name: "k", Path: "../../../../etc/passwd"}}}}, "outside repository root"},
		{"file parameter as a URL", Source{RepoURL: repo, Path: "chart", Helm: &Helm{FileParameters: []HelmFileParam{{Name: "k", Path: "https://example.test/x"}}}}, "remote value file"},
		{"value file glob that matches nothing", Source{RepoURL: repo, Path: "chart", Helm: &Helm{ValueFiles: []string{"../env/none-*.yaml"}}}, "matched no files"},
		{"valuesObject that is not JSON", Source{RepoURL: repo, Path: "chart", Helm: &Helm{ValuesObject: json.RawMessage(`{not json`)}}, "valuesObject"},
		{"kube version not a version", Source{RepoURL: repo, Path: "chart", Helm: &Helm{KubeVersion: "latest;id"}}, ""},
		{"two source types", Source{RepoURL: repo, Path: "chart", Helm: &Helm{}, Directory: &Directory{}}, "multiple application sources"},
	}
	for _, c := range cases {
		r := &recorder{}
		_, err := renderFake(t, r, c.src)
		if err == nil || !IsSources(err) || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "source 1:") && !IsUnsupported(err) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if r.find("helm", "template") != nil {
			t.Errorf("%s: helm ran: %v", c.name, r.calls)
		}
	}
}

func TestValueFilesAndParametersReachHelmAsWritten(t *testing.T) {
	repo := helmRepo(t)
	r := &recorder{}
	res, err := renderFake(t, r, Source{RepoURL: repo, Path: "chart", Helm: &Helm{
		ValueFiles: []string{"../env/dev2.yaml", "/env/dev.yaml", "../env/*.yaml", "../env/absent.yaml"}, IgnoreMissingValueFiles: true,
		Parameters: []HelmParameter{{Name: "z", Value: "a,b"}, {Name: "b", Value: "{x,y}"}, {Name: "s", Value: "007", ForceString: true}, {Name: "e", Value: "\\,k"}},
		Values:     "inline: 1\n", ReleaseName: "rel", Namespace: "other", SkipTests: true, SkipSchemaValidation: true,
		APIVersions: []string{"example.test/v1/Foo"}, KubeVersion: "v1.29.0",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Manifests), "name: fake") || !res.HelmRender {
		t.Errorf("result %s", res.Manifests)
	}
	a := strings.Join(argsOf(t, r), " ")
	for _, want := range []string{"--name-template rel", "--namespace other", "--kube-version 1.29.0", "--set b={x,y}", `--set e=\,k`, `--set z=a\,b`,
		"--set-string s=007", "--include-crds", "--skip-schema-validation", "--skip-tests", "--api-versions example.test/v1/Foo"} {
		if !strings.Contains(a, want) {
			t.Errorf("the arguments lack %q: %s", want, a)
		}
	}
	// Order: explicit files keep their listed position, the glob adds what is left (dev2 listed first, then dev, and
	// the glob adds nothing new), duplicates are dropped, the missing one is dropped, the inline values come last.
	var vals []string
	args := argsOf(t, r)
	for i, x := range args {
		if x == "--values" {
			vals = append(vals, args[i+1])
		}
	}
	if len(vals) != 3 || !strings.HasSuffix(vals[0], filepath.Join("env", "dev2.yaml")) || !strings.HasSuffix(vals[1], filepath.Join("env", "dev.yaml")) || !strings.Contains(vals[2], "values-") {
		t.Errorf("--values: %v", vals)
	}
	if len(res.ValueDocs) != 3 || string(res.ValueDocs[0]) != "size: l\nextra: from-dev2\n" && !strings.Contains(string(res.ValueDocs[0]), "size: l") || string(res.ValueDocs[2]) != "inline: 1\n" {
		t.Errorf("value docs: %q", res.ValueDocs)
	}
	// set-string is passed after set, both sorted by name.
	if strings.Index(a, "--set b=") > strings.Index(a, "--set z=") || strings.Index(a, "--set z=") > strings.Index(a, "--set-string") {
		t.Errorf("the order of the parameters: %s", a)
	}
}

func TestFileParameterIsPassedAsAResolvedPathInsideTheCheckout(t *testing.T) {
	repo := helmRepo(t)
	r := &recorder{}
	if _, err := renderFake(t, r, Source{RepoURL: repo, Path: "chart", Helm: &Helm{FileParameters: []HelmFileParam{{Name: "cfg", Path: "../env/dev.yaml"}, {Name: "abs", Path: "/env/dev2.yaml"}}}}); err != nil {
		t.Fatal(err)
	}
	a := argsOf(t, r)
	var got []string
	for i, x := range a {
		if x == "--set-file" {
			got = append(got, a[i+1])
		}
	}
	if len(got) != 2 || !strings.HasPrefix(got[0], "cfg=") || !strings.HasSuffix(got[0], filepath.Join("env", "dev.yaml")) || !strings.HasPrefix(got[1], "abs=") || !strings.HasSuffix(got[1], filepath.Join("env", "dev2.yaml")) {
		t.Fatalf("--set-file: %v", got)
	}
	for _, g := range got {
		if !strings.Contains(g, "git-") {
			t.Errorf("%s is not under the render's checkout", g)
		}
	}
}

func TestMultiSourceRefRefusals(t *testing.T) {
	repo := helmRepo(t)
	ref := Source{RepoURL: repo, TargetRevision: "main", Ref: "vals"}
	chart := func(files ...string) Source {
		return Source{RepoURL: repo, Path: "chart", Helm: &Helm{ValueFiles: files}}
	}
	cases := []struct {
		name string
		srcs []Source
		want string
	}{
		{"unknown ref among others", []Source{ref, chart("$other/env/dev.yaml")}, `not one of the available sources (`},
		{"ref but none defined", []Source{{RepoURL: repo, Path: "d", Directory: &Directory{}}, chart("$vals/env/dev.yaml")}, "no source has a 'ref' field"},
		{"ref that leaves its repository", []Source{ref, chart("$vals/../../../etc/passwd")}, "outside repository root"},
		{"ref to the repository root", []Source{ref, chart("$vals/")}, "repository root"},
		{"ref with a chart", []Source{{RepoURL: "https://charts.example.test", Chart: "c", TargetRevision: "1.0.0", Ref: "vals"}, chart("$vals/x.yaml")}, ""},
		{"two sources with one ref", []Source{ref, ref}, "used by two sources"},
		{"file parameter with an unknown ref", []Source{ref, {RepoURL: repo, Path: "chart", Helm: &Helm{FileParameters: []HelmFileParam{{Name: "k", Path: "$nope/x"}}}}}, "not one of the available"},
	}
	for _, c := range cases {
		r := &recorder{}
		_, err := renderFake(t, r, c.srcs...)
		if err == nil || !IsSources(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if r.find("helm", "template") != nil {
			t.Errorf("%s: helm ran", c.name)
		}
	}
	// And the allowed form resolves inside the referenced checkout.
	r := &recorder{}
	if _, err := renderFake(t, r, ref, chart("$vals/env/dev.yaml", "$vals/env/*.yaml")); err != nil {
		t.Fatal(err)
	}
	a := strings.Join(argsOf(t, r), " ")
	if strings.Count(a, "--values") != 2 {
		t.Errorf("a $ref file and the rest of its glob: %s", a)
	}
}

// A single source's `$x/...` value file is a literal path (Argo CD only reads $ref in multi-source), so it is looked up
// as a file named "$x" and cannot name another repository.
func TestRenderRefusalsOfTheRequestItself(t *testing.T) {
	repo := helmRepo(t)
	r := &recorder{}
	ok := Source{RepoURL: repo, Path: "d"}
	o := opts(t, r)
	for _, c := range []struct {
		name string
		o    Options
		req  Request
		want string
	}{
		{"no runner", Options{Work: t.TempDir()}, Request{AppName: "a", Sources: []Source{ok}}, "required"},
		{"no scratch", Options{Run: r.run}, Request{AppName: "a", Sources: []Source{ok}}, "required"},
		{"no name", o, Request{Sources: []Source{ok}}, "name is required"},
		{"no source", o, Request{AppName: "a"}, "no source"},
		{"unknown glob engine", Options{Run: r.run, Work: t.TempDir(), GlobEngine: "3.4"}, Request{AppName: "a", Sources: []Source{ok}}, "glob engine"},
	} {
		if _, err := Render(context.Background(), c.o, c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := Render(context.Background(), Options{Run: r.run, Work: t.TempDir(), GlobEngine: " 3.6 ", AllowLocalRepos: true}, Request{AppName: "a", Sources: []Source{ok}}); err != nil {
		t.Errorf("a padded engine name is trimmed: %v", err)
	}
}

func TestParseSourcesRefusals(t *testing.T) {
	for _, c := range []struct{ name, raw string }{
		{"empty", ""}, {"blank", "  \n"}, {"not JSON", "{"}, {"an object not an array", `{"repoURL":"x"}`}, {"empty array", "[]"},
		{"two documents", `[{"repoURL":"x"}] [{"repoURL":"y"}]`}, {"wrong type", `[{"repoURL":5}]`}, {"nested unknown field", `[{"repoURL":"x","helm":{"nope":1}}]`},
	} {
		_, err := ParseSources(c.raw)
		if err == nil || !IsSources(err) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := ParseSources(`[{"repoURL":"x","helm":{"nope":1}}]`); !IsUnsupported(err) {
		t.Errorf("an unknown nested field is an unsupported feature, got %v", err)
	}
	if got, err := ParseSources(` [{"repoURL":"https://x.test/r.git","path":"a","helm":{"valueFiles":["v.yaml"]}}] `); err != nil || len(got) != 1 || got[0].Helm.ValueFiles[0] != "v.yaml" {
		t.Errorf("a valid list: %+v %v", got, err)
	}
	msg := (&UnsupportedError{Source: 2, Feature: "f", Detail: "d"}).Error()
	if !strings.Contains(msg, "source 2") || !strings.Contains(msg, "f: d") {
		t.Errorf("the message: %s", msg)
	}
	if m := (&UnsupportedError{Feature: "f"}).Error(); !strings.Contains(m, "(sources)") || strings.Contains(m, "f:") {
		t.Errorf("the message of the whole list: %s", m)
	}
}

func TestDirectorySourceRefusalsAndSelection(t *testing.T) {
	repo := gitRepo(t, map[string]string{
		"d/a.yaml": fakeCM, "d/b.json": `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}`,
		"d/skip.yaml": "# +argocd:skip-file-rendering\n" + fakeCM, "d/other.txt": "not a manifest",
		"d/sub/c.yaml":  "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: n\n",
		"bad/a.yaml":    "apiVersion: v1\nkind: ConfigMap\nmetadata: [\n",
		"nokind/a.yaml": "a: 1\n", "scalar/a.yaml": "just text\n", "multi/a.json": `{"kind":"A"} {"kind":"B"}`,
		"nok/a.json": `{"a":1}`, "badjson/a.json": `{`, "bom/a.yaml": "\xef\xbb\xbf" + fakeCM, "nulls/a.yaml": "---\n---\n",
		"unrelated/a.yaml": "key: [unterminated\n",
	})
	run := func(path string, d *Directory) (*Result, error) {
		r := &recorder{}
		return Render(context.Background(), opts(t, r), Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: repo, Path: path, Directory: d}}})
	}
	res, err := run("d", &Directory{})
	if err != nil {
		t.Fatal(err)
	}
	m := string(res.Manifests)
	if !strings.Contains(m, "name: fake") || !strings.Contains(m, `"kind":"Secret"`) || strings.Contains(m, "kind: Namespace") || strings.Contains(m, "not a manifest") {
		t.Errorf("non-recursive: %s", m)
	}
	if strings.Count(m, "name: fake") != 1 {
		t.Errorf("the skip-rendering marker was ignored: %s", m)
	}
	if res, err = run("d", &Directory{Recurse: true}); err != nil || !strings.Contains(string(res.Manifests), "kind: Namespace") {
		t.Errorf("recursive: %v %s", err, manifestsOf(res))
	}
	if res, err = run("d", &Directory{Include: "*.json"}); err != nil || strings.Contains(string(res.Manifests), "name: fake") || !strings.Contains(string(res.Manifests), "Secret") {
		t.Errorf("include: %v %s", err, manifestsOf(res))
	}
	if res, err = run("d", &Directory{Exclude: "*.json"}); err != nil || strings.Contains(string(res.Manifests), "Secret") {
		t.Errorf("exclude: %v %s", err, manifestsOf(res))
	}
	// A pattern that does not compile selects nothing (include) and excludes nothing (exclude).
	if res, err = run("d", &Directory{Include: "[a-"}); err != nil || len(res.Manifests) != 0 {
		t.Errorf("a broken include: %v %s", err, manifestsOf(res))
	}
	if res, err = run("d", &Directory{Exclude: "[a-"}); err != nil || !strings.Contains(string(res.Manifests), "name: fake") {
		t.Errorf("a broken exclude: %v %s", err, manifestsOf(res))
	}
	for _, c := range []struct{ dir, want string }{
		{"bad", "Failed to unmarshal"}, {"multi", "multiple objects"},
		{"nok", "Kind' is missing"}, {"badjson", "Failed to unmarshal"},
	} {
		if _, err := run(c.dir, &Directory{}); err == nil || !strings.Contains(err.Error(), c.want) || !IsSources(err) {
			t.Errorf("%s: %v", c.dir, err)
		}
	}
	// An unparseable YAML file that does not look like a manifest is ignored, as Argo CD does; a BOM is stripped.
	for _, dir := range []string{"unrelated", "nulls", "nokind", "scalar"} {
		if res, err := run(dir, &Directory{}); err != nil || strings.Trim(string(res.Manifests), "-\n ") != "" {
			t.Errorf("%s: %v %q", dir, err, res.Manifests)
		}
	}
	if res, err := run("bom", &Directory{}); err != nil || !strings.Contains(string(res.Manifests), "name: fake") {
		t.Errorf("bom: %v", err)
	}
}

func TestDirectoryRefusesALinkOutOfTheRepositoryAndSkipsADanglingOne(t *testing.T) {
	outside := realTemp(t)
	write(t, outside, "x.yaml", fakeCM)
	root := realTemp(t)
	write(t, root, "d/ok.yaml", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: n\n")
	symlink(t, filepath.Join(root, "d", "ok.yaml"), filepath.Join(root, "d", "inlink.yaml"))
	symlink(t, filepath.Join(root, "gone.yaml"), filepath.Join(root, "d", "dangling.yaml"))
	st := &state{o: Options{GlobEngine: GlobEngine35}}
	out, err := st.directory(1, Source{}, root, filepath.Join(root, "d"))
	if err != nil || strings.Count(string(out), "kind: Namespace") != 2 {
		t.Fatalf("a link inside and a dangling one: %v %s", err, out)
	}
	symlink(t, filepath.Join(outside, "x.yaml"), filepath.Join(root, "d", "leak.yaml"))
	if _, err := st.directory(1, Source{}, root, filepath.Join(root, "d")); err == nil || !strings.Contains(err.Error(), "illegal filepath in symlink") {
		t.Fatalf("a link to a host file: %v", err)
	}
	// A link to a directory is not a manifest file.
	r2 := realTemp(t)
	write(t, r2, "d/real/x.yaml", fakeCM)
	symlink(t, filepath.Join(r2, "d", "real"), filepath.Join(r2, "d", "dir.yaml"))
	if out, err := st.directory(1, Source{}, r2, filepath.Join(r2, "d")); err != nil || len(out) != 0 {
		t.Errorf("a directory link: %v %q", err, out)
	}
}

func TestReplicaCount(t *testing.T) {
	for raw, want := range map[string]int{`3`: 3, `"4"`: 4, `0`: 0} {
		if n, err := replicaCount(json.RawMessage(raw)); err != nil || n != want {
			t.Errorf("%s: %d %v", raw, n, err)
		}
	}
	for _, raw := range []string{`"x"`, `1.5`, `true`, `[1]`, `{"a":1}`, `"1.5"`} {
		if n, err := replicaCount(json.RawMessage(raw)); err == nil {
			t.Errorf("%s accepted as %d", raw, n)
		}
	}
}

func TestCheckLocalVersionAndOddsAndEnds(t *testing.T) {
	d := t.TempDir()
	write(t, d, "Chart.yaml", "apiVersion: v2\nname: dep\nversion: 1.4.0\n")
	for _, c := range []struct {
		constraint, want string
	}{
		{"", ""}, {"  ", ""}, {"^1.2.0", ""}, {">=1.0.0 <2.0.0", ""}, {"^2.0.0", "does not satisfy"}, {"not a constraint", "not valid"},
	} {
		err := checkLocalVersion(d, "dep", c.constraint)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("constraint %q: %v", c.constraint, err)
		}
	}
	write(t, d, "Chart.yaml", "apiVersion: v2\nname: dep\nversion: nonsense\n")
	if err := checkLocalVersion(d, "dep", "^1.0.0"); err == nil || !strings.Contains(err.Error(), "not a semantic version") {
		t.Errorf("a bad local version: %v", err)
	}
	write(t, d, "Chart.yaml", "{{ not yaml")
	if err := checkLocalVersion(d, "dep", "^1.0.0"); err != nil {
		t.Errorf("an unreadable Chart.yaml is left to helm: %v", err)
	}
	if err := checkLocalVersion(filepath.Join(d, "none"), "dep", "^1.0.0"); err != nil {
		t.Errorf("no Chart.yaml is left to helm: %v", err)
	}
	if orDot("") != "." || orDot("a") != "a" || firstLine("a\nb") != "a" || firstLine("ab") != "ab" {
		t.Error("orDot or firstLine")
	}
	if fileParamPaths(&Helm{}) != nil {
		t.Error("no file parameters")
	}
}

// stageLocalDependencies only ever packages a file:// dependency that lies inside the source, and never a tree that
// reaches outside it.
func TestStageLocalDependenciesStaysInsideTheSource(t *testing.T) {
	outside := realTemp(t)
	write(t, outside, "Chart.yaml", "apiVersion: v2\nname: out\nversion: 1.0.0\n")
	root := realTemp(t)
	write(t, root, "libs/inner/Chart.yaml", "apiVersion: v2\nname: inner\nversion: 1.0.0\n")
	write(t, root, "libs/linked/Chart.yaml", "apiVersion: v2\nname: linked\nversion: 1.0.0\n")
	symlink(t, filepath.Join(outside, "Chart.yaml"), filepath.Join(root, "libs", "linked", "extra.yaml"))
	write(t, root, "libs/old/Chart.yaml", "apiVersion: v2\nname: old\nversion: 0.1.0\n")
	write(t, root, "libs/have/Chart.yaml", "apiVersion: v2\nname: have\nversion: 1.0.0\n")
	write(t, root, "chart/charts/have-1.0.0.tgz", "x")
	chartYml := "apiVersion: v2\nname: c\nversion: 1.0.0\ndependencies:\n" +
		"- {name: inner, version: \"^1.0.0\", repository: \"file://../libs/inner\"}\n" +
		"- {name: out, version: \"1.0.0\", repository: \"file://" + outside + "\"}\n" +
		"- {name: up, version: \"1.0.0\", repository: \"file://../../../../../../../../../../tmp\"}\n" +
		"- {name: linked, version: \"1.0.0\", repository: \"file://../libs/linked\"}\n" +
		"- {name: have, version: \"1.0.0\", repository: \"file://../libs/have\"}\n" +
		"- {name: slash/x, version: \"1.0.0\", repository: \"file://../libs/inner\"}\n" +
		"- {name: remote, version: \"1.0.0\", repository: \"https://charts.example.test\"}\n"
	write(t, root, "chart/Chart.yaml", chartYml)
	r := &recorder{fake: func(_ string, name string, args []string) ([]byte, bool, error) {
		return nil, name == "helm", nil
	}}
	st := &state{o: Options{Run: r.run, Work: t.TempDir()}}
	if err := st.stageLocalDependencies(context.Background(), root, filepath.Join(root, "chart"), nil); err != nil {
		t.Fatal(err)
	}
	var packaged []string
	for _, c := range r.calls {
		if c[0] == "helm" && c[1] == "package" {
			packaged = append(packaged, c[2])
		}
	}
	if len(packaged) != 1 || packaged[0] != filepath.Join(root, "libs", "inner") {
		t.Fatalf("packaged %v, want only the in-source dependency without a link out", packaged)
	}
	// A constraint the local chart does not meet is an error, before anything is packaged.
	write(t, root, "chart/Chart.yaml", "apiVersion: v2\nname: c\nversion: 1.0.0\ndependencies:\n- {name: old, version: \"^1.0.0\", repository: \"file://../libs/old\"}\n")
	r.calls = nil
	if err := st.stageLocalDependencies(context.Background(), root, filepath.Join(root, "chart"), nil); err == nil || !strings.Contains(err.Error(), "does not satisfy") {
		t.Errorf("a version mismatch: %v", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("packaged despite the mismatch: %v", r.calls)
	}
	// No Chart.yaml, a Chart.yaml that is not YAML, or a root that is gone: nothing to do and no error.
	for _, body := range []string{"", "{{ no"} {
		d := realTemp(t)
		if body != "" {
			write(t, d, "Chart.yaml", body)
		}
		if err := st.stageLocalDependencies(context.Background(), d, d, nil); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
	if err := st.stageLocalDependencies(context.Background(), filepath.Join(root, "gone"), filepath.Join(root, "chart"), nil); err != nil {
		t.Errorf("a missing root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "chart", "charts", "out-1.0.0.tgz")); err == nil {
		t.Error("an outside chart was staged")
	}
}

// A chart whose dependency is neither vendored nor local fails closed, naming the build, and a missing dependency
// that cannot be built is refused as unsupported.
func TestMissingDependencyThatCannotBeBuiltIsRefused(t *testing.T) {
	repo := helmRepo(t)
	r2 := &recorder{}
	r2.fake = func(_ string, name string, args []string) ([]byte, bool, error) {
		if name != "helm" {
			return nil, false, nil
		}
		switch args[0] {
		case "template":
			return nil, true, &execErr{"Error: found in Chart.yaml, but missing in charts/ directory: dep\nsecond line"}
		case "dependency":
			return nil, true, &execErr{"Error: no repository definition for https://charts.example.test\nmore"}
		}
		return nil, true, nil
	}
	_, err := Render(context.Background(), opts(t, r2), Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: repo, Path: "chart"}}})
	if !IsUnsupported(err) || !strings.Contains(err.Error(), "no repository definition") || strings.Contains(err.Error(), "more") {
		t.Fatalf("got %v", err)
	}
	if c := r2.find("helm", "dependency"); c == nil || !contains(c, "--skip-refresh") {
		t.Errorf("the build must not refresh repositories: %v", c)
	}
	// Any other helm failure is a sources error carrying helm's words.
	r3 := &recorder{fake: func(_ string, name string, args []string) ([]byte, bool, error) {
		if name == "helm" {
			return nil, true, &execErr{"Error: template: cm.yaml:3: bad"}
		}
		return nil, false, nil
	}}
	_, err = Render(context.Background(), opts(t, r3), Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: repo, Path: "chart"}}})
	if err == nil || IsUnsupported(err) || !IsSources(err) || !strings.Contains(err.Error(), "helm template") {
		t.Errorf("a template failure: %v", err)
	}
	// The Chart.lock helm leaves behind is removed when there was none.
}

type execErr struct{ s string }

func (e *execErr) Error() string { return e.s }

// A helm that cannot be started keeps that type through every step that otherwise turns or drops an error: the package of
// a local dependency and the dependency build. Any other failure there stays an unsupported dependency.
func TestAToolThatDoesNotStartKeepsItsType(t *testing.T) {
	for _, step := range []string{"package", "dependency"} {
		for _, start := range []bool{true, false} {
			repo := t.TempDir()
			write(t, repo, "app/Chart.yaml", "apiVersion: v2\nname: app\nversion: 1.0.0\ndependencies:\n- {name: lib, version: 1.0.0, repository: \"file://../lib\"}\n")
			write(t, repo, "lib/Chart.yaml", "apiVersion: v2\nname: lib\nversion: 1.0.0\n")
			sha := strings.Repeat("a", 40)
			r := &recorder{fake: func(_, name string, args []string) ([]byte, bool, error) {
				if args[0] == step {
					if start {
						return nil, true, &ToolStartError{Path: "/tools/helm", Err: errors.New("exec format error")}
					}
					return nil, true, errors.New("no")
				}
				if args[0] == "template" {
					return nil, true, errors.New("found in Chart.yaml, but missing in charts/ directory: lib")
				}
				return nil, true, nil
			}}
			_, err := Render(context.Background(), Options{Run: r.run, Work: t.TempDir(), Local: []Checkout{{RepoURL: "https://git.example.test/r.git", TargetRevision: "main", Commit: sha, Dir: repo}}},
				Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: "https://git.example.test/r.git", Path: "app", TargetRevision: "main"}}})
			if err == nil || IsToolStart(err) != start || !IsSources(err) {
				t.Errorf("%s, start error %v: %v", step, start, err)
			}
			if start && (IsUnsupported(err) || !strings.Contains(err.Error(), "/tools/helm cannot be started")) {
				t.Errorf("%s: %v", step, err)
			}
		}
	}
}
