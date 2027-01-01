package argosrc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// deadLinkCase is a source (its path is app) that holds a link to a file that does not exist, in a folder outside it.
type deadLinkCase struct {
	files  map[string]string
	link   string // the link, below app
	writes string // the file, below app, that a render step writes when the link is not there
	marker string // what that file then holds, when it is there from the start
	kust   bool
}

func deadLinkCases() map[string]deadLinkCase {
	// A chart named named, under file://, as the dependency lib.
	helm := func(named string, more map[string]string) map[string]string {
		f := map[string]string{
			"app/Chart.yaml":        "apiVersion: v2\nname: app\nversion: 0.1.0\ndependencies:\n- name: lib\n  version: 0.1.0\n  repository: file://../lib\n",
			"app/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app}\n",
			"lib/Chart.yaml":        "apiVersion: v2\nname: " + named + "\nversion: 0.1.0\n",
			"lib/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: lib}\n",
		}
		for k, v := range more {
			f[k] = v
		}
		return f
	}
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n"
	return map[string]deadLinkCase{
		// A file named lib* in charts/ makes the plugin leave the dependency to `helm dependency build`, which writes
		// Chart.lock and the package. Helm itself is told to ignore that file.
		"Chart.lock": {files: helm("lib", map[string]string{"app/charts/lib-note.txt": "x\n", "app/.helmignore": "lib-note.txt\n"}), link: "Chart.lock", writes: "Chart.lock"},
		"the package, by the dependency build": {files: helm("lib", map[string]string{"app/charts/lib-note.txt": "x\n", "app/.helmignore": "lib-note.txt\n"}),
			link: "charts/lib-0.1.0.tgz", writes: "charts/lib-0.1.0.tgz"},
		"the package, by helm package": {files: helm("lib", nil), link: "charts/lib-0.1.0.tgz", writes: "charts/lib-0.1.0.tgz"},
		// The package is named for the chart, not for the dependency.
		"the package of a chart with another name": {files: helm("other", nil), link: "charts/other-0.1.0.tgz", writes: "charts/other-0.1.0.tgz"},
		// Helm does not read a folder that .helmignore names, so it does not see the link there.
		"the package, in a folder Helm ignores": {files: helm("other", map[string]string{"app/.helmignore": "charts/\n"}),
			link: "charts/other-0.1.0.tgz", writes: "charts/other-0.1.0.tgz"},
		"the charts folder": {files: helm("lib", nil), link: "charts", writes: "charts/lib-0.1.0.tgz"},
		"the kustomization": {files: map[string]string{"app/cm.yaml": cm, "app/kustomization.yaml": "resources:\n- cm.yaml\n"},
			link: "kustomization.yaml", writes: "kustomization.yaml", marker: "namePrefix", kust: true},
		"a second kustomization": {files: map[string]string{"app/cm.yaml": cm, "app/kustomization.yaml": "resources:\n- cm.yaml\n"},
			link: "kustomization.yml", writes: "kustomization.yaml", marker: "namePrefix", kust: true},
	}
}

// tool is the program whose steps the case is about.
func (c deadLinkCase) tool() string {
	if c.kust {
		return "kustomize"
	}
	return "helm"
}

// place puts the dead link into the source at dir, in the place of a file of that name.
func (c deadLinkCase) place(t *testing.T, dir, outside string) {
	t.Helper()
	p := filepath.Join(dir, "app", filepath.FromSlash(c.link))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(outside, "made"), p)
}

func nothingIn(t *testing.T, outside string) {
	t.Helper()
	ents, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		t.Errorf("a render step wrote %s outside the source", e.Name())
	}
}

// In these cases a render writes nothing outside the source through a link whose target does not exist. Each is rendered with
// the real tools twice: without the link, to show that a step does write the file, and with it.
func TestARenderWritesNothingThroughALinkToNothing(t *testing.T) {
	for name, c := range deadLinkCases() {
		t.Run(name, func(t *testing.T) {
			need(t, c.tool())
			// do renders the source and returns whether a step wrote c.writes as a regular file.
			do := func(t *testing.T, setup func(dir string)) bool {
				repo := gitRepoWith(t, c.files, setup)
				wrote := false
				r := &recorder{}
				o := opts(t, r)
				o.Run = func(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
					out, err := r.run(ctx, dir, env, name, args...)
					if name == c.tool() {
						p := filepath.Join(dir, filepath.FromSlash(c.writes))
						if st, serr := os.Lstat(p); serr == nil && st.Mode().IsRegular() {
							if b, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(b), c.marker) {
								wrote = true
							}
						}
					}
					return out, err
				}
				src := Source{RepoURL: repo, Path: "app", TargetRevision: "main"}
				if c.kust {
					src.Kustomize = &Kustomize{NamePrefix: "x-"}
				}
				_, err := Render(context.Background(), o, Request{AppName: "app", Namespace: "ns", Sources: []Source{src}})
				t.Logf("render: %v", err)
				for _, call := range r.calls {
					if call[0] != "git" {
						t.Logf("ran %s", strings.Join(call, " "))
					}
				}
				return wrote
			}
			if !do(t, nil) {
				t.Errorf("without the link no step wrote %s: the case shows nothing", c.writes)
			}
			outside := realTemp(t)
			do(t, func(dir string) { c.place(t, dir, outside) })
			nothingIn(t, outside)
		})
	}
}

// The same for each step that writes, run alone: in a render an earlier step may stop first.
func TestARenderStepWritesNothingThroughALinkToNothing(t *testing.T) {
	for name, c := range deadLinkCases() {
		t.Run(name, func(t *testing.T) {
			need(t, c.tool())
			steps := map[string]func(st *state, root, app string) error{
				"kustomize edit": func(st *state, _, app string) error {
					env, err := st.renderEnv(false)
					if err != nil {
						return err
					}
					_, err = st.o.Run(context.Background(), app, env, "kustomize", "edit", "set", "nameprefix", "--", "x-")
					return err
				},
			}
			if !c.kust {
				steps = map[string]func(st *state, root, app string) error{
					"stageLocalDependencies": func(st *state, root, app string) error {
						env, err := st.renderEnv(true)
						if err != nil {
							return err
						}
						return st.stageLocalDependencies(context.Background(), root, app, env)
					},
					"helm dependency build": func(st *state, _, app string) error {
						env, err := st.renderEnv(true)
						if err != nil {
							return err
						}
						_, err = st.o.Run(context.Background(), app, env, "helm", "dependency", "build", "--skip-refresh")
						return err
					},
				}
			}
			for step, run := range steps {
				t.Run(step, func(t *testing.T) {
					root, outside := realTemp(t), realTemp(t)
					for f, body := range c.files {
						write(t, root, f, body)
					}
					c.place(t, root, outside)
					if err := checkSymlinks(root); err != nil {
						t.Fatalf("the source is refused before any step: %v", err)
					}
					err := run(&state{o: opts(t, &recorder{})}, root, filepath.Join(root, "app"))
					t.Logf("%s: %v", step, err)
					nothingIn(t, outside)
				})
			}
		})
	}
}
