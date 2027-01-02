package argosrc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A packaged dependency replaces what has its name in charts/, a link included, and never lands outside the source.
// helm is a stand-in here that writes as helm package does: through whatever has the package's name.
func TestAPackagedDependencyIsRenamedIntoCharts(t *testing.T) {
	const pkg = "other-0.1.0.tgz" // the chart's own name, not the dependency's
	dep := func(name, dir string) string {
		return "- {name: " + name + ", version: 0.1.0, repository: \"file://../" + dir + "\"}\n"
	}
	for name, c := range map[string]struct {
		deps  string
		setup func(t *testing.T, root, outside string)
		made  []string          // what helm writes, in place of pkg
		want  map[string]string // files below the source and what they hold; "" is not there
		err   string            // what the error names; "" is no error
	}{
		"nothing there": {want: map[string]string{"app/charts/" + pkg: "lib"}},
		"a file": {setup: func(t *testing.T, root, _ string) { write(t, root, "app/charts/"+pkg, "before") },
			want: map[string]string{"app/charts/" + pkg: "lib"}},
		"a link to nothing outside": {setup: func(t *testing.T, root, outside string) {
			symlink(t, filepath.Join(outside, "made"), filepath.Join(root, "app/charts", pkg))
		}, want: map[string]string{"app/charts/" + pkg: "lib"}},
		"a link to a file outside": {setup: func(t *testing.T, root, outside string) {
			symlink(t, filepath.Join(outside, "keep"), filepath.Join(root, "app/charts", pkg))
		}, want: map[string]string{"app/charts/" + pkg: "lib"}},
		"a link to a file inside": {setup: func(t *testing.T, root, _ string) {
			write(t, root, "shared/f", "before")
			symlink(t, "../../shared/f", filepath.Join(root, "app/charts", pkg))
		}, want: map[string]string{"app/charts/" + pkg: "lib", "shared/f": "before"}},
		"a folder": {setup: func(t *testing.T, root, _ string) { write(t, root, "app/charts/"+pkg+"/f", "before") },
			want: map[string]string{"app/charts/" + pkg + "/f": "before"}, err: pkg},
		"charts is a link to a folder inside": {setup: func(t *testing.T, root, _ string) {
			write(t, root, "shared/f", "before")
			symlink(t, "../shared", filepath.Join(root, "app/charts"))
		}, want: map[string]string{"shared/" + pkg: "lib", "shared/f": "before"}},
		"charts is a link to a folder outside": {setup: func(t *testing.T, root, outside string) {
			symlink(t, outside, filepath.Join(root, "app/charts"))
		}},
		"charts is a link to nothing outside": {setup: func(t *testing.T, root, outside string) {
			symlink(t, filepath.Join(outside, "made"), filepath.Join(root, "app/charts"))
		}},
		"charts is a file": {setup: func(t *testing.T, root, _ string) { write(t, root, "app/charts", "before") },
			want: map[string]string{"app/charts": "before"}},
		"two dependencies with one package name": {deps: dep("lib", "lib") + dep("lib2", "lib2"),
			want: map[string]string{"app/charts/" + pkg: "lib2"}},
		"no package":   {made: []string{}, want: map[string]string{"app/charts/" + pkg: ""}},
		"two packages": {made: []string{pkg, "more.tgz"}, want: map[string]string{"app/charts/" + pkg: "", "app/charts/more.tgz": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			root, outside := realTemp(t), realTemp(t)
			write(t, outside, "keep", "before")
			deps := c.deps
			if deps == "" {
				deps = dep("lib", "lib")
			}
			write(t, root, "app/Chart.yaml", "apiVersion: v2\nname: app\nversion: 0.1.0\ndependencies:\n"+deps)
			for _, d := range []string{"lib", "lib2"} {
				write(t, root, d+"/Chart.yaml", "apiVersion: v2\nname: other\nversion: 0.1.0\n")
			}
			if c.setup != nil {
				c.setup(t, root, outside)
			}
			made := c.made
			if made == nil {
				made = []string{pkg}
			}
			calls := 0
			r := &recorder{fake: func(_, name string, args []string) ([]byte, bool, error) {
				if name != "helm" || args[0] != "package" {
					return nil, false, nil
				}
				calls++
				for _, m := range made {
					if err := os.WriteFile(filepath.Join(args[indexOf(args, "--destination")+1], m), []byte(filepath.Base(args[1])), 0o644); err != nil {
						return nil, true, err
					}
				}
				return nil, true, nil
			}}
			st := &state{o: Options{Run: r.run, Work: t.TempDir()}}
			if err := st.stageLocalDependencies(context.Background(), root, filepath.Join(root, "app"), nil); (err != nil) != (c.err != "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
				t.Fatalf("got %v, want an error with %q", err, c.err)
			}
			if want := strings.Count(deps, "name:"); calls != want {
				t.Errorf("helm package ran %d times, want %d", calls, want)
			}
			for f, want := range c.want {
				b, err := os.ReadFile(filepath.Join(root, f))
				if want == "" {
					if !os.IsNotExist(err) {
						t.Errorf("%s: %q %v, want no file", f, b, err)
					}
				} else if err != nil || string(b) != want {
					t.Errorf("%s: %q %v, want %q", f, b, err, want)
				}
			}
			if st, err := os.Lstat(filepath.Join(root, "app/charts", pkg)); err == nil && st.Mode()&os.ModeSymlink != 0 {
				t.Error("the link is still there")
			}
			ents, err := os.ReadDir(outside)
			if b, rerr := os.ReadFile(filepath.Join(outside, "keep")); err != nil || len(ents) != 1 || rerr != nil || string(b) != "before" {
				t.Errorf("outside the source: %v %q %v %v", ents, b, err, rerr)
			}
			if left, err := os.ReadDir(st.o.Work); err != nil || len(left) != 0 {
				t.Errorf("the scratch directory still holds %v (%v)", left, err)
			}
		})
	}
}

// A package that could not be moved does not end the render: the dependency build may still provide the dependency.
// The other dependencies are packaged too. When the chart still misses one, the error says why the package is not there.
func TestAPackageThatCannotBeMovedIsNamedWhenTheChartStillMissesIt(t *testing.T) {
	const missing = "found in Chart.yaml, but missing in charts/ directory: lib"
	for name, c := range map[string]struct {
		build, after error // of helm dependency build, and of helm template after it
		ok, named    bool
	}{
		"the build provides it":    {ok: true},
		"the build fails":          {build: errors.New("no repository definition"), named: true},
		"the build leaves it out":  {after: errors.New(missing), named: true},
		"the template then breaks": {after: errors.New("cm.yaml:3: bad")},
	} {
		t.Run(name, func(t *testing.T) {
			root := realTemp(t)
			write(t, root, "app/Chart.yaml", "apiVersion: v2\nname: app\nversion: 0.1.0\ndependencies:\n"+
				"- {name: lib, version: 0.1.0, repository: \"file://../other\"}\n- {name: lib2, version: 0.1.0, repository: \"file://../more\"}\n")
			for _, d := range []string{"other", "more"} {
				write(t, root, d+"/Chart.yaml", "apiVersion: v2\nname: "+d+"\nversion: 0.1.0\n")
			}
			write(t, root, "app/charts/other-0.1.0.tgz/f", "before") // a folder: no file can be renamed over it
			built := false
			r := &recorder{fake: func(dir, _ string, args []string) ([]byte, bool, error) {
				switch {
				case args[0] == "package":
					return nil, true, os.WriteFile(filepath.Join(args[indexOf(args, "--destination")+1], filepath.Base(args[1])+"-0.1.0.tgz"), nil, 0o644)
				case args[0] == "dependency":
					built = true
					if _, err := os.Stat(filepath.Join(dir, "charts/more-0.1.0.tgz")); err != nil {
						t.Errorf("the other dependency is not packaged: %v", err)
					}
					return nil, true, c.build
				case built:
					return []byte(fakeCM), true, c.after
				}
				return nil, true, errors.New(missing)
			}}
			_, err := Render(context.Background(), Options{Run: r.run, Work: t.TempDir(), Local: []Checkout{{RepoURL: "https://git.example.test/r.git", TargetRevision: "main", Commit: strings.Repeat("a", 40), Dir: root}}},
				Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: "https://git.example.test/r.git", Path: "app", TargetRevision: "main"}}})
			if !built || (err == nil) != c.ok {
				t.Fatalf("built %v, error %v", built, err)
			}
			if named := err != nil && strings.Contains(err.Error(), "other-0.1.0.tgz could not be moved into the chart's charts folder: "+syscall.EEXIST.Error()); named != c.named {
				t.Errorf("the error names the package: %v, want %v: %v", named, c.named, err)
			}
			if err != nil && IsUnsupported(err) != (c.build != nil) {
				t.Errorf("the kind of the error changed: %v", err)
			}
		})
	}
}
