// Package imagectx guards the image builds: every Dockerfile the release workflow builds (and the core image's) copies a
// fixed list of directories into its Go build stage, so a package added under a directory the list lacks breaks that
// image at release time and nowhere earlier (v0.62.0: pkg/issuerkeys). This test asks `go list -deps` which of this module's
// packages (and their embedded files) each `go build` target needs and fails if a COPY of the stage does not cover them.
package imagectx

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const module = "github.com/jfillman/clearance"

// root is the repository root (the directory holding go.mod), found upward from the test's directory.
func root(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test directory")
		}
		dir = parent
	}
}

// dockerfiles is the core image's Dockerfile and every `dockerfile:` the release workflow's matrix names.
func dockerfiles(t *testing.T, repo string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repo, ".github/workflows/release.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out := []string{"Dockerfile"}
	for _, m := range regexp.MustCompile(`dockerfile:\s*([^\s,}]+)`).FindAllStringSubmatch(string(b), -1) {
		out = append(out, m[1])
	}
	// A Dockerfile beside its own go.mod builds a separate module (extauthz/): it is not built from this module's packages,
	// so `go list -deps` of this module says nothing about it. TestSeparateModuleImagesCopyTheirFiles guards it instead.
	kept := out[:0]
	for _, f := range out {
		if _, err := os.Stat(filepath.Join(repo, filepath.Dir(f), "go.mod")); err != nil || filepath.Dir(f) == "." {
			kept = append(kept, f)
		}
	}
	out = kept
	if len(out) < 5 {
		t.Fatalf("found only %v in release.yaml: did the matrix change shape?", out)
	}
	return out
}

// buildStage returns what the Dockerfile's first stage (the Go build) copies from the context and the packages it builds.
func buildStage(t *testing.T, repo, file string) (copies, targets []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repo, file))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "\\\n", " ")
	froms := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "FROM "):
			froms++
		case froms == 1 && strings.HasPrefix(line, "COPY ") && !strings.Contains(line, "--from"):
			f := strings.Fields(line)[1:]
			for _, src := range f[:len(f)-1] { // the last field is the destination
				copies = append(copies, strings.TrimSuffix(strings.TrimPrefix(src, "./"), "/"))
			}
		case froms == 1 && strings.Contains(line, "go build"):
			for _, cmd := range strings.Split(line, "&&") {
				if !strings.Contains(cmd, "go build") {
					continue
				}
				f := strings.Fields(cmd)
				if last := f[len(f)-1]; last == "." || strings.HasPrefix(last, "./") {
					targets = append(targets, last)
				}
			}
		}
	}
	if len(copies) == 0 || len(targets) == 0 {
		t.Fatalf("%s: parsed %d COPY sources and %d build targets from its build stage", file, len(copies), len(targets))
	}
	return copies, targets
}

func covered(copies []string, path string) bool {
	for _, c := range copies {
		if path == c || strings.HasPrefix(path, c+"/") {
			return true
		}
	}
	return false
}

// readInputs makes this process read what the check depends on. `go list` runs as a child, so go test's result cache
// would not otherwise know its inputs and could replay a PASS after an import changed. Reads and directory listings
// made by the test process are recorded by the cache: every directory listing and .go file of the module, go.mod and
// go.sum (the package graph), and the release workflow (the matrix).
func readInputs(t *testing.T, repo string) {
	t.Helper()
	skip := map[string]bool{".git": true, "node_modules": true, ".venv": true, ".worktrees": true}
	var walk func(dir string)
	walk = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			switch {
			case e.IsDir() && !skip[e.Name()]:
				walk(path)
			case !e.IsDir() && (strings.HasSuffix(e.Name(), ".go") || e.Name() == "go.mod" || e.Name() == "go.sum"):
				if _, err := os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	walk(repo)
}

// TestImageContextsCoverGoDeps is the stable name of this guard (cite it as the required check): every image's Dockerfile
// copies each directory its go build imports from this module.
func TestImageContextsCoverGoDeps(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go tool on PATH")
	}
	repo := root(t)
	readInputs(t, repo)
	for _, file := range dockerfiles(t, repo) {
		t.Run(file, func(t *testing.T) {
			// An image whose program is its own Go module (a go.mod beside its Dockerfile, tools/clearance-docs) is checked
			// the same way from that module's directory: its targets are relative to it, and its packages are its own.
			modDir, modPath := ".", module
			if d := filepath.Dir(file); d != "." {
				if b, err := os.ReadFile(filepath.Join(repo, d, "go.mod")); err == nil {
					m := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindSubmatch(b)
					if m == nil {
						t.Fatalf("%s/go.mod names no module", d)
					}
					modDir, modPath = d, string(m[1])
				}
			}
			copies, targets := buildStage(t, repo, file)
			// go.mod and go.sum are copied by every Dockerfile first; the stage reads them whatever else it copies.
			copies = append(copies, filepath.ToSlash(filepath.Join(modDir, "go.mod")), filepath.ToSlash(filepath.Join(modDir, "go.sum")))
			args := append([]string{"list", "-deps", "-json=ImportPath,Dir,GoFiles,EmbedFiles"}, targets...)
			cmd := exec.Command("go", args...)
			cmd.Dir = filepath.Join(repo, modDir)
			cmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0", "GOFLAGS=-mod=readonly")
			raw, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list %v: %v", targets, err)
			}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			missing := map[string]bool{}
			for dec.More() {
				var p struct {
					ImportPath, Dir string
					GoFiles         []string
					EmbedFiles      []string
				}
				if err := dec.Decode(&p); err != nil {
					t.Fatal(err)
				}
				if p.ImportPath != modPath && !strings.HasPrefix(p.ImportPath, modPath+"/") {
					continue
				}
				rel, err := filepath.Rel(repo, p.Dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range p.EmbedFiles {
					if _, err := os.ReadFile(filepath.Join(p.Dir, f)); err != nil {
						t.Fatal(err)
					}
				}
				for _, f := range append(p.GoFiles, p.EmbedFiles...) {
					if path := filepath.ToSlash(filepath.Join(rel, f)); !covered(copies, path) {
						missing[filepath.ToSlash(rel)] = true
					}
				}
			}
			for dir := range missing {
				t.Errorf("%s builds %v, which needs %s/, but its build stage copies only %v: add a COPY for it", file, targets, dir, copies)
			}
		})
	}
}

// TestSeparateModuleImagesCopyTheirFiles: an image built from a module of its own (a Dockerfile beside a go.mod, such as
// extauthz/) copies that module's go.mod, go.sum and Go files, and the module has no package below its root that the
// Dockerfile would leave out.
func TestSeparateModuleImagesCopyTheirFiles(t *testing.T) {
	repo := root(t)
	b, err := os.ReadFile(filepath.Join(repo, ".github/workflows/release.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range regexp.MustCompile(`dockerfile:\s*([^\s,}]+)`).FindAllStringSubmatch(string(b), -1) {
		dir := filepath.Dir(m[1])
		if _, err := os.Stat(filepath.Join(repo, dir, "go.mod")); err != nil || dir == "." {
			continue
		}
		n++
		df, err := os.ReadFile(filepath.Join(repo, m[1]))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(df), "COPY "+dir+"/ ") {
			continue // the whole module directory is copied (tools/clearance-docs): nothing can be left out
		}
		for _, want := range []string{"COPY " + dir + "/go.mod " + dir + "/go.sum", "COPY " + dir + "/*.go"} {
			if !strings.Contains(string(df), want) {
				t.Errorf("%s: no %q", m[1], want)
			}
		}
		entries, err := os.ReadDir(filepath.Join(repo, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !e.IsDir() || e.Name() == "testdata" {
				continue
			}
			subs, _ := filepath.Glob(filepath.Join(repo, dir, e.Name(), "*.go"))
			if len(subs) > 0 {
				t.Errorf("%s: %s/%s has Go files the Dockerfile does not copy", m[1], dir, e.Name())
			}
		}
	}
	if n == 0 {
		t.Error("no separate-module image in the release matrix: did extauthz/Dockerfile leave it?")
	}
}
