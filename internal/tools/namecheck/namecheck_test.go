// Package namecheck is N-7's guard against new Hangar names in Clearance: a product other teams install must not grow
// its first install's platform names. It fails on any Hangar name (hangar.io, hangarplatform, "Hangar " as a word) in a
// tracked file outside the docs, the changelog and the test fixtures, beyond what allow.txt lists: the legacy defaults
// and the references that existed when the guard was added, each file with the number of lines it may hold.
//
// A new line that names Hangar fails. Removing one passes and asks for allow.txt to be tightened (run with
// NAMECHECK_UPDATE=1 to rewrite it, and say why in the PR). A legacy default that must stay goes through
// internal/product, never as a new literal.
package namecheck

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var hangarRx = regexp.MustCompile(`hangar\.io|hangarplatform|\bHangar `)

// excluded: documentation, history and test fixtures, which may name the platform the product came from.
func excluded(path string) bool {
	base := filepath.Base(path)
	switch {
	case strings.HasPrefix(path, "docs/"), path == "CHANGELOG.md", strings.HasPrefix(path, "changes/") && path != "changes/README.md", path == "mkdocs.yml":
		return true
	case strings.HasSuffix(path, "_test.go"), strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py"),
		strings.Contains(path, "/testdata/"), strings.HasPrefix(path, "testdata/"), strings.Contains(path, "/tests/"), strings.HasPrefix(path, "tests/"):
		return true
	case path == "internal/tools/namecheck/allow.txt":
		return true
	}
	return false
}

func root(t *testing.T) string {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func counts(t *testing.T, top string) map[string]int {
	// Read the git index itself, so the test cache keys on it: the listing below comes from a subprocess, which go test
	// does not record, and a newly tracked file must not be hidden by a cached pass.
	if idx, err := exec.Command("git", "-C", top, "rev-parse", "--path-format=absolute", "--git-path", "index").Output(); err == nil {
		_, _ = os.ReadFile(strings.TrimSpace(string(idx)))
	}
	out, err := exec.Command("git", "-C", top, "ls-files", "-z").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	files := 0
	for _, p := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if p == "" || excluded(p) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(top, p))
		if err != nil {
			continue // a deleted, unstaged file
		}
		files++
		if bytes.IndexByte(b, 0) >= 0 {
			continue // binary
		}
		n := 0
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			if hangarRx.Match(sc.Bytes()) {
				n++
			}
		}
		if n > 0 {
			got[p] = n
		}
	}
	if files < 100 {
		t.Fatalf("only %d files scanned: the listing is not the repository", files)
	}
	return got
}

func readAllow(t *testing.T) map[string]int {
	b, err := os.ReadFile("allow.txt")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		n, err := strconv.Atoi(f[len(f)-1])
		if len(f) != 2 || err != nil {
			t.Fatalf("allow.txt: %q is not <path> <lines>", line)
		}
		out[f[0]] = n
	}
	return out
}

func TestNoNewHangarNames(t *testing.T) {
	top := root(t)
	got := counts(t, top)
	if os.Getenv("NAMECHECK_UPDATE") == "1" {
		var b strings.Builder
		b.WriteString("# N-7: the files allowed to name Hangar (hangar.io, hangarplatform, \"Hangar \") outside the docs, the changelog and\n" +
			"# the test fixtures, with the number of lines each may hold. The legacy defaults (internal/product) and the\n" +
			"# references that predate the guard. Only ever shrink it: a new Hangar name goes through internal/product.\n")
		paths := make([]string, 0, len(got))
		for p := range got {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			fmt.Fprintf(&b, "%s %d\n", p, got[p])
		}
		if err := os.WriteFile("allow.txt", []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	allow := readAllow(t)
	for p, n := range got {
		if n > allow[p] {
			t.Errorf("%s: %d line(s) name Hangar, %d allowed: a new Hangar name (use internal/product, or a neutral name)", p, n, allow[p])
		}
	}
	for p, n := range allow {
		if got[p] < n {
			t.Errorf("%s: allow.txt allows %d line(s), %d remain: tighten allow.txt (NAMECHECK_UPDATE=1 go test ./internal/tools/namecheck)", p, n, got[p])
		}
	}
}

// The guard sees what it is meant to: a planted name in a scanned file is a match, an excluded path is not scanned.
func TestTheGuardIsNotVacuous(t *testing.T) {
	for _, s := range []string{`const g = "clearance.hangar.io"`, `"https://hangarplatform.dev/x"`, `"name": "Hangar Clearance"`} {
		if !hangarRx.MatchString(s) {
			t.Errorf("%s is not matched", s)
		}
	}
	for _, s := range []string{"hangar-prod", "a hangar", "Hangar-"} {
		if hangarRx.MatchString(s) {
			t.Errorf("%s is matched", s)
		}
	}
	if !excluded("docs/gate.md") || !excluded("internal/x/x_test.go") || !excluded("providers/argocd/crd/test_admission.py") ||
		excluded("internal/product/product.go") || excluded("charts/clearance/values.yaml") {
		t.Error("the exclusions are not what the package says")
	}
}
