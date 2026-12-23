// Package namecheck is N-7's guard against new Hangar names in Clearance: a product other teams install must not grow
// its first install's platform names. It fails on any Hangar name (hangar.io, hangarplatform, "Hangar " as a word) in a
// tracked file beyond what its allowlist gives that file, as a number of lines. There are two allowlists, in the same
// format:
//
//   - allow.txt: the code, charts and everything else outside the docs, the changelog and the test fixtures (the legacy
//     defaults and the references that existed when the guard was added);
//   - allow-docs.txt: every file under docs/ and README.md (SEP-1), test-like files included.
//
// CHANGELOG.md and changes/ are history and are not scanned. A new line that names Hangar fails. Removing one fails too
// until the allowlist is tightened (run with NAMECHECK_UPDATE=1 to rewrite both files, and say why in the PR), so a
// stale high count cannot hide a later regression; so does an entry for a file that no longer exists. A legacy default
// that must stay goes through internal/product, never as a new literal.
//
// The test logs the totals ("namecheck: total ...") for the weekly meter: run it with -v to see them.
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

// isDoc: the files allow-docs.txt covers.
func isDoc(path string) bool {
	return strings.HasPrefix(path, "docs/") || path == "README.md"
}

// excluded: documentation, history and test fixtures, which allow.txt does not cover (the docs have allow-docs.txt).
func excluded(path string) bool {
	base := filepath.Base(path)
	switch {
	case isDoc(path), path == "CHANGELOG.md", strings.HasPrefix(path, "changes/") && path != "changes/README.md", path == "mkdocs.yml":
		return true
	case strings.HasSuffix(path, "_test.go"), strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py"),
		strings.Contains(path, "/testdata/"), strings.HasPrefix(path, "testdata/"), strings.Contains(path, "/tests/"), strings.HasPrefix(path, "tests/"):
		return true
	case path == "internal/tools/namecheck/allow.txt", path == "internal/tools/namecheck/allow-docs.txt":
		return true
	}
	return false
}

// lists: each allowlist with the files it covers.
var lists = []struct {
	file, name, header string
	covers             func(string) bool
}{
	{"allow.txt", "code", "# N-7: the files allowed to name Hangar (hangar.io, hangarplatform, \"Hangar \") outside the docs, the changelog and\n" +
		"# the test fixtures, with the number of lines each may hold. The legacy defaults (internal/product) and the\n" +
		"# references that predate the guard. Only ever shrink it: a new Hangar name goes through internal/product.\n",
		func(p string) bool { return !excluded(p) }},
	{"allow-docs.txt", "docs", "# SEP-1: the docs (every file under docs/, and README.md) allowed to name Hangar (hangar.io, hangarplatform,\n" +
		"# \"Hangar \"), with the number of lines each may hold. Only ever shrink it: a doc that is reworded lowers its count\n" +
		"# in the same PR; a new mention is reworded, not added here.\n",
		isDoc},
}

func root(t *testing.T) string {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("git rev-parse --show-toplevel (the guard cannot run without git): %v", err)
	}
	return strings.TrimSpace(string(out))
}

// tracked: the repository's tracked files that exist in the working tree.
func tracked(t *testing.T, top string) map[string]bool {
	// Read the git index itself, so the test cache keys on it: the listing below comes from a subprocess, which go test
	// does not record, and a newly tracked file must not be hidden by a cached pass.
	if idx, err := exec.Command("git", "-C", top, "rev-parse", "--path-format=absolute", "--git-path", "index").Output(); err == nil {
		_, _ = os.ReadFile(strings.TrimSpace(string(idx)))
	}
	out, err := exec.Command("git", "-C", top, "ls-files", "-z").Output()
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, p := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if p == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(top, p)); err != nil {
			continue // a deleted, unstaged file
		}
		files[p] = true
	}
	return files
}

// counts: the number of lines naming Hangar in each file of files that covers selects; scanned is how many it read.
func counts(t *testing.T, top string, files map[string]bool, covers func(string) bool) (got map[string]int, scanned int) {
	got = map[string]int{}
	for p := range files {
		if !covers(p) {
			continue
		}
		if fi, err := os.Stat(filepath.Join(top, p)); err != nil || !fi.Mode().IsRegular() {
			continue // a submodule, or a symlink to a directory: no text of its own
		}
		b, err := os.ReadFile(filepath.Join(top, p))
		if err != nil {
			t.Fatal(err)
		}
		scanned++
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
	return got, scanned
}

func readAllow(t *testing.T, name string) map[string]int {
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return parseAllow(t, name, string(b))
}

func parseAllow(t *testing.T, name, text string) map[string]int {
	out := map[string]int{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		n, err := strconv.Atoi(f[len(f)-1])
		if len(f) != 2 || err != nil || n < 1 {
			t.Fatalf("%s: %q is not <path> <lines>", name, line)
		}
		if _, dup := out[f[0]]; dup {
			t.Fatalf("%s: %s is listed twice", name, f[0])
		}
		out[f[0]] = n
	}
	return out
}

// compare: every problem with an allowlist against the measured counts. files is the set of tracked files, covers the
// allowlist's scope.
func compare(name string, got, allow map[string]int, files map[string]bool, covers func(string) bool) []string {
	var errs []string
	for p, n := range got {
		if n > allow[p] {
			errs = append(errs, fmt.Sprintf("%s: %d line(s) name Hangar, %d allowed by %s: a new Hangar name (reword it, or use internal/product in code)", p, n, allow[p], name))
		}
	}
	for p, n := range allow {
		switch {
		case !files[p]:
			errs = append(errs, fmt.Sprintf("%s lists %s, which is no longer in the repository: remove the line", name, p))
		case !covers(p):
			errs = append(errs, fmt.Sprintf("%s lists %s, which it does not cover: remove the line", name, p))
		case got[p] < n:
			errs = append(errs, fmt.Sprintf("%s: %s allows %d line(s), %d remain: tighten it (NAMECHECK_UPDATE=1 go test ./internal/tools/namecheck)", p, name, n, got[p]))
		}
	}
	sort.Strings(errs)
	return errs
}

func TestNoNewHangarNames(t *testing.T) {
	top := root(t)
	files := tracked(t, top)
	var summary []string
	for _, l := range lists {
		got, scanned := counts(t, top, files, l.covers)
		if scanned < 10 || l.name == "code" && scanned < 100 {
			t.Fatalf("%s: only %d files scanned: the listing is not the repository", l.file, scanned)
		}
		total := 0
		for _, n := range got {
			total += n
		}
		summary = append(summary, fmt.Sprintf("%s=%d lines in %d files", l.name, total, len(got)))
		if os.Getenv("NAMECHECK_UPDATE") == "1" {
			var b strings.Builder
			b.WriteString(l.header)
			paths := make([]string, 0, len(got))
			for p := range got {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				fmt.Fprintf(&b, "%s %d\n", p, got[p])
			}
			if err := os.WriteFile(l.file, []byte(b.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		for _, e := range compare(l.file, got, readAllow(t, l.file), files, l.covers) {
			t.Error(e)
		}
	}
	// The weekly meter reads this line from CI's verbose run of the package.
	t.Logf("namecheck: total %s", strings.Join(summary, ", "))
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
	if !isDoc("docs/gate.md") || !isDoc("docs/spikes/x/x_test.go") || !isDoc("README.md") || isDoc("CHANGELOG.md") ||
		isDoc("changes/added/x.md") || isDoc("internal/decide/CEL_DIFFERENCES.md") {
		t.Error("the docs allowlist does not cover what the package says")
	}
}

// Each kind of drift is an error: a count above the allowance, a count below it (stale), a path that is gone, and a
// path outside the list's scope.
func TestCompareCatchesDrift(t *testing.T) {
	files := map[string]bool{"docs/a.md": true, "docs/b.md": true, "docs/c.md": true, "main.go": true}
	allow := parseAllow(t, "allow-docs.txt", "# header\ndocs/a.md 2\ndocs/b.md 3\ndocs/gone.md 1\nmain.go 1\n")
	got := map[string]int{"docs/a.md": 3, "docs/b.md": 1, "docs/c.md": 1}
	errs := compare("allow-docs.txt", got, allow, files, isDoc)
	want := []string{
		"docs/a.md: 3 line(s) name Hangar, 2 allowed",
		"docs/b.md: allow-docs.txt allows 3 line(s), 1 remain",
		"docs/c.md: 1 line(s) name Hangar, 0 allowed",
		"lists docs/gone.md, which is no longer in the repository",
		"lists main.go, which it does not cover",
	}
	if len(errs) != len(want) {
		t.Fatalf("got %d errors, want %d: %q", len(errs), len(want), errs)
	}
	for _, w := range want {
		found := false
		for _, e := range errs {
			found = found || strings.Contains(e, w)
		}
		if !found {
			t.Errorf("no error says %q: %q", w, errs)
		}
	}
	if errs := compare("allow-docs.txt", map[string]int{"docs/a.md": 2}, map[string]int{"docs/a.md": 2}, files, isDoc); len(errs) != 0 {
		t.Errorf("an exact allowance is an error: %q", errs)
	}
}
