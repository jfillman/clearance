// Package publicapi holds the test that keeps the public Go surface of the module narrow. It has no importable API.
//
// Stability: Internal.
package publicapi

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestPublicGoSurfaceIsTheAllowlist lists every importable (non-main) package outside internal/ and fails on any
// difference from tools/publicapi/allowlist.txt: a new public package is a decision, not a side effect.
func TestPublicGoSurfaceIsTheAllowlist(t *testing.T) {
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	root := strings.TrimSpace(string(top))
	list := exec.Command("go", "list", "-f", `{{if ne .Name "main"}}{{.ImportPath}}{{end}}`, "./...")
	list.Dir = root
	out, err := list.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	got := map[string]bool{}
	for _, p := range strings.Fields(string(out)) {
		if !strings.Contains(p, "/internal/") {
			got[p] = true
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "tools", "publicapi", "allowlist.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			want[l] = true
		}
	}
	var added, removed []string
	for p := range got {
		if !want[p] {
			added = append(added, p)
		}
	}
	for p := range want {
		if !got[p] {
			removed = append(removed, p)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	if len(added) > 0 {
		t.Errorf("importable packages outside internal/ that are not in tools/publicapi/allowlist.txt:\n  %s\n"+
			"Either move the package under internal/ (git mv, then fix the imports), or add it to the allowlist and give it a\n"+
			"stability statement (Stable, Beta or Internal, as docs/consumers.md uses them) in its package comment or doc.go.",
			strings.Join(added, "\n  "))
	}
	if len(removed) > 0 {
		t.Errorf("tools/publicapi/allowlist.txt names packages that no longer exist outside internal/ (or are main packages):\n  %s\n"+
			"Remove them from the allowlist.", strings.Join(removed, "\n  "))
	}
}
