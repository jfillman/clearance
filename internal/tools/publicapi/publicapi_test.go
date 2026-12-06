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
	// The module root is where go.mod is: no git needed, so the guard also runs from a source tarball.
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	mod := strings.TrimSpace(string(gomod))
	if err != nil || mod == "" || mod == os.DevNull {
		t.Fatalf("go env GOMOD: no module found (%v)", err)
	}
	root := filepath.Dir(mod)
	// go list sees only the files that build for one GOOS, so a package whose files all carry another platform's
	// build constraint would be missed. List the module for each platform it ships for.
	got := map[string]bool{}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		list := exec.Command("go", "list", "-f", `{{if ne .Name "main"}}{{.ImportPath}}{{end}}`, "./...")
		list.Dir = root
		list.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := list.Output()
		if err != nil {
			t.Fatalf("go list (GOOS=%s): %v", goos, err)
		}
		for _, p := range strings.Fields(string(out)) {
			if !strings.Contains(p, "/internal/") {
				got[p] = true
			}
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
