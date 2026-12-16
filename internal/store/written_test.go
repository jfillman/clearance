package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every record kind the source names (a tool literal of an event, or a Tool... or Kind... constant with a dotted name) is
// in the kind label's vocabulary: a new kind that is not would be counted as tool.call.
func TestWrittenKindsCoverTheSource(t *testing.T) {
	rx := regexp.MustCompile(`(?:"tool":\s*|\b(?:rec|record)\(|\b(?:Tool|Kind)\w*\s*=\s*|nil, )"([a-z]+(?:\.[a-z-]+)+)"`)
	found := map[string]string{}
	for _, dir := range []string{"core", "decide", "definitions", "evidence", "gate", "ledger", "packet", "provenance", "server", "store/pg"} {
		err := filepath.WalkDir(filepath.Join("..", filepath.FromSlash(dir)), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "chaingen") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range rx.FindAllStringSubmatch(string(b), -1) {
				found[m[1]] = p
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(found) < 40 {
		t.Fatalf("the scan found only %d kinds: %v", len(found), found)
	}
	for k, p := range found {
		if !writtenKinds[k] {
			t.Errorf("%s writes %q, which writtenKinds does not list", p, k)
		}
	}
}
