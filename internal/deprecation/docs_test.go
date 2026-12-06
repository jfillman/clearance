package deprecation

import (
	"os"
	"regexp"
	"sort"
	"testing"
)

// TestDocsTableMatchesRegistry holds docs/deprecations.md and the registry to the same set of ids.
func TestDocsTableMatchesRegistry(t *testing.T) {
	b, err := os.ReadFile("../../docs/deprecations.md")
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\|\\s*`?(D-[a-z0-9-]+)`?\\s*\\|").FindAllStringSubmatch(string(b), -1) {
		if docs[m[1]] {
			t.Errorf("docs table lists %s twice", m[1])
		}
		docs[m[1]] = true
	}
	reg := map[string]bool{}
	for _, it := range Default.All() {
		reg[it.ID] = true
	}
	var diff []string
	for id := range reg {
		if !docs[id] {
			diff = append(diff, id+" is in the registry but not in docs/deprecations.md")
		}
	}
	for id := range docs {
		if !reg[id] {
			diff = append(diff, id+" is in docs/deprecations.md but not in the registry")
		}
	}
	sort.Strings(diff)
	for _, d := range diff {
		t.Error(d)
	}
}
