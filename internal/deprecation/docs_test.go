package deprecation

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// An entry announced in a release that is not out yet has no dates. The release's section in CHANGELOG.md is the sign
// that it has a day: then the entry names it.
func TestAReleasedItemHasItsDates(t *testing.T) {
	b, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range Default.All() {
		released := strings.Contains(string(b), "\n## ["+strings.TrimPrefix(it.DeprecatedIn, "v")+"] ")
		if released && (it.DeprecatedOn.IsZero() || it.RemoveAfter.IsZero()) {
			t.Errorf("%s: %s is released: set DeprecatedOn to its date and RemoveAfter 90 days later, here and in docs/deprecations.md",
				it.ID, it.DeprecatedIn)
		}
	}
}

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
