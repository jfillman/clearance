package deprecation

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// shortNotice are entries published before this test with a date a day or two under 90 days after their release.
var shortNotice = map[string]bool{"D-wait-job-fixed-name": true, LegacyGateKeys: true}

// An entry's release may have had no day when the entry was written. Once CHANGELOG.md has the release's section, the
// entry has its removal date, and that date is at least 90 days after the section's, so that a late release is noticed.
func TestAReleasedItemHasItsDates(t *testing.T) {
	b, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	dated := 0
	for _, it := range Default.All() {
		version := regexp.QuoteMeta(strings.TrimPrefix(it.DeprecatedIn, "v"))
		section := regexp.MustCompile(`(?m)^## \[` + version + `\](?: - (\d{4}-\d{2}-\d{2}))?`).FindStringSubmatch(string(b))
		if section == nil {
			continue // not released yet
		}
		if it.RemoveAfter.IsZero() {
			t.Errorf("%s: %s is released: set RemoveAfter, here and in docs/deprecations.md", it.ID, it.DeprecatedIn)
		}
		if section[1] == "" {
			continue
		}
		day, err := time.Parse(time.DateOnly, section[1])
		if err != nil {
			t.Fatalf("CHANGELOG.md: the date of %s: %v", it.DeprecatedIn, err)
		}
		dated++
		if earliest := day.AddDate(0, 0, 90); it.RemoveAfter.Before(earliest) && !shortNotice[it.ID] {
			t.Errorf("%s: %s was released on %s: RemoveAfter %s is under 90 days later; make it %s or later, here and in docs/deprecations.md",
				it.ID, it.DeprecatedIn, section[1], it.RemoveAfter.Format(time.DateOnly), earliest.Format(time.DateOnly))
		}
	}
	if dated == 0 {
		t.Fatal("no item's release has a dated section in CHANGELOG.md: the parser is out of date")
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
