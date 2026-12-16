package review_test

// A profile section Clearance does not read: it is accepted, and any change to it waits for a person.

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/jfillman/clearance/internal/review"
	"github.com/jfillman/clearance/schemas"
)

// withSections is Base without its sections, then with these, checked to load.
func withSections(t *testing.T, sections string) map[string]any {
	t.Helper()
	d := Doc(t, nil)
	p := d["profile"].(map[string]any)
	delete(p, "glidepath")
	maps.Copy(p, decode(t, sections))
	if got := validate(d, review.Options{}); len(got) != 0 {
		t.Fatalf("%s: %v", sections, got)
	}
	return d
}

const (
	noChange    = "no change in authority"
	unreadWhole = "; Clearance does not read this section"
)

func TestAnyChangeToASectionClearanceDoesNotReadIsAChangeInAuthority(t *testing.T) {
	ch := func(field, change string) []review.Change {
		return []review.Change{{Field: field, Change: change, Tier: 2}}
	}
	same := []review.Change{{Field: "definition", Change: noChange, Tier: 0}}
	for _, c := range []struct {
		name, old, new string
		want           []review.Change
	}{
		{"none", `{}`, `{}`, same},
		{"added", `{}`, `{"billing": {"cap": 5}}`, ch("profile.billing", "added"+unreadWhole)},
		{"added empty", `{}`, `{"billing": {}}`, ch("profile.billing", "added"+unreadWhole)},
		{"removed", `{"billing": {"cap": 5}}`, `{}`, ch("profile.billing", "removed"+unreadWhole)},
		{"unchanged", `{"billing": {"cap": 5}}`, `{"billing": {"cap": 5}}`, same},
		{"keys in another order", `{"billing": {"a": 1, "b": {"c": 2, "d": 3}}}`, `{"billing": {"b": {"d": 3, "c": 2}, "a": 1}}`, same},
		{"a field changed", `{"billing": {"cap": 5}}`, `{"billing": {"cap": 4}}`, ch("profile.billing", "changed"+unreadWhole)},
		{"a field added", `{"billing": {}}`, `{"billing": {"cap": null}}`, ch("profile.billing", "changed"+unreadWhole)},
		{"a nested value", `{"billing": {"a": [{"b": 1}]}}`, `{"billing": {"a": [{"b": 2}]}}`, ch("profile.billing", "changed"+unreadWhole)},
		{"a list's order", `{"billing": {"a": [1, 2]}}`, `{"billing": {"a": [2, 1]}}`, ch("profile.billing", "changed"+unreadWhole)},
		{"1 to \"1\"", `{"billing": {"a": 1}}`, `{"billing": {"a": "1"}}`, ch("profile.billing", "changed"+unreadWhole)},
		{"its apps list narrowed, when no bundle names it", `{"billing": {"apps": ["a", "b"]}}`, `{"billing": {"apps": ["a"]}}`,
			ch("profile.billing", "changed"+unreadWhole)},
		{"renamed", `{"billing": {"cap": 5}}`, `{"invoicing": {"cap": 5}}`,
			append(ch("profile.billing", "removed"+unreadWhole), ch("profile.invoicing", "added"+unreadWhole)...)},
	} {
		t.Run(c.name, func(t *testing.T) {
			tier, got := classify(withSections(t, c.old), withSections(t, c.new))
			if tier != c.want[0].Tier || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("tier %d\n got %v\nwant %v", tier, got, c.want)
			}
		})
	}
	// An unread change does not lower or hide what else changed.
	d := withSections(t, `{"billing": {"cap": 4}}`)
	d["profile"].(map[string]any)["tierCeiling"] = "T2"
	if tier, got := classify(withSections(t, `{"billing": {"cap": 5}}`), d); tier != 3 || len(got) != 2 {
		t.Fatal(tier, got)
	}
	// The old document is not validated: a section that was no object is still compared.
	old := withSections(t, `{}`)
	old["profile"].(map[string]any)["billing"] = "on"
	if tier, got := classify(old, withSections(t, `{"billing": {}}`)); tier != 2 {
		t.Fatal(tier, got)
	}
}

// The lab's bundle names the sections glidepath and airframe: their apps lists are read, their other fields are not.
func TestASectionABundleNamesKeepsItsAppsRuleAndHidesNothingElse(t *testing.T) {
	const unreadField = "; Clearance does not read this field of the section airframe"
	for _, c := range []struct {
		name, old, new string
		want           []review.Change
	}{
		{"an app added", `{"airframe": {"apps": ["a"]}}`, `{"airframe": {"apps": ["a", "b"]}}`, []review.Change{{Field: "profile.airframe.apps", Change: "added b", Tier: 3}}},
		{"an app removed", `{"airframe": {"apps": ["a", "b"]}}`, `{"airframe": {"apps": ["a"]}}`, []review.Change{{Field: "profile.airframe.apps", Change: "removed b", Tier: 1}}},
		{"the apps reordered", `{"airframe": {"apps": ["a", "b"]}}`, `{"airframe": {"apps": ["b", "a"]}}`, []review.Change{{Field: "definition", Change: noChange, Tier: 0}}},
		{"added with only apps", `{}`, `{"airframe": {"apps": ["a"]}}`, []review.Change{{Field: "profile.airframe.apps", Change: "added a", Tier: 3}}},
		{"another field unchanged", `{"airframe": {"apps": ["a"], "x": {"b": 1, "c": 2}}}`, `{"airframe": {"x": {"c": 2, "b": 1}, "apps": ["a"]}}`,
			[]review.Change{{Field: "definition", Change: noChange, Tier: 0}}},
		{"another field added", `{"airframe": {"apps": ["a"]}}`, `{"airframe": {"apps": ["a"], "proposeFlight": true}}`,
			[]review.Change{{Field: "profile.airframe.proposeFlight", Change: "added" + unreadField, Tier: 2}}},
		{"another field changed", `{"airframe": {"proposeFlight": true}}`, `{"airframe": {"proposeFlight": false}}`,
			[]review.Change{{Field: "profile.airframe.proposeFlight", Change: "changed" + unreadField, Tier: 2}}},
		{"another field removed", `{"airframe": {"apps": ["a"], "proposeFlight": false}}`, `{"airframe": {"apps": ["a"]}}`,
			[]review.Change{{Field: "profile.airframe.proposeFlight", Change: "removed" + unreadField, Tier: 2}}},
		{"removed with another field", `{"airframe": {"apps": ["a"], "proposeFlight": false}}`, `{}`, []review.Change{
			{Field: "profile.airframe.apps", Change: "removed a", Tier: 1}, {Field: "profile.airframe", Change: "section removed; a policy bundle may read that as no limit", Tier: 2},
			{Field: "profile.airframe.proposeFlight", Change: "removed" + unreadField, Tier: 2}}},
		{"apps no longer a list", `{"airframe": {"apps": []}}`, `{"airframe": {"apps": "*"}}`,
			[]review.Change{{Field: "profile.airframe.apps", Change: "added" + unreadField, Tier: 2}}},
		{"an app that is not a string", `{"airframe": {"apps": ["1"]}}`, `{"airframe": {"apps": [1]}}`,
			[]review.Change{{Field: "profile.airframe.apps", Change: "added" + unreadField, Tier: 2}}},
		// A section may be named like another section's field: the two are not one.
		{"a field moved to a section of its name", `{"airframe": {"x": {}}}`, `{"airframe": {}, "airframe.x": {}}`, []review.Change{
			{Field: "profile.airframe.x", Change: "removed" + unreadField, Tier: 2}, {Field: "profile.airframe.x", Change: "added" + unreadWhole, Tier: 2}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := 0
			for _, x := range c.want {
				want = max(want, x.Tier)
			}
			if tier, got := classify(withSections(t, c.old), withSections(t, c.new)); tier != want || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("tier %d, want %d\n got %v\nwant %v", tier, want, got, c.want)
			}
		})
	}
}

// A section a bundle names may be read as no limit when it, its apps list or every app in the list is gone, so each of
// those waits for a person, and so does turning one of them into another. Narrowing a list that stays non-empty does not.
func TestABundleSectionLeftWithNoAppsIsAChangeInAuthority(t *testing.T) {
	const why = "; a policy bundle may read that as no limit"
	removed := func(app string) review.Change {
		return review.Change{Field: "profile.airframe.apps", Change: "removed " + app, Tier: 1}
	}
	section := func(change string) review.Change {
		return review.Change{Field: "profile.airframe", Change: change + why, Tier: 2}
	}
	apps := func(change string) review.Change {
		return review.Change{Field: "profile.airframe.apps", Change: change + why, Tier: 2}
	}
	const one, two, empty, missing, none = `{"airframe": {"apps": ["a"]}}`, `{"airframe": {"apps": ["a", "b"]}}`,
		`{"airframe": {"apps": []}}`, `{"airframe": {}}`, `{}`
	for _, c := range []struct {
		name, old, new string
		tier           int
		want           []review.Change
	}{
		{"the section removed", one, none, 2, []review.Change{removed("a"), section("section removed")}},
		{"the list emptied", one, empty, 2, []review.Change{removed("a"), apps("listed -> empty")}},
		{"the apps key dropped", one, missing, 2, []review.Change{removed("a"), apps("listed -> missing")}},
		{"a missing apps key to an empty list", missing, empty, 2, []review.Change{apps("missing -> empty")}},
		{"an empty list to a missing apps key", empty, missing, 2, []review.Change{apps("empty -> missing")}},
		{"a section with an empty list removed", empty, none, 2, []review.Change{section("section removed")}},
		{"an empty section removed", missing, none, 2, []review.Change{section("section removed")}},
		{"a section added with an empty list", none, empty, 2, []review.Change{apps("missing -> empty")}},
		{"an empty section added", none, missing, 2, []review.Change{section("section added with no apps")}},
		{"one app fewer", two, one, 1, []review.Change{removed("b")}},
		{"one app more", one, two, 3, []review.Change{{Field: "profile.airframe.apps", Change: "added b", Tier: 3}}},
		{"an app added to an empty list", empty, one, 3, []review.Change{{Field: "profile.airframe.apps", Change: "added a", Tier: 3}}},
		{"an app added where the apps key was missing", missing, one, 3, []review.Change{{Field: "profile.airframe.apps", Change: "added a", Tier: 3}}},
		{"an empty list unchanged", empty, empty, 0, []review.Change{{Field: "definition", Change: noChange, Tier: 0}}},
		{"a missing apps key unchanged", missing, missing, 0, []review.Change{{Field: "definition", Change: noChange, Tier: 0}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if tier, got := classify(withSections(t, c.old), withSections(t, c.new)); tier != c.tier || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("tier %d, want %d\n got %v\nwant %v", tier, c.tier, got, c.want)
			}
		})
	}
}

// Every profile key the schema names is one the review compares, and only those.
func TestTheReviewReadsTheSectionsTheSchemaNames(t *testing.T) {
	var s struct {
		Properties struct {
			Profile struct {
				Properties map[string]any `json:"properties"`
			} `json:"profile"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schemas.AgentDefinitionV1, &s); err != nil {
		t.Fatal(err)
	}
	named, read := slices.Sorted(maps.Keys(s.Properties.Profile.Properties)), slices.Sorted(maps.Keys(review.ReadSections))
	if len(named) == 0 || !slices.Equal(named, read) {
		t.Fatalf("the schema names %v, the review reads %v", named, read)
	}
}
