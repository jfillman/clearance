package review_test

import (
	"reflect"
	"testing"

	"github.com/jfillman/clearance/internal/review"
)

// A launcher runs the agent on the first model its definition lists, so a change of the first one is tier 2 however it came about.
func TestAChangeOfTheFirstModelIsAChangeInAuthority(t *testing.T) {
	const field = "profile.models"
	none := []review.Change{{Field: "definition", Change: "no change in authority", Tier: 0}}
	added := func(m string) review.Change { return review.Change{Field: field, Change: "added " + m, Tier: 2} }
	removed := func(m string) review.Change { return review.Change{Field: field, Change: "removed " + m, Tier: 1} }
	first := func(was, is string) review.Change {
		return review.Change{Field: field, Change: "first model changed from " + was + " to " + is, Tier: 2}
	}
	for _, c := range []struct {
		name     string
		old, new []any
		tier     int
		want     []review.Change
	}{
		{"unchanged", list("a", "b"), list("a", "b"), 0, none},
		{"reordered, another first", list("a", "b", "c"), list("b", "a", "c"), 2, []review.Change{first("a", "b")}},
		{"reordered, the same first", list("a", "b", "c"), list("a", "c", "b"), 0, none},
		{"the first removed", list("a", "b"), list("b"), 2, []review.Change{removed("a"), first("a", "b")}},
		{"another removed", list("a", "b"), list("a"), 1, []review.Change{removed("b")}},
		{"another removed, another first", list("a", "b", "c"), list("b", "a"), 2, []review.Change{removed("c"), first("a", "b")}},
		{"added in front", list("a"), list("b", "a"), 2, []review.Change{added("b"), first("a", "b")}},
		{"added at the end", list("a"), list("a", "b"), 2, []review.Change{added("b")}},
		{"added at the end, another first", list("a", "b"), list("b", "a", "c"), 2, []review.Change{added("c"), first("a", "b")}},
		{"one model, unchanged", list("a"), list("a"), 0, none},
		{"one model, replaced", list("a"), list("b"), 2, []review.Change{added("b"), removed("a"), first("a", "b")}},
		{"the only one removed", list("a"), list(), 1, []review.Change{removed("a")}},
		{"the list dropped", list("a"), nil, 1, []review.Change{removed("a")}},
		{"none, then one", list(), list("a"), 2, []review.Change{added("a")}},
		{"none", list(), list(), 0, none},
		{"no list, then an empty one", nil, list(), 0, none},
	} {
		t.Run(c.name, func(t *testing.T) {
			with := func(models []any) map[string]any {
				d := Doc(t, nil)
				p := d["profile"].(map[string]any)
				if delete(p, "models"); models != nil {
					p["models"] = models
				}
				return d
			}
			if tier, ch := classify(with(c.old), with(c.new)); tier != c.tier || !reflect.DeepEqual(ch, c.want) {
				t.Errorf("tier %d, changes %v; want %d, %v", tier, ch, c.tier, c.want)
			}
		})
	}
}
