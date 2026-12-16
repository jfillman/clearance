package review_test

// A trigger type Clearance does not know: accepted, unread, and any change to it is a change in authority.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/review"
)

const (
	manual   = `{"type": "manual"}`
	interval = `{"type": "interval", "every": "24h"}`
	event    = `{"type": "event", "source": "rabbitmq", "exchange": "x", "bindingKey": "k", "maxPerHour": 4}`
	answer   = `{"type": "answer", "keepFor": "72h", "maxRounds": 10}`
	capped   = `{"type": "answer", "keepFor": "72h", "maxPerHour": 4}`
)

// withTriggers is Base with these triggers, checked to load.
func withTriggers(t *testing.T, triggers ...string) map[string]any {
	t.Helper()
	d := Doc(t, map[string]any{"triggers": decode(t, `{"t": [`+strings.Join(triggers, ", ")+`]}`)["t"]})
	if got := validate(d, review.Options{}); len(got) != 0 {
		t.Fatalf("%v: %v", triggers, got)
	}
	return d
}

func TestAnyChangeToAnUnknownTriggerIsAChangeInAuthority(t *testing.T) {
	const none = "no change in authority"
	with := func(field string) string { return `{"type": "answer", ` + field + `}` }
	for _, c := range []struct {
		name     string
		old, new []string
		tier     int
		changes  int
	}{
		{"added", []string{manual}, []string{manual, answer}, 2, 1},
		{"removed", []string{manual, answer}, []string{manual}, 1, 1},
		{"unchanged", []string{answer}, []string{answer}, 0, 1},
		{"keys in another order", []string{answer}, []string{`{"maxRounds": 10, "keepFor": "72h", "type": "answer"}`}, 0, 1},
		{"keepFor longer", []string{answer}, []string{strings.Replace(answer, "72h", "96h", 1)}, 2, 2},
		{"keepFor shorter", []string{answer}, []string{strings.Replace(answer, "72h", "1h", 1)}, 2, 2},
		{"a field added", []string{answer}, []string{with(`"keepFor": "72h", "maxRounds": 10, "x": null`)}, 2, 2},
		{"a field removed", []string{answer}, []string{with(`"keepFor": "72h"`)}, 2, 2},
		{"type", []string{answer}, []string{strings.Replace(answer, "answer", "reply", 1)}, 2, 2},
		{"maxPerHour higher", []string{capped}, []string{strings.Replace(capped, "4", "5", 1)}, 2, 2},
		{"maxPerHour lower", []string{capped}, []string{strings.Replace(capped, "4", "3", 1)}, 2, 2},
		{"maxPerHour added", []string{with(`"keepFor": "72h"`)}, []string{capped}, 2, 2},
		{"maxPerHour removed", []string{capped}, []string{with(`"keepFor": "72h"`)}, 2, 2},
		{"a nested value", []string{with(`"a": {"b": [1, {"c": "x"}]}`)}, []string{with(`"a": {"b": [1, {"c": "y"}]}`)}, 2, 2},
		{"a nested list's order", []string{with(`"a": [1, 2]`)}, []string{with(`"a": [2, 1]`)}, 2, 2},
		{"1 to 1.0", []string{with(`"a": 1`)}, []string{with(`"a": 1.0`)}, 2, 2},
		{"1 to true", []string{with(`"a": 1`)}, []string{with(`"a": true`)}, 2, 2},
		{"the last digit of a large integer", []string{with(`"a": 9007199254740992`)}, []string{with(`"a": 9007199254740993`)}, 2, 2},
		{"reordered", []string{answer, manual, capped}, []string{capped, answer, manual}, 0, 1},
		{"repeated", []string{answer}, []string{answer, answer}, 2, 1},
		{"one of two equal ones removed", []string{answer, answer}, []string{answer}, 1, 1},
		{"one of two equal ones changed", []string{answer, answer}, []string{answer, capped}, 2, 2},
		{"a known type becomes an unknown one", []string{manual}, []string{answer}, 2, 2},
		{"an unknown type becomes a known one", []string{answer}, []string{manual}, 2, 2},
		{"changed beside unchanged known ones", []string{interval, answer, event}, []string{interval, capped, event}, 2, 2},
		{"unchanged beside a removed known one", []string{interval, answer}, []string{answer}, 1, 1},
		{"unchanged beside a lower cap on a known one", []string{event, answer}, []string{strings.Replace(event, "4", "3", 1), answer}, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			tier, ch := classify(withTriggers(t, c.old...), withTriggers(t, c.new...))
			if tier != c.tier || len(ch) != c.changes {
				t.Fatalf("tier %d, want %d, with %d reasons: %v", tier, c.tier, c.changes, ch)
			}
			if (tier == 0) != (ch[0].Change == none) {
				t.Fatal(ch)
			}
		})
	}
	// The reasons name the whole trigger, the added one first.
	_, ch := classify(withTriggers(t, answer), withTriggers(t, capped))
	if want := []review.Change{
		{Field: "triggers", Change: `added {"keepFor":"72h","maxPerHour":4,"type":"answer"}`, Tier: 2},
		{Field: "triggers", Change: `removed {"keepFor":"72h","maxRounds":10,"type":"answer"}`, Tier: 1},
	}; !reflect.DeepEqual(ch, want) {
		t.Fatalf("\n got %v\nwant %v", ch, want)
	}
	// A definition that lists no triggers has the manual one, and still does.
	bare := Doc(t, nil)
	delete(bare, "triggers")
	if tier, ch := classify(bare, withTriggers(t, manual, answer)); tier != 2 || len(ch) != 1 {
		t.Fatal(tier, ch)
	}
}

// triggerKey joins "k=v" with "|" and writes "1" and 1 alike, so with free fields two different triggers can share a
// key. Unknown triggers are compared as canonical JSON instead.
func TestUnknownTriggersThatShareATriggerKeyAreAChange(t *testing.T) {
	for _, c := range [][2]string{
		{`{"type": "answer", "a": "1|b=2"}`, `{"type": "answer", "a": "1", "b": "2"}`},
		{`{"type": "answer", "maxRounds": 10}`, `{"type": "answer", "maxRounds": "10"}`},
		{`{"type": "answer", "keepFor": null}`, `{"type": "answer", "keepFor": "None"}`},
		{`{"type": "answer", "maxPerHour": 4}`, `{"type": "answer", "maxPerHour": 1}`},
	} {
		if a, b := review.TriggerKey(decode(t, c[0])), review.TriggerKey(decode(t, c[1])); a != b {
			t.Fatalf("the pair shows nothing: its keys are %q and %q", a, b)
		}
		if tier, ch := classify(withTriggers(t, c[0]), withTriggers(t, c[1])); tier != 2 {
			t.Errorf("%s to %s: tier %d, want 2: %v", c[0], c[1], tier, ch)
		}
		// Both at once are two triggers, so dropping either is seen.
		if tier, ch := classify(withTriggers(t, c[0], c[1]), withTriggers(t, c[1])); tier != 1 {
			t.Errorf("%s dropped beside %s: tier %d, want 1: %v", c[0], c[1], tier, ch)
		}
	}
}

// A value with no canonical JSON is still compared exactly, and equal to itself.
func TestAnUnknownTriggerWithNoCanonicalFormIsStillCompared(t *testing.T) {
	deep := func(leaf string) map[string]any {
		var v any = leaf
		for range 600 {
			v = []any{v}
		}
		return Doc(t, map[string]any{"triggers": []any{map[string]any{"type": "answer", "a": v}}})
	}
	if tier, ch := classify(deep("x"), deep("x")); tier != 0 {
		t.Fatal(tier, fmt.Sprint(len(ch)))
	}
	if tier, _ := classify(deep("x"), deep("y")); tier != 2 {
		t.Fatal(tier)
	}
}
