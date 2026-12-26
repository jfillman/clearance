package generic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/describe"
)

// The fold and the comparison (SDK-11). Keys and digests are short stand-ins: the engine compares strings.

var (
	tbl   = ItemKey{"versioned", "1"}
	view  = ItemKey{"repeatable", "accounts_view"}
	other = ItemKey{"versioned", "2"}
)

var whole = Scope{Whole: true}

func snap(m map[ItemKey]map[string]string) Snapshot { return Snapshot(m) }

func addrs(ds []Difference) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, d.Address())
	}
	return out
}

func mustFold(t *testing.T, inv Snapshot, chain ...AppliedChange) Expected {
	t.Helper()
	exp, err := Fold(inv, chain)
	if err != nil {
		t.Fatal(err)
	}
	return exp
}

func mustDrift(t *testing.T, base, got Snapshot, before, during []AppliedChange) (drift, later []Difference) {
	t.Helper()
	drift, later, err := Drift(base, got, before, during)
	if err != nil {
		t.Fatal(err)
	}
	return drift, later
}

func TestReadbackValueDigests(t *testing.T) {
	fields := []ValueField{{Pointer: "/checksum"}, {Pointer: "/password", Sensitive: true}, {Pointer: "/owner"}}
	got, err := ValueDigests(fields, map[string]any{"/checksum": "abc", "/password": "hunter2", "/undeclared": 1})
	if err != nil {
		t.Fatal(err)
	}
	if got["/password"] != Present {
		t.Fatalf("a sensitive field is presence only, got %q", got["/password"])
	}
	if strings.Contains(strings.Join(mapValues(got), ","), "hunter2") {
		t.Fatal("a sensitive value reached the digests")
	}
	if _, ok := got["/owner"]; ok {
		t.Fatal("a declared field the values lack is absent")
	}
	if _, ok := got["/undeclared"]; ok {
		t.Fatal("an undeclared field is not value-checked")
	}
	again, _ := ValueDigests(fields, map[string]any{"/checksum": "abc"})
	if len(got["/checksum"]) != 64 || again["/checksum"] != got["/checksum"] {
		t.Fatalf("the digest is the sha256 of the canonical value, stable: %q %q", got["/checksum"], again["/checksum"])
	}
	if _, err := ValueDigests([]ValueField{{Pointer: "checksum"}}, nil); err == nil {
		t.Fatal("a field that is not a JSON pointer is refused")
	}
}

func mapValues(m map[string]string) []string {
	out := []string{}
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// Done when 1, in the engine: a field this change declared with another value is a digest-mismatch; an item nobody
// cleared (a migration applied by hand) is untraced-apply.
func TestReadbackMismatchAndUntraced(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}})
	self := AppliedChange{ID: "ch-a", Seq: 10, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "create",
		ValueDigests: map[string]string{"/checksum": "t1"}}}}
	exp := mustFold(t, inv, self)

	if f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}, tbl: {"/checksum": "t1"}}), whole); !f.Clean() {
		t.Fatalf("the readback matches: %+v", f)
	}
	f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}, tbl: {"/checksum": "tX"},
		other: {"/checksum": "o1"}}), whole)
	if got := addrs(f.Mismatch); !reflect.DeepEqual(got, []string{"versioned/1#/checksum"}) {
		t.Fatalf("mismatch %v", got)
	}
	if got := addrs(f.Untraced); !reflect.DeepEqual(got, []string{"versioned/2"}) {
		t.Fatalf("untraced %v", got)
	}
	// An edit to an item only the inventory explains is untraced, not this change's mismatch.
	f = Compare("ch-a", exp, snap(map[ItemKey]map[string]string{view: {"/checksum": "vX"}, tbl: {"/checksum": "t1"}}), whole)
	if len(f.Mismatch) != 0 || !reflect.DeepEqual(addrs(f.Untraced), []string{"repeatable/accounts_view#/checksum"}) {
		t.Fatalf("%+v", f)
	}
	// This change's created item missing is this change's mismatch.
	f = Compare("ch-a", exp, snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}}), whole)
	if !reflect.DeepEqual(addrs(f.Mismatch), []string{"versioned/1"}) || f.Mismatch[0].Expected != Present {
		t.Fatalf("%+v", f)
	}
}

// Done when 2 (negative): a change cleared and applied between another's hold and readback causes no exception in
// either: each folds the other.
func TestReadbackChangeInBetweenIsFolded(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}})
	a := AppliedChange{ID: "ch-a", Seq: 20, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "t1"}}}}
	b := AppliedChange{ID: "ch-b", Seq: 15, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: "update", ValueDigests: map[string]string{"/checksum": "v1"}},
		{Type: other.Type, ID: other.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "o1"}}}}
	after := snap(map[ItemKey]map[string]string{view: {"/checksum": "v1"}, tbl: {"/checksum": "t1"}, other: {"/checksum": "o1"}})
	// a's readback: b was applied after a's hold and before a's apply (chain order b, a).
	if f := Compare("ch-a", mustFold(t, inv, b, a), after, whole); !f.Clean() {
		t.Fatalf("a: %+v", f)
	}
	// b's readback after both (b's inventory is the same pre-apply state).
	if f := Compare("ch-b", mustFold(t, inv, b, a), after, whole); !f.Clean() {
		t.Fatalf("b: %+v", f)
	}
	// Without b folded, a would see b's items as untraced: the fold is what explains them.
	if f := Compare("ch-a", mustFold(t, inv, a), after, whole); len(f.Untraced) != 2 || len(f.Mismatch) != 0 {
		t.Fatalf("unfolded: %+v", f)
	}
}

// Done when 3 (negative): a later cleared change to one field leaves the object's other declared fields checked
// against the inventory, so a stray edit to one of them is still reported.
func TestReadbackLaterChangeMovesOnlyItsField(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0", "/owner": "w0"}})
	later := AppliedChange{ID: "ch-b", Seq: 30, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: "update",
		ValueDigests: map[string]string{"/checksum": "v1"}}}}
	exp := mustFold(t, inv, later)
	if e := exp[view]; e.Fields["/owner"] != (FieldExpect{"w0", Inventory}) || e.Fields["/checksum"] != (FieldExpect{"v1", "ch-b"}) {
		t.Fatalf("fold %+v", e)
	}
	if f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{view: {"/checksum": "v1", "/owner": "w0"}}), whole); !f.Clean() {
		t.Fatalf("%+v", f)
	}
	f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{view: {"/checksum": "v1", "/owner": "wX"}}), whole)
	if !reflect.DeepEqual(addrs(f.Untraced), []string{"repeatable/accounts_view#/owner"}) || f.Untraced[0].Expected != Present || f.Untraced[0].Observed != Differs {
		t.Fatalf("%+v", f)
	}
	// The same with this change's own field: its expectation is kept under a later change to another field.
	self := AppliedChange{ID: "ch-a", Seq: 25, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: "update",
		ValueDigests: map[string]string{"/owner": "w1"}}}}
	f = Compare("ch-a", mustFold(t, inv, self, later), snap(map[ItemKey]map[string]string{view: {"/checksum": "v1", "/owner": "w0"}}), whole)
	if !reflect.DeepEqual(addrs(f.Mismatch), []string{"repeatable/accounts_view#/owner"}) || len(f.Untraced) != 0 {
		t.Fatalf("%+v", f)
	}
}

// Done when 4: a later cleared change that deletes this change's created item is expected absent, not reported.
func TestReadbackLaterDeleteIsExpectedAbsent(t *testing.T) {
	self := AppliedChange{ID: "ch-a", Seq: 40, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "t1"}}}}
	del := AppliedChange{ID: "ch-b", Seq: 41, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "delete"}}}
	exp := mustFold(t, Snapshot{}, self, del)
	if f := Compare("ch-a", exp, Snapshot{}, whole); !f.Clean() {
		t.Fatalf("%+v", f)
	}
	// And the item still there after the delete is not this change's to file: the delete's own readback reports it.
	if f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t1"}}), whole); !f.Clean() {
		t.Fatalf("%+v", f)
	}
	if f := Compare("ch-b", exp, snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t1"}}), whole); !reflect.DeepEqual(addrs(f.Mismatch), []string{"versioned/1"}) {
		t.Fatalf("the deleting change's own readback: %+v", f)
	}
}

// A replace sets the item's fields to its own; a sensitive field compares by presence.
func TestReadbackReplaceAndSensitive(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t0", "/owner": "w0"}})
	self := AppliedChange{ID: "ch-a", Seq: 5, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "replace",
		ValueDigests: map[string]string{"/checksum": "t1", "/password": Present}}}}
	exp := mustFold(t, inv, self)
	// /owner is a field the target kept (or filled) that the replace did not declare: not value-checked. The missing
	// sensitive field is this change's mismatch.
	f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t1", "/owner": "w0"}}), whole)
	if got := addrs(f.Mismatch); !reflect.DeepEqual(got, []string{"versioned/1#/password"}) || len(f.Untraced) != 0 {
		t.Fatalf("mismatch %v %+v", got, f)
	}
	if f := Compare("ch-a", exp, snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t1", "/password": Present}}), whole); !f.Clean() {
		t.Fatalf("%+v", f)
	}
}

// Only applied changes are passed in, in chain order: an unordered chain is refused, never folded.
func TestReadbackFoldRefusesUnorderedChain(t *testing.T) {
	a := AppliedChange{ID: "ch-a", Seq: 9}
	b := AppliedChange{ID: "ch-b", Seq: 9}
	if _, err := Fold(Snapshot{}, []AppliedChange{a, b}); !errors.Is(err, ErrUnorderedChain) {
		t.Fatalf("got %v", err)
	}
	bad := AppliedChange{ID: "ch-a", Seq: 1, Items: []AppliedItem{{Type: "t", ID: "i", Op: "move"}}}
	if _, err := Fold(Snapshot{}, []AppliedChange{bad}); err == nil {
		t.Fatal("an unknown op is refused")
	}
}

func TestReadbackExceptionBody(t *testing.T) {
	ds := []Difference{{Item: tbl, Pointer: "/checksum", Expected: "t1", Observed: "tX", By: "ch-a"}, {Item: other, Observed: Present}}
	b, err := Body("digest-mismatch", ds)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.Addresses, []string{"versioned/1#/checksum", "versioned/2"}) || len(b.Expected) != 64 || b.Expected == b.Observed {
		t.Fatalf("%+v", b)
	}
	if !strings.Contains(b.Detail, "versioned/1#/checksum expected sha256:t1, found sha256:tX") || !strings.Contains(b.Detail, "versioned/2 expected absent, found present") {
		t.Fatalf("detail %q", b.Detail)
	}
	if _, err := Body("drift", nil); err == nil {
		t.Fatal("an exception names a difference")
	}
}

// Finding (b): a field another folded change set and the readback contradicts is that change's to report, never this
// change's untraced-apply; the other change's own readback files it as its digest-mismatch.
func TestReadbackAnotherChangesFieldIsLeftToThatChange(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0", "/owner": "w0"}})
	self := AppliedChange{ID: "ch-a", Seq: 1, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "t1"}}}}
	other := AppliedChange{ID: "ch-b", Seq: 2, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: "update", ValueDigests: map[string]string{"/checksum": "v1"}}}}
	exp := mustFold(t, inv, self, other)
	got := snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t1"}, view: {"/checksum": "vX", "/owner": "w0"}})
	if f := Compare("ch-a", exp, got, whole); !f.Clean() {
		t.Fatalf("filed by the wrong change: %+v", f)
	}
	if f := Compare("ch-b", exp, got, whole); !reflect.DeepEqual(addrs(f.Mismatch), []string{"repeatable/accounts_view#/checksum"}) || len(f.Untraced) != 0 {
		t.Fatalf("the change that set it: %+v", f)
	}
	// A drift run records it and names that change: its readback becomes the baseline, so it is not left out.
	drift, later := mustDrift(t, inv, got, []AppliedChange{self, other}, nil)
	if !reflect.DeepEqual(addrs(drift), []string{"repeatable/accounts_view#/checksum"}) || drift[0].By != "ch-b" || len(later) != 0 {
		t.Fatalf("drift %+v, later %+v", drift, later)
	}
	if b, err := Body("drift", drift); err != nil || !strings.Contains(b.Detail, "expected sha256:v1, found sha256:vX (expectation set by ch-b)") {
		t.Fatalf("detail %q %v", b.Detail, err)
	}
}

// A change applied during a drift run's readback may be in it or not: a value from before it or the one it sets is left
// to the next run. Anything else is drift now, though the change's apply may since have put it right.
func TestDriftLeavesAChangeAppliedDuringTheReadback(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0", "/owner": "w0"}, other: {"/checksum": "o0"}})
	during := AppliedChange{ID: "ch-a", Seq: 5, Items: []AppliedItem{
		{Type: tbl.Type, ID: tbl.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "t1"}},
		{Type: view.Type, ID: view.ID, Op: "update", ValueDigests: map[string]string{"/checksum": "v1"}},
		{Type: other.Type, ID: other.ID, Op: "delete"}}}
	done := map[ItemKey]map[string]string{view: {"/checksum": "v1", "/owner": "w0"}, tbl: {"/checksum": "t1"}}
	with := func(k ItemKey, fs map[string]string) Snapshot {
		m := map[ItemKey]map[string]string{}
		for k, v := range done {
			m[k] = v
		}
		if m[k] = fs; fs == nil {
			delete(m, k)
		}
		return snap(m)
	}
	for name, c := range map[string]struct {
		got          Snapshot
		drift, later []string
	}{
		"not in the readback yet": {inv, nil, []string{"repeatable/accounts_view#/checksum", "versioned/1", "versioned/2"}},
		"in the readback":         {snap(done), nil, nil},
		"a part of it":            {with(view, map[string]string{"/checksum": "v0", "/owner": "w0"}), nil, []string{"repeatable/accounts_view#/checksum"}},
		"another field changed":   {with(view, map[string]string{"/checksum": "v1", "/owner": "wX"}), []string{"repeatable/accounts_view#/owner"}, nil},
		"a third value":           {with(view, map[string]string{"/checksum": "vX", "/owner": "w0"}), []string{"repeatable/accounts_view#/checksum"}, nil},
		"an updated item gone":    {with(view, nil), []string{"repeatable/accounts_view"}, nil},
		// Before the change the item is not there, after it the field has another value.
		"a created item with a third value": {with(tbl, map[string]string{"/checksum": "tX"}), []string{"versioned/1#/checksum"}, nil},
		// Before the change the field has another value, after it the item is not there.
		"a deleted item with a third value": {with(other, map[string]string{"/checksum": "oX"}), []string{"versioned/2#/checksum"}, []string{"versioned/2"}},
		"a deleted item still there":        {with(other, map[string]string{"/checksum": "o0"}), nil, []string{"versioned/2"}},
	} {
		drift, later := mustDrift(t, inv, c.got, nil, []AppliedChange{during})
		if fmt.Sprint(addrs(drift)) != fmt.Sprint(c.drift) || fmt.Sprint(addrs(later)) != fmt.Sprint(c.later) {
			t.Errorf("%s: drift %v, later %v; want %v, %v", name, addrs(drift), addrs(later), c.drift, c.later)
		}
		// The same change, recorded before the readback began, explains only what it sets.
		drift, later = mustDrift(t, inv, c.got, []AppliedChange{during}, nil)
		if len(later) != 0 || (len(drift) == 0) != (name == "in the readback") {
			t.Errorf("%s, applied before: drift %v, later %v", name, addrs(drift), addrs(later))
		}
	}
}

// A replace may delete the item and create it again: a readback in the middle finds it gone. Only a replace explains
// that, only during the readback, and only that the item is gone.
func TestDriftDuringAReplace(t *testing.T) {
	base := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}})
	at := func(v string) Snapshot { return snap(map[ItemKey]map[string]string{view: {"/checksum": v}}) }
	op := func(op string) []AppliedChange {
		return []AppliedChange{{ID: "ch-a", Seq: 5, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: op, ValueDigests: map[string]string{"/checksum": "v1"}}}}}
	}
	item, field := []string{"repeatable/accounts_view"}, []string{"repeatable/accounts_view#/checksum"}
	for _, c := range []struct {
		name           string
		got            Snapshot
		before, during []AppliedChange
		drift, later   []string
	}{
		{"replaced and gone", Snapshot{}, nil, op("replace"), nil, item},
		{"updated and gone", Snapshot{}, nil, op("update"), item, nil},
		{"created and gone", Snapshot{}, nil, op("create"), item, nil},
		{"replaced, not yet", at("v0"), nil, op("replace"), nil, field},
		{"replaced, done", at("v1"), nil, op("replace"), nil, nil},
		{"replaced, a third value", at("vX"), nil, op("replace"), field, nil},
		{"replaced before the readback and gone", Snapshot{}, op("replace"), nil, item, nil},
	} {
		drift, later := mustDrift(t, base, c.got, c.before, c.during)
		if fmt.Sprint(addrs(drift)) != fmt.Sprint(c.drift) || fmt.Sprint(addrs(later)) != fmt.Sprint(c.later) {
			t.Errorf("%s: drift %v, later %v; want %v, %v", c.name, addrs(drift), addrs(later), c.drift, c.later)
		}
	}
	// The next run: its baseline is the readback that found the item gone, and it folds the replace again.
	if drift, _ := mustDrift(t, Snapshot{}, Snapshot{}, op("replace"), nil); !reflect.DeepEqual(addrs(drift), item) || drift[0].By != "ch-a" {
		t.Errorf("still gone in the next run: %+v", drift)
	}
	if drift, later := mustDrift(t, Snapshot{}, at("v1"), op("replace"), nil); len(drift)+len(later) != 0 {
		t.Errorf("back in the next run: %+v %+v", drift, later)
	}
}

// Of several changes applied during the readback, the target may show the state after any of them.
func TestDriftKnowsEveryStateOfSeveralChanges(t *testing.T) {
	set := func(id string, seq int64, v string) AppliedChange {
		return AppliedChange{ID: id, Seq: seq, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: "update", ValueDigests: map[string]string{"/checksum": v}}}}
	}
	at := func(v string) Snapshot { return snap(map[ItemKey]map[string]string{view: {"/checksum": v}}) }
	// ch-a was applied before the readback and is applied again during it: v0 is no longer explained, by anything.
	before, during := []AppliedChange{set("ch-a", 5, "v1")}, []AppliedChange{set("ch-b", 7, "v2"), set("ch-a", 9, "v1"), set("ch-c", 11, "v3")}
	for v, want := range map[string][2]int{"v1": {0, 1}, "v2": {0, 1}, "v3": {0, 0}, "v0": {1, 0}, "vX": {1, 0}} {
		drift, later := mustDrift(t, at("v0"), at(v), before, during)
		if len(drift) != want[0] || len(later) != want[1] {
			t.Errorf("%s: drift %+v, later %+v; want %v", v, drift, later, want)
		}
	}
	if _, _, err := Drift(at("v0"), at("v0"), during, before); !errors.Is(err, ErrUnorderedChain) {
		t.Errorf("out of order: %v", err)
	}
}

// Not whole (inventory: dryRun): an item outside the described ones is not compared.
func TestReadbackPartialScopeIgnoresUnknownItems(t *testing.T) {
	self := AppliedChange{ID: "ch-a", Seq: 1, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "t1"}}}}
	exp := mustFold(t, Snapshot{}, self)
	got := snap(map[ItemKey]map[string]string{tbl: {"/checksum": "t1"}, other: {"/checksum": "o1"}})
	if f := Compare("ch-a", exp, got, Scope{}); !f.Clean() {
		t.Fatalf("%+v", f)
	}
	if f := Compare("ch-a", exp, got, whole); len(f.Untraced) != 1 {
		t.Fatalf("%+v", f)
	}
}

const readbackGate = `apiVersion: clearance.gate/v1
provider: example-ci
kind: {name: com.example.thing}
target: {scope: s, environment: prod, app: a}
describe:
  input: out.json
  items: output.items
  map: {type: "'t'", id: entry.id, op: "'update'", values: "{'/v': entry.v, '/secret': has(entry.secret) ? dyn('present') : null, '/gone': null}"%s}
readback:
  input: out.json
  items: output.items
  map: {type: "'t'", id: entry.id, values: "{'/v': entry.v}"}
%s`

func TestReadbackConfigAndValues(t *testing.T) {
	if _, err := Parse([]byte(fmt.Sprintf(readbackGate, "", ""))); err != nil {
		t.Fatalf("a readback block parses: %v", err)
	}
	if _, err := Parse([]byte(fmt.Sprintf(readbackGate, "", "  inventory: dryRun\n"))); err == nil {
		t.Fatal("dryRun without describe.map.before parsed")
	}
	if _, err := Parse([]byte(fmt.Sprintf(readbackGate, `, before: "{'/v': entry.v}"`, ""))); err == nil {
		t.Fatal("describe.map.before without inventory dryRun parsed")
	}
	if _, err := Parse([]byte(fmt.Sprintf(readbackGate, `, before: "{'/v': entry.v}"`, "  inventory: dryRun\n"))); err != nil {
		t.Fatalf("dryRun with before: %v", err)
	}
	if _, err := Parse([]byte(fmt.Sprintf(readbackGate, "", "  inventory: later\n"))); err == nil {
		t.Fatal("an unknown inventory parsed")
	}
	dir := t.TempDir()
	g, err := Parse([]byte(fmt.Sprintf(readbackGate, "", "")))
	if err != nil {
		t.Fatal(err)
	}
	g.Dir = dir
	os.WriteFile(filepath.Join(dir, "out.json"), []byte(`{"items": [{"id": "x", "v": 1, "secret": "hunter2"}, {"id": "y", "v": 2}]}`), 0o644)
	items, _, err := g.mapItems(map[string]any{"items": []any{map[string]any{"id": "x", "v": int64(1), "secret": "hunter2"}}})
	if err != nil {
		t.Fatal(err)
	}
	vd := items[0].ValueDigests
	if vd["/secret"] != describe.ValuePresent || len(vd["/v"]) != 64 || len(vd) != 2 {
		t.Fatalf("value digests %v", vd)
	}
	snap, err := g.Readback(context.Background(), nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 2 || snap[ItemKey{"t", "x"}]["/v"] != vd["/v"] {
		t.Fatalf("readback %v (describe gave %v)", snap, vd)
	}
}

// A pointer the configuration marks sensitive is sent as "present" or not at all, whatever the CEL gives: the field,
// one under it and one that contains it, in the after-values and in the readback.
func TestReadbackSensitivePointerRefusesAValue(t *testing.T) {
	const secret = "hunter2"
	for _, ptr := range []string{"/secret", "/secret/token", ""} {
		g, err := Parse([]byte(fmt.Sprintf(readbackGate, "", "")))
		if err != nil {
			t.Fatal(err)
		}
		// The fixture maps /secret to "present"; these mark a pointer it maps to a value (/v, 1).
		switch ptr {
		case "/secret":
			g.Config.Sensitive = []string{"/v"}
		case "/secret/token":
			g.Config.Sensitive = []string{"/v/token"} // /v contains it
		default:
			g.Config.Sensitive = []string{"/secret"} // present passes
		}
		g.Dir = t.TempDir()
		os.WriteFile(filepath.Join(g.Dir, "out.json"), []byte(`{"items": [{"id": "x", "v": "`+secret+`", "secret": "s"}]}`), 0o644)
		_, _, derr := g.mapItems(map[string]any{"items": []any{map[string]any{"id": "x", "v": secret, "secret": "s"}}})
		_, rerr := g.Readback(context.Background(), nil, io.Discard)
		for what, err := range map[string]error{"describe": derr, "readback": rerr} {
			if ptr == "" {
				if err != nil {
					t.Errorf("%s: %q as present: %v", what, g.Config.Sensitive, err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), "nothing is sent") || strings.Contains(err.Error(), secret) {
				t.Errorf("%s with %q marked: %v", what, g.Config.Sensitive, err)
			}
		}
	}
}

// CheckedValues lists what the readback compared in expectations this change set, and nothing else: not a field the
// change did not declare, not an item the inventory explains, and not a value a later change set again.
func TestCheckedValuesAreThisChangesOwn(t *testing.T) {
	inv := snap(map[ItemKey]map[string]string{view: {"/checksum": "v0"}, tbl: {"/checksum": "t0", "/owner": "w0"}})
	self := AppliedChange{ID: "ch-a", Seq: 5, Items: []AppliedItem{
		{Type: tbl.Type, ID: tbl.ID, Op: "update", ValueDigests: map[string]string{"/checksum": "t1", "/password": Present, "/size": "s1"}},
		{Type: other.Type, ID: other.ID, Op: "create", ValueDigests: map[string]string{"/checksum": "o1"}},
	}}
	later := AppliedChange{ID: "ch-b", Seq: 6, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "update",
		ValueDigests: map[string]string{"/size": "s2"}}}}
	exp := mustFold(t, inv, self, later)
	list := func(who string, got Snapshot) []string {
		out := []string{}
		for _, c := range CheckedValues(who, exp, got) {
			out = append(out, fmt.Sprintf("%s#%s presence=%t matched=%t", c.Item, c.Pointer, c.Presence, c.Matched))
		}
		return out
	}
	got := snap(map[ItemKey]map[string]string{view: {"/checksum": "vX"}, tbl: {"/checksum": "tX", "/owner": "w9", "/password": Present, "/size": "s2"}})
	want := []string{"versioned/1#/checksum presence=false matched=false", "versioned/1#/password presence=true matched=true",
		"versioned/2#/checksum presence=false matched=false"} // versioned/2 is not there
	if l := list("ch-a", got); !reflect.DeepEqual(l, want) {
		t.Errorf("ch-a checked\n%s\nwant\n%s", strings.Join(l, "\n"), strings.Join(want, "\n"))
	}
	if l := list("ch-b", got); !reflect.DeepEqual(l, []string{"versioned/1#/size presence=false matched=true"}) {
		t.Errorf("ch-b checked %v", l)
	}
	// An item a later change deleted is that change's: nothing of it was checked for this one.
	exp = mustFold(t, inv, self, AppliedChange{ID: "ch-c", Seq: 7, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "delete"}}})
	if l := list("ch-a", got); !reflect.DeepEqual(l, want[2:]) {
		t.Errorf("after a delete: %v", l)
	}
}

// A field the change holds as present is compared by presence whatever the readback gives for it: one that maps the
// field to its value has hashed a secret, and that digest is in no difference and so in no exception.
func TestAReadbackThatHashedASensitiveFieldKeepsTheDigest(t *testing.T) {
	const digest = "0f4a0000000000000000000000000000000000000000000000000000000000ff"
	self := AppliedChange{ID: "ch-a", Seq: 5, Items: []AppliedItem{{Type: tbl.Type, ID: tbl.ID, Op: "create",
		ValueDigests: map[string]string{"/checksum": "t1", "/password": Present}}}}
	exp := mustFold(t, Snapshot{}, self)
	got := snap(map[ItemKey]map[string]string{tbl: {"/checksum": "tX", "/password": digest}})
	f := Compare("ch-a", exp, got, whole)
	if a := addrs(f.Mismatch); !reflect.DeepEqual(a, []string{"versioned/1#/checksum"}) {
		t.Errorf("mismatch %v", a)
	}
	b, err := Body("digest-mismatch", f.Mismatch)
	if err != nil || strings.Contains(fmt.Sprintf("%+v", b), digest) {
		t.Errorf("the exception carries the secret's digest: %+v %v", b, err)
	}
	for _, c := range CheckedValues("ch-a", exp, got) {
		if c.Pointer == "/password" && (!c.Presence || !c.Matched) {
			t.Errorf("%+v", c)
		}
	}
}

// Readback says which of its two steps failed: the command, or reading what it gave.
func TestReadbackErrorNamesTheStep(t *testing.T) {
	g, err := Parse([]byte(fmt.Sprintf(readbackGate, "", "")))
	if err != nil {
		t.Fatal(err)
	}
	g.Dir = t.TempDir()
	g.Config.Readback.Command, g.Config.Readback.Input = []string{"read-it"}, ""
	run := func(out string, err error) Runner {
		return func(context.Context, string, []string, io.Writer) ([]byte, error) { return []byte(out), err }
	}
	var ce *CommandError
	if _, err := g.Readback(context.Background(), run(`{"items": []}`, errors.New("exit status 1")), io.Discard); !errors.As(err, &ce) {
		t.Errorf("a failed command: %v", err)
	}
	if _, err := g.Readback(context.Background(), run(`not json`, nil), io.Discard); err == nil || errors.As(err, &ce) {
		t.Errorf("an unreadable output: %v", err)
	}
}

// A field no folded change declares is compared by its digest, and what is reported of it is the same whatever the
// value: the whole exception body (addresses, detail and the two hashes) for one secret is the body for another, so
// nothing in it can be recomputed from a guess. The same holds for a field that appeared or went away.
func TestAnUndeclaredFieldIsReportedWithoutItsDigest(t *testing.T) {
	digest := func(v string) string {
		m, err := ValueDigests([]ValueField{{Pointer: "/v"}}, map[string]any{"/v": v})
		if err != nil {
			t.Fatal(err)
		}
		return m["/v"]
	}
	const addr = "repeatable/accounts_view#/password"
	item := func(d string) Snapshot {
		m := map[string]string{"/checksum": "v1"}
		if d != "" {
			m["/password"] = d
		}
		return snap(map[ItemKey]map[string]string{view: m})
	}
	none := func(string) string { return "" }
	// The change sets another field of the same item.
	change := AppliedChange{ID: "ch-a", Seq: 1, Items: []AppliedItem{{Type: view.Type, ID: view.ID, Op: "update", ValueDigests: map[string]string{"/checksum": "v1"}}}}
	for name, c := range map[string]struct {
		was, is  func(secret string) string
		observed string
		says     string
	}{
		"changed":  {func(s string) string { return digest("old " + s) }, digest, Differs, addr + " its value differs"},
		"appeared": {none, digest, Present, addr + " expected absent, found present"},
		"gone":     {digest, none, "", addr + " expected present, found absent"},
	} {
		for _, what := range []string{"untraced-apply", "drift"} {
			t.Run(name+" "+what, func(t *testing.T) {
				var bodies []ExceptionBody
				for _, secret := range []string{"hunter2", "hunter3"} {
					exp, got := mustFold(t, item(c.was(secret)), change), item(c.is(secret))
					ds := Compare("ch-a", exp, got, whole).Untraced
					if what == "drift" {
						ds, _ = mustDrift(t, item(c.was(secret)), got, []AppliedChange{change}, nil)
					}
					if len(ds) != 1 || ds[0].Address() != addr || ds[0].Observed != c.observed {
						t.Fatalf("the difference: %+v", ds)
					}
					b, err := Body(what, ds)
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(b.Detail, c.says) {
						t.Errorf("detail %q, want %q", b.Detail, c.says)
					}
					bodies = append(bodies, b)
				}
				if !reflect.DeepEqual(bodies[0], bodies[1]) {
					t.Errorf("the body depends on the value:\n%+v\n%+v", bodies[0], bodies[1])
				}
			})
		}
	}
	// The same value is no difference.
	same := item(digest("hunter2"))
	if ds, _ := mustDrift(t, same, same, []AppliedChange{change}, nil); len(ds) != 0 {
		t.Errorf("the same value: %+v", ds)
	}
	// A field that is mapped to its presence since the baseline was made is reported, and the baseline's digest is not.
	if ds, _ := mustDrift(t, same, item(Present), []AppliedChange{change}, nil); len(ds) != 1 || ds[0].Expected != Present || ds[0].Observed != Differs {
		t.Errorf("mapped to its presence since: %+v", ds)
	}
	// A field a change declares with a digest keeps it, also in what a drift run leaves to the next; an undeclared field
	// of the same item is drift now, without one.
	drift, later := mustDrift(t, snap(map[ItemKey]map[string]string{view: {"/checksum": "v0", "/password": digest("hunter2")}}),
		snap(map[ItemKey]map[string]string{view: {"/checksum": "v0", "/password": digest("hunter3")}}), nil, []AppliedChange{change})
	if len(later) != 1 || later[0].Expected != "v1" || later[0].Observed != "v0" {
		t.Errorf("later %+v", later)
	}
	if len(drift) != 1 || drift[0].Expected != Present || drift[0].Observed != Differs {
		t.Errorf("drift %+v", drift)
	}
}
