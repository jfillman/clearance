package kinds

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/describe"
)

func mustParse(t *testing.T, m map[string]any) *Compiled {
	t.Helper()
	c, err := parseMap(m)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// SDK-9: a rule that does not compile, or is not a boolean, or names a class opclass.json does not list, refuses the
// kind, naming the kind and the rule.
func TestParseRefusesCELThatDoesNotCompileAndUnknownClasses(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(m map[string]any)
		want string
	}{
		"a syntax error":      {func(m map[string]any) { at(m, "itemRules", 0)["when"] = "item.op ==" }, "db:drop"},
		"an undeclared name":  {func(m map[string]any) { at(m, "itemRules", 0)["when"] = "nosuch.op == 'x'" }, "db:drop"},
		"an unknown function": {func(m map[string]any) { at(m, "changeRules", 1)["when"] = "bogus(change)" }, "db:many"},
		"not a boolean":       {func(m map[string]any) { at(m, "itemRules", 0)["when"] = "1 + 1" }, "db:drop"},
		"a bad library call":  {func(m map[string]any) { at(m, "itemRules", 1)["when"] = "glob(1, 2)" }, "db:index"},
		"a bad consistency":   {func(m map[string]any) { at(m, "consistency", 0)["expr"] = "size(" }, "db:engine"},
		"a class not in opclass.json": {func(m map[string]any) {
			at(m, "itemRules", 0)["class"] = []any{"made-up"}
		}, "made-up"},
		"the class none": {func(m map[string]any) { at(m, "itemRules", 0)["class"] = []any{"none"} }, "none"},
	} {
		_, err := parseMap(with(tc.mut))
		var ke *Error
		if !errors.As(err, &ke) || ke.Code != "DG-KIND" {
			t.Errorf("%s: want DG-KIND, got %v", name, err)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: the error does not name %q: %v", name, tc.want, err)
		}
		if strings.Contains(name, "compile") || strings.Contains(name, "error") || strings.Contains(name, "undeclared") {
			if !strings.Contains(err.Error(), "io.example.db-migration") {
				t.Errorf("%s: the error does not name the kind: %v", name, err)
			}
		}
	}
	// The unbroken kind, and every class the mapping lists, still parse.
	for _, cl := range []string{"availability", "privilege", "data-integrity", "security-boundary", "credential-exposure", "model-change"} {
		if _, err := parseMap(with(func(m map[string]any) { at(m, "itemRules", 0)["class"] = []any{cl} })); err != nil {
			t.Errorf("class %s: %v", cl, err)
		}
	}
}

func evalDesc(t *testing.T, mut func(d map[string]any)) *describe.Description {
	t.Helper()
	m := fixtureDescription()
	if mut != nil {
		mut(m)
	}
	d, err := describe.Parse(m)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestEvaluateTiersItemsAndTheChange(t *testing.T) {
	c := mustParse(t, pack())
	// A drop: the item rule gives 3 and names its class.
	ev, err := c.Evaluate(evalDesc(t, nil))
	if err != nil || ev.Tier != 3 || strings.Join(ev.Rules(), ",") != "db:drop" || strings.Join(ev.Classes(), ",") != "data-integrity" {
		t.Fatalf("%+v %v", ev, err)
	}
	// An item no rule fires on has the default tier.
	ev, err = c.Evaluate(evalDesc(t, func(d map[string]any) {
		d["items"] = []any{map[string]any{"type": "table", "id": "public.users", "op": "update", "attrs": map[string]any{"rows": 3}}}
	}))
	if err != nil || ev.Tier != 1 || len(ev.Rules()) != 0 {
		t.Fatalf("%+v %v", ev, err)
	}
	// A change rule that raises by one with a floor of 2 lifts a tier-1 change to 2.
	ev, err = c.Evaluate(evalDesc(t, func(d map[string]any) {
		d["subject"].(map[string]any)["facts"] = map[string]any{"engine": "postgres", "targeted": true}
		d["items"] = []any{map[string]any{"type": "table", "id": "t", "op": "create"}}
	}))
	if err != nil || ev.Tier != 2 || strings.Join(ev.Rules(), ",") != "db:targeted" || ev.Change[0].Tier != 2 {
		t.Fatalf("%+v %v", ev, err)
	}
	// A rule raises but never lowers: a tier-3 change stays at 3.
	ev, _ = c.Evaluate(evalDesc(t, func(d map[string]any) {
		d["subject"].(map[string]any)["facts"] = map[string]any{"engine": "mysql", "targeted": true}
	}))
	if ev.Tier != 3 {
		t.Fatalf("%+v", ev)
	}
}

func TestARuleThatErrorsAtRunTimeRaisesToTier3(t *testing.T) {
	// An item rule that errors raises its item, with the change rules quiet.
	m := with(func(m map[string]any) {
		at(m, "itemRules", 1)["when"] = "item.attrs.missing == 1" // no such key: a CEL error on an index item
		at(m, "itemRules", 1)["tier"] = 1
	})
	ev, err := mustParse(t, m).Evaluate(evalDesc(t, func(d map[string]any) {
		d["items"] = []any{map[string]any{"type": "index", "id": "i", "op": "create"}}
	}))
	if err != nil || ev.Items[0].Tier != 3 || ev.Tier != 3 || ev.Items[0].Firing[0].Error == "" || len(ev.Change) != 0 {
		t.Fatalf("an item rule error: %+v %v", ev, err)
	}
	// A change rule that errors raises the change, though every item is tier 1.
	m = with(func(m map[string]any) {
		at(m, "changeRules", 1)["when"] = "change.nope.deeper"
	})
	ev, err = mustParse(t, m).Evaluate(evalDesc(t, func(d map[string]any) {
		d["items"] = []any{map[string]any{"type": "index", "id": "i", "op": "create"}}
	}))
	if err != nil || ev.Items[0].Tier != 2 || ev.Tier != 3 || len(ev.Change) != 1 || ev.Change[0].Error == "" {
		t.Fatalf("a change rule error: %+v %v", ev, err)
	}
}

// A rule cut off at the cost limit raises to tier 3 like any other error: it never reads as "the rule did not fire".
func TestARuleOverItsCostLimitRaisesToTier3(t *testing.T) {
	fields := make([]any, 400)
	for i := range fields {
		fields[i] = fmt.Sprintf("/f%d", i)
	}
	m := with(func(m map[string]any) {
		at(m, "itemRules", 0)["when"] = "item.fields.exists(x, item.fields.exists(y, item.fields[0] + x + y == ''))"
		at(m, "itemRules", 0)["tier"] = 1
	})
	ev, err := mustParse(t, m).Evaluate(evalDesc(t, func(d map[string]any) {
		d["items"] = []any{map[string]any{"type": "table", "id": "t", "op": "update", "fields": fields}}
	}))
	if err != nil || ev.Tier != 3 || len(ev.Items[0].Firing) == 0 || !strings.Contains(ev.Items[0].Firing[0].Error, "cost limit exceeded") {
		t.Fatalf("%+v %v", ev, err)
	}
}

func TestConsistencyAndBindingRefuse(t *testing.T) {
	c := mustParse(t, with(func(m map[string]any) {
		at(m, "consistency", 0)["expr"] = "change.subject.facts.engine == 'postgres'"
	}))
	_, err := c.Evaluate(evalDesc(t, func(d map[string]any) { d["subject"].(map[string]any)["facts"] = map[string]any{"engine": "mysql"} }))
	var e *Error
	if !errors.As(err, &e) || e.Code != "DG-CONSISTENCY" || !strings.Contains(e.Msg, "the engine is named") {
		t.Fatalf("%v", err)
	}
	_, err = c.Evaluate(evalDesc(t, func(d map[string]any) { d["items"] = []any{map[string]any{"type": "view", "id": "v", "op": "create"}} }))
	if !errors.As(err, &e) || e.Code != "DG-UNBOUND" {
		t.Fatalf("%v", err)
	}
}

// manifest-tree's tiers are still the core's Go; terraform-plan's are its rules (SDK-6), and its fixtures pass.
func TestBuiltinKindsAreTheCoresCode(t *testing.T) {
	c, err := Builtin(ManifestTree)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Evaluate(&describe.Description{}); !errors.Is(err, ErrBuiltin) {
		t.Fatalf("%s: %v", ManifestTree, err)
	}
	tf, err := Builtin(TerraformPlan)
	if err != nil {
		t.Fatal(err)
	}
	if tf.Builtin || len(tf.ItemRules) == 0 || len(tf.Tests) == 0 {
		t.Fatalf("terraform-plan is a kind with rules and fixtures: %+v", tf.Kind)
	}
	for _, r := range tf.RunTests() {
		if !r.OK() {
			t.Errorf("terraform-plan fixture %s: %s", r.Name, r.Problem)
		}
	}
}

func TestFixtureTests(t *testing.T) {
	c := mustParse(t, pack())
	if rs := c.RunTests(); len(rs) != 1 || !rs[0].OK() {
		t.Fatalf("%+v", rs)
	}
	bad := map[string]map[string]any{
		"a wrong tier":       {"tier": 2},
		"a wrong rule":       {"tier": 3, "rules": []any{"db:index"}},
		"an extra rule":      {"tier": 3, "rules": []any{"db:drop", "db:many"}},
		"a refusal not made": {"refused": "DG-UNBOUND"},
	}
	for name, expect := range bad {
		c := mustParse(t, with(func(m map[string]any) { at(m, "tests", 0)["expect"] = expect }))
		if rs := c.RunTests(); rs[0].OK() {
			t.Errorf("%s: the fixture passed", name)
		}
	}
	// A refusal fixture passes when the description is refused with that code.
	c = mustParse(t, with(func(m map[string]any) {
		ts := m["tests"].([]any)
		d := fixtureDescription()
		d["items"] = []any{map[string]any{"type": "view", "id": "v", "op": "create"}}
		d["subject"].(map[string]any)["kind"] = "io.example.db-migration"
		m["tests"] = append(ts, map[string]any{"name": "an unlisted type", "description": d, "expect": map[string]any{"refused": "DG-UNBOUND"}})
	}))
	for _, r := range c.RunTests() {
		if !r.OK() {
			t.Errorf("%+v", r)
		}
	}
}

// A negated glob on a bad pattern list must not clear: the rule errors and fires at tier 3 (it was a boolean that let
// "not protected -> tier 1" fire).
func TestANegatedGlobOnABadListDoesNotLowerTheTier(t *testing.T) {
	m := with(func(m map[string]any) {
		r := at(m, "itemRules", 1)
		r["when"] = `!glob(item.id, ["prod/*", change.target.nope])` // change.target.nope is absent: a bad element
		r["tier"] = 1
	})
	ev, err := mustParse(t, m).Evaluate(evalDesc(t, func(d map[string]any) {
		d["items"] = []any{map[string]any{"type": "index", "id": "prod/db", "op": "create"}}
	}))
	if err != nil || ev.Tier != 3 || ev.Items[0].Firing[0].Error == "" {
		t.Fatalf("%+v %v", ev, err)
	}
}
