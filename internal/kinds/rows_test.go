package kinds

// SDK-13: rule tables. Rows compile to the CEL rules they are (one evaluator), Format prints CEL back as rows only
// where the row gives the same CEL, and the schema and Parse agree on what a row is.

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/describe"
)

// rowPack is the example pack with its rules written as rows: the same tiers.
func rowPack() map[string]any {
	m := pack()
	delete(m, "itemRules")
	m["changeRules"] = []any{map[string]any{"name": "db:many", "when": "size(change.items) > 50", "tier": 2}}
	m["rows"] = []any{
		map[string]any{"name": "db:drop", "when": map[string]any{"type": []any{"table"}, "op": []any{"delete"}}, "tier": 3, "class": []any{"data-integrity"}},
		map[string]any{"name": "db:index", "when": map[string]any{"type": []any{"index"}}, "tier": 2},
		map[string]any{"name": "db:grant", "when": map[string]any{"type": []any{"grant.*"}}, "tier": 3, "class": []any{"privilege"}},
		map[string]any{"name": "db:targeted", "when": map[string]any{"fact": map[string]any{"targeted": true}}, "raise": 1, "floor": 2},
	}
	return m
}

func mustParseRows(t *testing.T, m map[string]any) *Compiled {
	t.Helper()
	raw, _ := json.Marshal(m)
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func describeItems(t *testing.T, facts map[string]any, items ...describe.Item) *describe.Description {
	t.Helper()
	d, err := describe.Parse(fixtureDescription())
	if err != nil {
		t.Fatal(err)
	}
	d.Items, d.Subject.Facts = items, facts
	return d
}

func TestRowsTierAsTheirCEL(t *testing.T) {
	rows, cel := mustParseRows(t, rowPack()), mustParseRows(t, pack())
	engine := map[string]any{"engine": "postgres"}
	targeted := map[string]any{"engine": "postgres", "targeted": true}
	for _, tc := range []struct {
		name  string
		facts map[string]any
		items []describe.Item
		tier  int
	}{
		{"a drop", engine, []describe.Item{{Type: "table", ID: "t", Op: "delete"}}, 3},
		{"a table update: the default", engine, []describe.Item{{Type: "table", ID: "t", Op: "update"}}, 1},
		{"an index", engine, []describe.Item{{Type: "index", ID: "i", Op: "create"}}, 2},
		{"a grant", engine, []describe.Item{{Type: "grant.select", ID: "g", Op: "create"}}, 3},
		{"targeted lifts the default to the floor", targeted, []describe.Item{{Type: "table", ID: "t", Op: "update"}}, 2},
		{"targeted lifts an index to 3", targeted, []describe.Item{{Type: "index", ID: "i", Op: "create"}}, 3},
		{"targeted false does not fire", map[string]any{"engine": "postgres", "targeted": false}, []describe.Item{{Type: "index", ID: "i", Op: "create"}}, 2},
	} {
		d := describeItems(t, tc.facts, tc.items...)
		er, err1 := rows.Evaluate(d)
		ec, err2 := cel.Evaluate(d)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: %v %v", tc.name, err1, err2)
		}
		if er.Tier != tc.tier || ec.Tier != tc.tier || !slices.Equal(er.Rules(), ec.Rules()) {
			t.Fatalf("%s: rows %d %v, CEL %d %v, want %d", tc.name, er.Tier, er.Rules(), ec.Tier, ec.Rules(), tc.tier)
		}
	}
	// The fixture tests run over the rows too.
	for _, r := range rows.RunTests() {
		if !r.OK() {
			t.Fatalf("%s: %s", r.Name, r.Problem)
		}
	}
}

func TestRowConditions(t *testing.T) {
	m := pack()
	delete(m, "itemRules")
	delete(m, "changeRules")
	m["defaultTier"] = 2
	m["itemTypes"] = []any{map[string]any{"type": "*", "attrs": map[string]any{"type": "object", "additionalProperties": false,
		"properties": map[string]any{"reason": map[string]any{"type": "string"}, "rows": map[string]any{"type": "integer"}}}}}
	m["tests"] = []any{}
	m["rows"] = []any{
		map[string]any{"name": "tag-only", "when": map[string]any{"op": []any{"update"}, "fieldsUnder": []any{"/tags", "/labels"}}, "tier": 1},
		map[string]any{"name": "big", "when": map[string]any{"attr": map[string]any{"rows": 1000}}, "tier": 3},
		map[string]any{"name": "requested", "when": map[string]any{"type": []any{"vm*"}, "attr": map[string]any{"reason": "by_request"}}, "raise": 1, "floor": 2},
	}
	k := mustParseRows(t, m)
	for _, tc := range []struct {
		name string
		it   describe.Item
		tier int
	}{
		{"every field under a prefix", describe.Item{Type: "a", ID: "1", Op: "update", Fields: []string{"/tags/x", "/labels"}}, 1},
		{"one field outside", describe.Item{Type: "a", ID: "1", Op: "update", Fields: []string{"/tags/x", "/size"}}, 2},
		{"no fields is not tag-only", describe.Item{Type: "a", ID: "1", Op: "update"}, 2},
		{"a token prefix is not under", describe.Item{Type: "a", ID: "1", Op: "update", Fields: []string{"/tagsx"}}, 2},
		{"a create is not an update", describe.Item{Type: "a", ID: "1", Op: "create", Fields: []string{"/tags"}}, 2},
		{"an attr equal", describe.Item{Type: "a", ID: "1", Op: "create", Attrs: map[string]any{"rows": 1000}}, 3},
		{"an attr not equal", describe.Item{Type: "a", ID: "1", Op: "create", Attrs: map[string]any{"rows": 999}}, 2},
		{"a raise row on a matching item", describe.Item{Type: "vm1", ID: "1", Op: "update", Fields: []string{"/tags"}, Attrs: map[string]any{"reason": "by_request"}}, 2},
		{"a raise row: the type must match too", describe.Item{Type: "db", ID: "1", Op: "update", Fields: []string{"/tags"}, Attrs: map[string]any{"reason": "by_request"}}, 1},
		{"a raise row: the attr absent", describe.Item{Type: "vm1", ID: "1", Op: "create"}, 2},
	} {
		ev, err := k.Evaluate(describeItems(t, map[string]any{"engine": "postgres"}, tc.it))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ev.Tier != tc.tier {
			t.Fatalf("%s: tier %d %v, want %d", tc.name, ev.Tier, ev.Rules(), tc.tier)
		}
	}
	// A fact the description leaves out does not match, and does not error (no tier 3 from a missing fact).
	ev, err := mustParseRows(t, rowPack()).Evaluate(describeItems(t, map[string]any{"engine": "postgres"}, describe.Item{Type: "table", ID: "t", Op: "update"}))
	if err != nil || ev.Tier != 1 || len(ev.Change) != 0 {
		t.Fatalf("a missing fact: %+v %v", ev, err)
	}
}

// A rule whose row Parse would refuse stays CEL, so what Format prints always parses.
func TestFormatKeepsTheCELOfARowParseRefuses(t *testing.T) {
	m := pack()
	m["itemRules"] = []any{map[string]any{"name": "db:read", "types": []any{"table"}, "when": `item.op in ["update", "read"]`, "tier": 3}}
	m["changeRules"] = []any{map[string]any{"name": "db:any-read", "when": `change.items.exists(i, i.op in ["read"])`, "raise": 1}}
	f := mustParseRows(t, m).Format()
	if len(f.Rows) != 0 || len(f.ItemRules) != 1 || len(f.ChangeRules) != 1 {
		t.Fatalf("rows %+v, item rules %+v, change rules %+v", f.Rows, f.ItemRules, f.ChangeRules)
	}
	raw, _ := json.Marshal(f)
	if _, err := Parse(raw); err != nil {
		t.Fatal(err)
	}
}

// Format prints the rules back as rows where the row compiles to the same CEL, and keeps the rest as CEL, so a
// formatted kind decides as the original does.
func TestFormatPrintsRowsBack(t *testing.T) {
	// A kind written as rows formats back to the same rows.
	rows := mustParseRows(t, rowPack())
	f := rows.Format()
	want := rows.Rows
	if len(f.Rows) != len(want) || len(f.ItemRules) != 0 || len(f.ChangeRules) != 1 {
		t.Fatalf("rows: %d rows, %d item rules, %d change rules", len(f.Rows), len(f.ItemRules), len(f.ChangeRules))
	}
	a, _ := json.Marshal(f.Rows)
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		t.Fatalf("formatted rows\n%s\nwant\n%s", a, b)
	}
	// CEL written exactly as a row compiles is read back as that row; other CEL stays CEL.
	m := pack()
	m["itemRules"] = []any{
		map[string]any{"name": "db:drop", "types": []any{"table"}, "when": `item.op in ["delete"]`, "tier": 3},
		map[string]any{"name": "db:index", "types": []any{"index"}, "when": "true", "tier": 2},
		map[string]any{"name": "db:grant", "types": []any{"grant.*"}, "when": "item.op == 'create'", "tier": 3},
	}
	m["changeRules"] = []any{
		map[string]any{"name": "db:targeted", "when": `has(change.subject.facts) && "targeted" in change.subject.facts && change.subject.facts["targeted"] == true`, "raise": 1, "floor": 2},
		map[string]any{"name": "db:many", "when": "size(change.items) > 50", "tier": 2},
	}
	k := mustParseRows(t, m)
	f = k.Format()
	var names []string
	for _, r := range f.Rows {
		names = append(names, r.Name)
	}
	if !slices.Equal(names, []string{"db:drop", "db:index", "db:targeted"}) || len(f.ItemRules) != 1 || f.ItemRules[0].Name != "db:grant" ||
		len(f.ChangeRules) != 1 || f.ChangeRules[0].Name != "db:many" {
		t.Fatalf("rows %v, item rules %+v, change rules %+v", names, f.ItemRules, f.ChangeRules)
	}
	// The formatted kind parses and decides as the original on every case.
	raw, _ := json.Marshal(f)
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, facts := range []map[string]any{{"engine": "postgres"}, {"engine": "postgres", "targeted": true}} {
		for _, it := range []describe.Item{{Type: "table", ID: "t", Op: "delete"}, {Type: "table", ID: "t", Op: "update"},
			{Type: "index", ID: "i", Op: "create"}, {Type: "grant.x", ID: "g", Op: "create"}, {Type: "grant.x", ID: "g", Op: "delete"}} {
			d := describeItems(t, facts, it)
			e1, _ := k.Evaluate(d)
			e2, _ := back.Evaluate(d)
			if e1.Tier != e2.Tier || !slices.Equal(e1.Rules(), e2.Rules()) {
				t.Fatalf("%v %+v: %d %v, formatted %d %v", facts, it, e1.Tier, e1.Rules(), e2.Tier, e2.Rules())
			}
		}
	}
}

func TestTableNamesEveryRule(t *testing.T) {
	lines := mustParseRows(t, rowPack()).Table()
	got := map[string]TableLine{}
	for _, l := range lines {
		name := strings.SplitN(strings.Trim(l.Why, "`"), "`", 2)[0]
		got[name] = l
	}
	for name, want := range map[string]TableLine{
		"db:drop":     {Type: "table", Op: "delete", Tier: "3"},
		"db:index":    {Type: "index", Op: "any", Tier: "2"},
		"db:targeted": {Type: "the change", Op: "any", Tier: "+1, floor 2"},
		"db:many":     {Type: "the change", Op: "any", Tier: "at least 2"},
	} {
		l, ok := got[name]
		if !ok || l.Type != want.Type || l.Op != want.Op || l.Tier != want.Tier {
			t.Errorf("%s: %+v, want %+v", name, l, want)
		}
	}
	if !strings.Contains(got["db:targeted"].Why, "fact targeted = true") || !strings.Contains(got["db:many"].Why, "CEL: size(change.items) > 50") {
		t.Errorf("why: %+v", lines)
	}
	if last := lines[len(lines)-2]; last.Tier != "1" || !strings.Contains(last.Why, "defaultTier") {
		t.Errorf("the default line: %+v", last)
	}
}

// schemas/kind.schema.json and Parse agree on what a row is.
func TestTheKindSchemaMatchesTheParserOnRows(t *testing.T) {
	sch := kindSchema(t)
	row := func(f func(r map[string]any)) map[string]any {
		m := rowPack()
		f(m["rows"].([]any)[0].(map[string]any))
		return m
	}
	// manifest-tree is builtin, so it has no rows; terraform-plan has rules (SDK-6), and may have a row beside them.
	builtinRows := func(kind, row string) map[string]any {
		raw, _ := builtinFS.ReadFile("builtin/" + kind + ".json")
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["rows"] = []any{map[string]any{"name": row, "when": map[string]any{"op": []any{"delete"}}, "tier": 3}}
		return m
	}
	cases := map[string]struct {
		doc    map[string]any
		accept bool
	}{
		"the row pack":              {rowPack(), true},
		"a row with no when":        {row(func(r map[string]any) { delete(r, "when") }), true},
		"a row at tier 0":           {row(func(r map[string]any) { r["tier"] = 0 }), true},
		"a row with tier and raise": {row(func(r map[string]any) { r["raise"] = 1 }), false},
		"a row with neither":        {row(func(r map[string]any) { delete(r, "tier") }), false},
		"a row with tier and floor": {row(func(r map[string]any) { r["floor"] = 2 }), false},
		"a row at tier 4":           {row(func(r map[string]any) { r["tier"] = 4 }), false},
		"a raise of 0": {row(func(r map[string]any) {
			delete(r, "tier")
			r["raise"] = 0
		}), false},
		"an unknown op":             {row(func(r map[string]any) { r["when"].(map[string]any)["op"] = []any{"unchanged"} }), false},
		"an unknown condition":      {row(func(r map[string]any) { r["when"].(map[string]any)["path"] = []any{"x"} }), false},
		"fieldsUnder not pointers":  {row(func(r map[string]any) { r["when"].(map[string]any)["fieldsUnder"] = []any{"tags"} }), false},
		"a bad pointer escape":      {row(func(r map[string]any) { r["when"].(map[string]any)["fieldsUnder"] = []any{"/tags~2"} }), false},
		"a pointer ending in a ~":   {row(func(r map[string]any) { r["when"].(map[string]any)["fieldsUnder"] = []any{"/tags~"} }), false},
		"good pointer escapes":      {row(func(r map[string]any) { r["when"].(map[string]any)["fieldsUnder"] = []any{"/a~0b~1c", "/"} }), true},
		"a fact that is a list":     {row(func(r map[string]any) { r["when"].(map[string]any)["fact"] = map[string]any{"engine": []any{"a"}} }), false},
		"a fact that is null":       {row(func(r map[string]any) { r["when"].(map[string]any)["fact"] = map[string]any{"engine": nil} }), false},
		"a fact that is a float":    {row(func(r map[string]any) { r["when"].(map[string]any)["fact"] = map[string]any{"n": 1.5} }), false},
		"a bad attr name":           {row(func(r map[string]any) { r["when"].(map[string]any)["attr"] = map[string]any{"a b": "x"} }), false},
		"a bad row name":            {row(func(r map[string]any) { r["name"] = "Drop Table" }), false},
		"a bad class":               {row(func(r map[string]any) { r["class"] = []any{"Data Integrity"} }), false},
		"a type with a space":       {row(func(r map[string]any) { r["when"].(map[string]any)["type"] = []any{"a table"} }), false},
		"a builtin kind with rows":  {builtinRows(ManifestTree, "tree:delete"), false},
		"terraform-plan with a row": {builtinRows(TerraformPlan, "tf:extra"), true},
	}
	for name, tc := range cases {
		raw, _ := json.Marshal(tc.doc)
		_, perr := Parse(raw)
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		serr := sch.Validate(inst)
		if (perr == nil) != tc.accept || (serr == nil) != tc.accept {
			t.Errorf("%s: Parse %v, schema %v, want accepted=%v", name, perr, serr, tc.accept)
		}
	}
	// What only Parse checks: a row name used by a CEL rule too, and a class that is not an operational class.
	for name, doc := range map[string]map[string]any{
		"a row named as a rule": func() map[string]any {
			m := rowPack()
			m["changeRules"].([]any)[0].(map[string]any)["name"] = "db:drop"
			return m
		}(),
		"an unknown class": row(func(r map[string]any) { r["class"] = []any{"cost"} }),
	} {
		raw, _ := json.Marshal(doc)
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// 1.0 is 1 in a row's condition, whatever the attr or fact is called.
func TestARowsConditionTakesAWholeNumberAsWritten(t *testing.T) {
	for _, name := range []string{"rows", "description", "attrs", "subjectSchema"} {
		m := pack()
		delete(m, "itemRules")
		delete(m, "changeRules")
		m["tests"] = []any{}
		m["rows"] = []any{map[string]any{"name": "r", "when": map[string]any{"fact": map[string]any{name: json.Number("1.0")}}, "tier": 3}}
		raw, _ := json.Marshal(m)
		c, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got, ok := literal(c.Format().Rows[0].When.Fact[name]); !ok || got != "1" {
			t.Errorf("%s: %q", name, got)
		}
	}
}
