package kinds

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/describe"
)

func parseMap(m map[string]any) (*Compiled, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Every case below breaks one rule of a clearance.kind/v1 document; Parse must refuse it with DG-KIND, and the
// unbroken document must still parse (so a case cannot pass by refusing everything).
func TestParseRefusesAKindThatBreaksARule(t *testing.T) {
	if _, err := parseMap(pack()); err != nil {
		t.Fatal("the base kind stopped parsing:", err)
	}
	rule := func(m map[string]any, k string, i int) map[string]any { return at(m, k, i) }
	cases := map[string]func(m map[string]any){
		"another apiVersion":         func(m map[string]any) { m["apiVersion"] = "clearance.kind/v2" },
		"a name without a dot":       func(m map[string]any) { m["name"] = "dbmigration" },
		"an upper-case name":         func(m map[string]any) { m["name"] = "io.Example.db" },
		"a name over 253 characters": func(m map[string]any) { m["name"] = strings.Repeat("a", 250) + ".io" },
		"version 0":                  func(m map[string]any) { m["version"] = 0 },
		"a version past the maximum": func(m map[string]any) { m["version"] = describeMaxVersion() + 1 },
		"a built-in name re-rooted":  func(m map[string]any) { m["name"] = ManifestTree; m["root"] = "plan/1" },
		"a third-party plan root":    func(m map[string]any) { m["root"] = "plan/1" },
		"an unknown root function":   func(m map[string]any) { m["root"] = "sha256/9" },
		"builtin on a third party":   func(m map[string]any) { m["builtin"] = true },
		"defaultTier 0":              func(m map[string]any) { m["defaultTier"] = 0 },
		"defaultTier 4":              func(m map[string]any) { m["defaultTier"] = 4 },
		"no item types":              func(m map[string]any) { m["itemTypes"] = []any{} },
		"an empty item type":         func(m map[string]any) { at(m, "itemTypes", 0)["type"] = "" },
		"an item type with a space":  func(m map[string]any) { at(m, "itemTypes", 0)["type"] = "ta ble" },
		"a duplicate item type":      func(m map[string]any) { at(m, "itemTypes", 1)["type"] = "table" },
		"a catch-all with tier 1":    func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": "*"}} },
		"a bracket catch-all tier 1": func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": "?[ab]*"}} },
		"an unknown op":              func(m map[string]any) { at(m, "itemTypes", 1)["ops"] = []any{"CREATE"} },
		"attrs that are not closed":  func(m map[string]any) { at(m, "itemTypes", 0)["attrs"] = map[string]any{"type": "object"} },
		"attrs that are not an object": func(m map[string]any) {
			at(m, "itemTypes", 0)["attrs"] = map[string]any{"type": "string", "additionalProperties": false}
		},
		"a subject schema left open":            func(m map[string]any) { m["subjectSchema"] = map[string]any{"type": "object"} },
		"an item rule with no tier":             func(m map[string]any) { delete(rule(m, "itemRules", 0), "tier") },
		"an item rule tier 4":                   func(m map[string]any) { rule(m, "itemRules", 0)["tier"] = 4 },
		"an item rule tier -1":                  func(m map[string]any) { rule(m, "itemRules", 0)["tier"] = -1 },
		"a duplicate rule name":                 func(m map[string]any) { rule(m, "itemRules", 1)["name"] = "db:drop" },
		"a rule name shared with a change rule": func(m map[string]any) { rule(m, "changeRules", 0)["name"] = "db:drop" },
		"an upper-case rule name":               func(m map[string]any) { rule(m, "itemRules", 0)["name"] = "DB:Drop" },
		"a blank CEL expression":                func(m map[string]any) { rule(m, "itemRules", 0)["when"] = "   " },
		"a CEL expression over the cap":         func(m map[string]any) { rule(m, "itemRules", 0)["when"] = strings.Repeat("a", MaxCEL+1) },
		"a class in capitals":                   func(m map[string]any) { rule(m, "itemRules", 0)["class"] = []any{"Data-Integrity"} },
		"an empty item rule glob":               func(m map[string]any) { rule(m, "itemRules", 0)["types"] = []any{""} },
		"a change rule with tier and raise":     func(m map[string]any) { rule(m, "changeRules", 0)["tier"] = 2 },
		"a change rule with neither":            func(m map[string]any) { delete(rule(m, "changeRules", 0), "raise") },
		"a change rule tier 0":                  func(m map[string]any) { rule(m, "changeRules", 1)["tier"] = 0 },
		"a change rule raise 4":                 func(m map[string]any) { rule(m, "changeRules", 0)["raise"] = 4 },
		"a change rule floor 0":                 func(m map[string]any) { rule(m, "changeRules", 0)["floor"] = 0 },
		"a floor beside a tier":                 func(m map[string]any) { rule(m, "changeRules", 1)["floor"] = 2 },
		"a consistency check with no message":   func(m map[string]any) { rule(m, "consistency", 0)["message"] = " " },
		"a consistency check with no expr":      func(m map[string]any) { rule(m, "consistency", 0)["expr"] = "" },
		"a fixture with no name":                func(m map[string]any) { rule(m, "tests", 0)["name"] = "" },
		"a fixture expecting nothing":           func(m map[string]any) { rule(m, "tests", 0)["expect"] = map[string]any{} },
		"a fixture expecting both": func(m map[string]any) {
			rule(m, "tests", 0)["expect"] = map[string]any{"tier": 3, "refused": "DG-UNBOUND"}
		},
		"a refusal code in lower case": func(m map[string]any) { rule(m, "tests", 0)["expect"] = map[string]any{"refused": "dg-unbound"} },
		"a fixture tier of 4":          func(m map[string]any) { rule(m, "tests", 0)["expect"] = map[string]any{"tier": 4} },
	}
	for name, mut := range cases {
		m := with(mut)
		_, err := parseMap(m)
		var e *Error
		if !errors.As(err, &e) || e.Code != "DG-KIND" {
			t.Errorf("%s: want DG-KIND, got %v", name, err)
		}
	}
}

// The fixtures are applied after with() rewrites them, so these two break the base kind directly.
func TestParseRefusesAFixtureThatDoesNotBindToItsKind(t *testing.T) {
	for name, mut := range map[string]func(d map[string]any){
		"another kind": func(d map[string]any) { d["subject"].(map[string]any)["kind"] = "io.example.other" },
		"an item type the kind does not list": func(d map[string]any) {
			d["items"].([]any)[0].(map[string]any)["type"] = "sequence"
		},
	} {
		m := pack()
		mut(at(m, "tests", 0)["description"].(map[string]any))
		var e *Error
		if _, err := parseMap(m); !errors.As(err, &e) || e.Code != "DG-KIND" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func describeMaxVersion() int { return describe.MaxVersion }

// A catch-all item type is safe only when the default tier is at least 2; one with a literal character is not a
// catch-all.
func TestACatchAllItemTypeNeedsADefaultTierOfTwo(t *testing.T) {
	for _, g := range []string{"*", "**", "?*", "[!x]*"} {
		m := with(func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": g}}; m["tests"] = []any{} })
		if _, err := parseMap(m); err == nil {
			t.Errorf("%s at defaultTier 1 parsed", g)
		}
		m["defaultTier"] = 2
		if _, err := parseMap(m); err != nil {
			t.Errorf("%s at defaultTier 2: %v", g, err)
		}
	}
	m := with(func(m map[string]any) {
		m["itemTypes"] = []any{map[string]any{"type": "grant.*"}}
		m["tests"] = []any{}
	})
	if _, err := parseMap(m); err != nil {
		t.Errorf("a glob with a literal prefix at defaultTier 1: %v", err)
	}
}

// ItemType classifies a type: an exact entry beats a glob wherever it is listed, a glob matches by its pattern,
// matching is case-sensitive, and an unlisted type has no entry.
func TestItemTypeClassification(t *testing.T) {
	m := with(func(m map[string]any) {
		m["itemTypes"] = []any{
			map[string]any{"type": "grant.*"},
			map[string]any{"type": "grant.admin"},
			map[string]any{"type": "role-?"},
			map[string]any{"type": "table"},
		}
		m["itemRules"], m["changeRules"], m["consistency"], m["tests"] = []any{}, []any{}, []any{}, []any{}
	})
	k, err := parseMap(m)
	if err != nil {
		t.Fatal(err)
	}
	for typ, want := range map[string]int{"grant.admin": 1, "grant.select": 0, "grant.": 0, "role-a": 2, "table": 3} {
		if got, ok := k.ItemType(typ); !ok || got != want {
			t.Errorf("%q: got %d %v, want %d", typ, got, ok, want)
		}
	}
	for _, typ := range []string{"Table", "TABLE", "tables", "role-ab", "role-", "grant", "", "sequence"} {
		if i, ok := k.ItemType(typ); ok {
			t.Errorf("%q matched entry %d", typ, i)
		}
	}
}

// Bind is case-sensitive about ops and types and refuses an item the kind lists with an op it does not allow.
func TestBindIsCaseSensitiveAndRefusesBadOps(t *testing.T) {
	k, err := parseMap(pack())
	if err != nil {
		t.Fatal(err)
	}
	for name, it := range map[string]describe.Item{
		"an upper-case op":    {Type: "table", ID: "t", Op: "CREATE"},
		"an upper-case type":  {Type: "Table", ID: "t", Op: describe.OpCreate},
		"an empty op":         {Type: "table", ID: "t", Op: ""},
		"update of an index":  {Type: "index", ID: "i", Op: describe.OpUpdate},
		"replace of an index": {Type: "index", ID: "i", Op: describe.OpReplace},
	} {
		var e *Error
		if err := k.Bind(desc(it)); !errors.As(err, &e) || e.Code != "DG-UNBOUND" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, op := range []string{describe.OpCreate, describe.OpDelete} {
		if err := k.Bind(desc(describe.Item{Type: "index", ID: "i", Op: op})); err != nil {
			t.Errorf("index %s: %v", op, err)
		}
	}
}

// A kind that declares no subjectSchema takes no facts, and one that declares no attrs for an item type takes none.
func TestBindWithoutSchemasTakesNoFacts(t *testing.T) {
	m := with(func(m map[string]any) {
		delete(m, "subjectSchema")
		m["itemRules"], m["changeRules"], m["consistency"], m["tests"] = []any{}, []any{}, []any{}, []any{}
	})
	k, err := parseMap(m)
	if err != nil {
		t.Fatal(err)
	}
	d := desc()
	d.Subject.Facts = map[string]any{"engine": "postgres"}
	var e *Error
	if err := k.Bind(d); !errors.As(err, &e) || e.Code != "DG-UNBOUND" {
		t.Fatalf("facts on a kind with none: %v", err)
	}
	d.Subject.Facts = nil
	if err := k.Bind(d); err != nil {
		t.Fatal(err)
	}
}

func TestBuiltinRefusesWhatIsNotBuiltin(t *testing.T) {
	for _, n := range []string{"", "Manifest-Tree", "io.example.db-migration"} {
		if _, err := Builtin(n); err == nil {
			t.Errorf("%q is not a built-in kind", n)
		}
	}
}

// A builtin kind (manifest-tree) has no rules of its own: its tiers are the core's code.
func TestABuiltinKindCannotCarryRules(t *testing.T) {
	k, err := Builtin(ManifestTree)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.ItemRules)+len(k.ChangeRules)+len(k.Consistency) != 0 {
		t.Fatal("a built-in kind carries rules")
	}
}
