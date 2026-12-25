package kinds

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/schemas"
)

// pack is a third party's kind, written as the worked database-migration example: item types with a glob, facts,
// item rules, a change rule that raises with a floor, consistency and a fixture test.
func pack() map[string]any {
	return map[string]any{
		"apiVersion": APIVersion, "name": "io.example.db-migration", "version": 1, "root": "merkle/1", "defaultTier": 1,
		"itemTypes": []any{
			map[string]any{"type": "table", "attrs": map[string]any{"type": "object", "additionalProperties": false,
				"properties": map[string]any{"rows": map[string]any{"type": "integer", "minimum": 0}}}},
			map[string]any{"type": "index", "ops": []any{"create", "delete"}},
			map[string]any{"type": "grant.*"},
		},
		"subjectSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []any{"engine"},
			"properties": map[string]any{"engine": map[string]any{"enum": []any{"postgres", "mysql"}}, "targeted": map[string]any{"type": "boolean"}}},
		"itemRules": []any{
			map[string]any{"name": "db:drop", "types": []any{"table"}, "when": "item.op == 'delete'", "tier": 3, "class": []any{"data-integrity"}},
			map[string]any{"name": "db:index", "types": []any{"index"}, "when": "true", "tier": 2},
			map[string]any{"name": "db:grant", "types": []any{"grant.*"}, "when": "true", "tier": 3, "class": []any{"privilege"}},
		},
		"changeRules": []any{
			map[string]any{"name": "db:targeted", "when": "has(change.subject.facts.targeted) && change.subject.facts.targeted", "raise": 1, "floor": 2},
			map[string]any{"name": "db:many", "when": "size(change.items) > 50", "tier": 2},
		},
		"consistency": []any{map[string]any{"name": "db:engine", "expr": "has(change.subject.facts.engine)", "message": "the engine is named"}},
		"tests":       []any{map[string]any{"name": "a drop is tier 3", "description": fixtureDescription(), "expect": map[string]any{"tier": 3, "rules": []any{"db:drop"}}}},
	}
}

func with(f func(m map[string]any)) map[string]any {
	m := pack()
	f(m)
	// The fixture describes the kind as the case left it (name, version), so a case tests only what it changes.
	if ts, ok := m["tests"].([]any); ok && len(ts) > 0 {
		if sub, ok := ts[0].(map[string]any)["description"].(map[string]any)["subject"].(map[string]any); ok {
			if n, ok := m["name"].(string); ok {
				sub["kind"] = n
			}
			if v, ok := m["version"]; ok {
				sub["version"] = v
			}
		}
		// ... and its item has the case's first item type when that is a plain type (a glob already covers "table").
		if its, ok := m["itemTypes"].([]any); ok && len(its) > 0 {
			if typ, ok := its[0].(map[string]any)["type"].(string); ok && !strings.ContainsAny(typ, "*?[") {
				if items, ok := ts[0].(map[string]any)["description"].(map[string]any)["items"].([]any); ok && len(items) > 0 {
					items[0].(map[string]any)["type"] = typ
				}
			}
		}
	}
	return m
}

func at(m map[string]any, k string, i int) map[string]any { return m[k].([]any)[i].(map[string]any) }

func kindSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.KindV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	url := schemas.SchemaID("kind", 1)
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(url)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// schemas/kind.schema.json and Parse agree on what is a kind, over the refinements' rules.
func TestTheKindSchemaMatchesTheParser(t *testing.T) {
	sch := kindSchema(t)
	builtin := func(name string, f func(m map[string]any)) map[string]any {
		raw, _ := builtinFS.ReadFile("builtin/" + name + ".json")
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if f != nil {
			f(m)
		}
		return m
	}
	docs := map[string]map[string]any{
		"the example pack":              pack(),
		"manifest-tree":                 builtin(ManifestTree, nil),
		"terraform-plan":                builtin(TerraformPlan, nil),
		"a first-party name":            with(func(m map[string]any) { m["name"] = "dev.clearancehq.db-migration" }),
		"a star with defaultTier 2":     with(func(m map[string]any) { m["defaultTier"] = 2; m["itemTypes"] = []any{map[string]any{"type": "*"}} }),
		"terraform-plan v2 on merkle/1": builtin(TerraformPlan, func(m map[string]any) { m["version"] = 2; m["root"] = "merkle/1"; delete(m, "tests") }),
		"no rules":                      with(func(m map[string]any) { delete(m, "itemRules"); delete(m, "changeRules"); delete(m, "consistency") }),
		"another apiVersion":            with(func(m map[string]any) { m["apiVersion"] = "clearance.kind/v2" }),
		"a name without a dot":          with(func(m map[string]any) { m["name"] = "db-migration" }),
		"defaultTier 0":                 with(func(m map[string]any) { m["defaultTier"] = 0 }),
		"defaultTier 4":                 with(func(m map[string]any) { m["defaultTier"] = 4 }),
		"a star with defaultTier 1":     with(func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": "*"}} }),
		"a third party on tree/1":       with(func(m map[string]any) { m["root"] = "tree/1" }),
		"manifest-tree v1 on merkle/1":  builtin(ManifestTree, func(m map[string]any) { m["root"] = "merkle/1" }),
		"terraform-plan v1 on tree/1":   builtin(TerraformPlan, func(m map[string]any) { m["root"] = "tree/1" }),
		"an unknown root":               with(func(m map[string]any) { m["root"] = "merkle/2" }),
		"a third party says builtin": with(func(m map[string]any) {
			m["builtin"] = true
			delete(m, "itemRules")
			delete(m, "changeRules")
			delete(m, "consistency")
		}),
		"a builtin kind with rules": builtin(ManifestTree, func(m map[string]any) { m["itemRules"] = pack()["itemRules"] }),
		"no item types":             with(func(m map[string]any) { m["itemTypes"] = []any{} }),
		"an unknown field":          with(func(m map[string]any) { m["plugin"] = "x.so" }),
		"an unknown op":             with(func(m map[string]any) { at(m, "itemTypes", 1)["ops"] = []any{"unchanged"} }),
		"open attrs": with(func(m map[string]any) {
			delete(at(m, "itemTypes", 0)["attrs"].(map[string]any), "additionalProperties")
		}),
		"facts that are not an object": with(func(m map[string]any) {
			m["subjectSchema"] = map[string]any{"type": "array", "additionalProperties": false}
		}),
		"an item rule at tier 4":            with(func(m map[string]any) { at(m, "itemRules", 0)["tier"] = 4 }),
		"an item rule without when":         with(func(m map[string]any) { delete(at(m, "itemRules", 0), "when") }),
		"a blank when":                      with(func(m map[string]any) { at(m, "itemRules", 0)["when"] = "  " }),
		"a bad rule name":                   with(func(m map[string]any) { at(m, "itemRules", 0)["name"] = "Drop Table" }),
		"a bad class":                       with(func(m map[string]any) { at(m, "itemRules", 0)["class"] = []any{"Data Integrity"} }),
		"a change rule with tier and raise": with(func(m map[string]any) { at(m, "changeRules", 0)["tier"] = 2 }),
		"a change rule with neither":        with(func(m map[string]any) { delete(at(m, "changeRules", 0), "raise") }),
		"a floor with a tier":               with(func(m map[string]any) { at(m, "changeRules", 1)["floor"] = 2 }),
		"a change rule that sets tier 0":    with(func(m map[string]any) { at(m, "changeRules", 1)["tier"] = 0 }),
		"a raise of 0":                      with(func(m map[string]any) { at(m, "changeRules", 0)["raise"] = 0 }),
		"a check without a message":         with(func(m map[string]any) { at(m, "consistency", 0)["message"] = "" }),
		"a test with a tier and a refusal":  with(func(m map[string]any) { at(m, "tests", 0)["expect"].(map[string]any)["refused"] = "DG-UNBOUND" }),
		"a test expecting nothing":          with(func(m map[string]any) { at(m, "tests", 0)["expect"] = map[string]any{} }),
		"a test refusing with no code":      with(func(m map[string]any) { at(m, "tests", 0)["expect"] = map[string]any{"refused": "nope"} }),
		"an item rule without a tier":       with(func(m map[string]any) { delete(at(m, "itemRules", 0), "tier") }),
		"the largest version":               with(func(m map[string]any) { m["version"] = 1048576 }),
		"one past the largest version":      with(func(m map[string]any) { m["version"] = 1048577 }),
		"a 4096-character multibyte when": with(func(m map[string]any) {
			at(m, "itemRules", 0)["when"] = "'" + strings.Repeat("é", 4083) + "'.size() > 0"
		}),
		"a 4097-character when": with(func(m map[string]any) {
			at(m, "itemRules", 0)["when"] = "'" + strings.Repeat("é", 4084) + "'.size() > 0"
		}),
		"a 256-character multibyte type": with(func(m map[string]any) { at(m, "itemTypes", 0)["type"] = strings.Repeat("é", 256) }),
		"a 257-character type":           with(func(m map[string]any) { at(m, "itemTypes", 0)["type"] = strings.Repeat("é", 257) }),
		"null ops":                       with(func(m map[string]any) { at(m, "itemTypes", 1)["ops"] = nil }),
		"a null class":                   with(func(m map[string]any) { at(m, "itemRules", 0)["class"] = nil }),
		"null itemRules":                 with(func(m map[string]any) { m["itemRules"] = nil }),
		"a ** with defaultTier 1":        with(func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": "**"}} }),
		"a ?* with defaultTier 1":        with(func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": "?*"}} }),
		"a [!x]* with defaultTier 1":     with(func(m map[string]any) { m["itemTypes"] = []any{map[string]any{"type": "[!x]*"}} }),
		"a ?* with defaultTier 2": with(func(m map[string]any) {
			m["defaultTier"] = 2
			m["itemTypes"] = []any{map[string]any{"type": "?*"}}
		}),
		"version 1.0":    with(func(m map[string]any) { m["version"] = json.Number("1.0") }),
		"version 1e0":    with(func(m map[string]any) { m["version"] = json.Number("1e0") }),
		"version 1.5":    with(func(m map[string]any) { m["version"] = json.Number("1.5") }),
		"a raise of 1.0": with(func(m map[string]any) { at(m, "changeRules", 0)["raise"] = json.Number("1.0") }),
		"a floor of 1 as 10^401e-401": with(func(m map[string]any) {
			at(m, "changeRules", 0)["floor"] = json.Number("1" + strings.Repeat("0", 401) + "e-401")
		}),
		"an item rule tier of 3e0":   with(func(m map[string]any) { at(m, "itemRules", 0)["tier"] = json.Number("3e0") }),
		"version 1.0000000000000001": with(func(m map[string]any) { m["version"] = json.Number("1.0000000000000001") }),
		"version 1048576.0":          with(func(m map[string]any) { m["version"] = json.Number("1048576.0") }),
		"NAME for name": with(func(m map[string]any) {
			m["NAME"] = m["name"]
			delete(m, "name")
		}),
		"Tier for tier in a rule": with(func(m map[string]any) {
			r := at(m, "itemRules", 0)
			r["Tier"] = r["tier"]
			delete(r, "tier")
		}),
		"a type with a space": with(func(m map[string]any) { at(m, "itemTypes", 0)["type"] = "a table" }),
	}
	// Each case's outcome is named, so a rule moved on both sides at once still fails here.
	accept := map[string]bool{"the example pack": true, "manifest-tree": true, "terraform-plan": true, "a first-party name": true,
		"a star with defaultTier 2": true, "terraform-plan v2 on merkle/1": true, "no rules": true, "the largest version": true,
		"a 4096-character multibyte when": true, "a 256-character multibyte type": true, "a ?* with defaultTier 2": true,
		"version 1.0": true, "version 1e0": true, "a raise of 1.0": true, "an item rule tier of 3e0": true, "version 1048576.0": true,
		"a floor of 1 as 10^401e-401": true}
	accepted := 0
	for name, doc := range docs {
		raw, _ := json.Marshal(doc)
		_, perr := Parse(raw)
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		verr := sch.Validate(inst)
		if (perr == nil) != accept[name] || (verr == nil) != accept[name] {
			t.Errorf("%s: want accepted %v; parser %v, schema %v", name, accept[name], perr, verr)
		}
		if perr == nil {
			accepted++
		}
	}
	if accepted != 17 {
		t.Errorf("%d of %d accepted, want 17 (the comparison would be vacuous)", accepted, len(docs))
	}
	// What only the parser checks.
	for name, doc := range map[string]map[string]any{
		"a rule name twice": with(func(m map[string]any) { at(m, "itemRules", 1)["name"] = "db:drop" }),
		"a type twice": with(func(m map[string]any) {
			m["itemTypes"] = append(m["itemTypes"].([]any), map[string]any{"type": "table"})
		}),
		"a schema that does not compile": with(func(m map[string]any) {
			at(m, "itemTypes", 0)["attrs"].(map[string]any)["properties"] = map[string]any{"rows": map[string]any{"type": 7}}
		}),
		"a draft-07 schema": with(func(m map[string]any) {
			ss := m["subjectSchema"].(map[string]any)
			ss["$schema"] = "http://json-schema.org/draft-07/schema#"
			ss["$ref"] = "#/definitions/open"
			ss["definitions"] = map[string]any{"open": map[string]any{"type": "object"}}
		}),
		"an embedded $id": with(func(m map[string]any) {
			m["subjectSchema"].(map[string]any)["properties"] = map[string]any{"engine": map[string]any{"$id": "urn:x", "type": "string"}}
		}),
		"an $id in a nested subschema": with(func(m map[string]any) {
			m["subjectSchema"].(map[string]any)["properties"] = map[string]any{"engine": map[string]any{"anyOf": []any{map[string]any{"$id": "urn:y"}}}}
		}),
		"a remote $ref": with(func(m map[string]any) {
			m["subjectSchema"].(map[string]any)["properties"] = map[string]any{"engine": map[string]any{"$ref": "https://example.com/s.json"}}
		}),
	} {
		raw, _ := json.Marshal(doc)
		var e *Error
		if _, err := Parse(raw); !errors.As(err, &e) || e.Code != "DG-KIND" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheBuiltinKindsLoadAndDeclareTheirRoots(t *testing.T) {
	for name, root := range BuiltinNames {
		k, err := Builtin(name)
		if err != nil {
			t.Fatal(name, err)
		}
		// manifest-tree's tiers are the core's Go (builtin); terraform-plan's are its rules (SDK-6).
		if k.Root != root || k.Builtin != (name == ManifestTree) || k.Version != 1 || !IsFirstParty(name) {
			t.Fatalf("%s: %+v", name, k.Kind)
		}
	}
	if _, err := Builtin("definition"); err == nil {
		t.Fatal("definition is not a built-in kind on the description")
	}
	if !IsFirstParty(FirstPartyPrefix+"db-migration") || IsFirstParty("io.acme.db-migration") {
		t.Fatal("first-party prefix")
	}
}

func desc(items ...describe.Item) *describe.Description {
	d := &describe.Description{
		Subject:     describe.Subject{Kind: "io.example.db-migration", Version: 1, RootFn: describe.RootMerkle1, Facts: map[string]any{"engine": "postgres"}},
		Target:      describe.Target{Environment: "prod"},
		Items:       items,
		Source:      describe.Source{Repo: "example/migrations", Commit: "0123456789abcdef0123456789abcdef01234567"},
		DescribedBy: describe.DescribedBy{Provider: "example-gate"},
	}
	d.Subject.Root, _ = describe.Merkle1(d.Items, d.Subject.Facts)
	return d
}

// Refinement 3: an item the kind does not know is refused DG-UNBOUND, never given the default tier; so is an op the
// type does not allow, an attr the schema does not declare, and facts the subject schema does not.
func TestBindRefusesWhatTheKindDoesNotDeclare(t *testing.T) {
	raw, _ := json.Marshal(pack())
	k, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	ok := desc(describe.Item{Type: "table", ID: "public.users", Op: describe.OpDelete, Attrs: map[string]any{"rows": json.Number("3")}},
		describe.Item{Type: "index", ID: "users_email", Op: describe.OpCreate}, describe.Item{Type: "grant.select", ID: "reader", Op: describe.OpCreate})
	if err := k.Bind(ok); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]*describe.Description{
		"an unknown item type":   desc(describe.Item{Type: "sequence", ID: "s", Op: describe.OpCreate}),
		"an unknown op":          desc(describe.Item{Type: "table", ID: "t", Op: "unchanged"}),
		"an op the type refuses": desc(describe.Item{Type: "index", ID: "i", Op: describe.OpUpdate}),
		"an undeclared attr":     desc(describe.Item{Type: "table", ID: "t", Op: describe.OpCreate, Attrs: map[string]any{"sql": "DROP TABLE x"}}),
		"a wrong attr type":      desc(describe.Item{Type: "table", ID: "t", Op: describe.OpCreate, Attrs: map[string]any{"rows": "many"}}),
		"attrs on a bare type":   desc(describe.Item{Type: "index", ID: "i", Op: describe.OpCreate, Attrs: map[string]any{"rows": json.Number("1")}}),
		"another kind": func() *describe.Description {
			d := desc()
			d.Subject.Kind = "io.example.other"
			return d
		}(),
		"another version": func() *describe.Description {
			d := desc()
			d.Subject.Version = 2
			return d
		}(),
		"another root function": func() *describe.Description {
			d := desc()
			d.Subject.RootFn = describe.RootPlan1
			return d
		}(),
		"an undeclared fact": func() *describe.Description {
			d := desc()
			d.Subject.Facts = map[string]any{"engine": "postgres", "secret": "x"}
			return d
		}(),
		"a missing fact": func() *describe.Description {
			d := desc()
			d.Subject.Facts = nil
			return d
		}(),
	} {
		var e *Error
		if err := k.Bind(d); !errors.As(err, &e) || e.Code != "DG-UNBOUND" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A kind is one JSON document, nothing after it; a null in a JSON Schema the kind carries is the schema's business.
func TestParseTakesOneDocumentAndNullsOnlyInSchemas(t *testing.T) {
	raw, _ := json.Marshal(pack())
	for _, tail := range []string{"]", "}", "{}", "x"} {
		if _, err := Parse(append(append([]byte{}, raw...), tail...)); err == nil {
			t.Errorf("trailing %q accepted", tail)
		}
	}
	if _, err := Parse(append(append([]byte{}, raw...), " \n"...)); err != nil {
		t.Fatalf("trailing whitespace: %v", err)
	}
	m := pack()
	m["subjectSchema"].(map[string]any)["properties"].(map[string]any)["note"] = map[string]any{"const": nil}
	raw, _ = json.Marshal(m)
	if _, err := Parse(raw); err != nil {
		t.Fatalf("a null inside a schema: %v", err)
	}
}

// A property named "$id", or "$id" in const data, is not a schema resource.
func TestDollarIDAsDataIsNotAResource(t *testing.T) {
	m := pack()
	props := m["subjectSchema"].(map[string]any)["properties"].(map[string]any)
	props["$id"] = map[string]any{"type": "string"}
	props["meta"] = map[string]any{"const": map[string]any{"$id": "x"}}
	raw, _ := json.Marshal(m)
	if _, err := Parse(raw); err != nil {
		t.Fatal(err)
	}
}

// fixtureDescription is a change description of the example kind, as a decoded fixture holds it.
func fixtureDescription() map[string]any {
	return map[string]any{
		"subject":     map[string]any{"kind": "io.example.db-migration", "version": 1, "rootFn": "merkle/1", "root": strings.Repeat("0", 64), "facts": map[string]any{"engine": "postgres"}},
		"target":      map[string]any{"environment": "prod"},
		"items":       []any{map[string]any{"type": "table", "id": "public.users", "op": "delete"}},
		"source":      map[string]any{"repo": "example/migrations", "commit": strings.Repeat("a", 40)},
		"describedBy": map[string]any{"provider": "example-gate"},
	}
}

// A fixture that expects a tier carries a valid description of the kind; a refusal fixture may carry anything.
func TestFixturesDescribeTheirKind(t *testing.T) {
	for name, f := range map[string]func(d map[string]any){
		"an empty description": func(d map[string]any) {
			for k := range d {
				delete(d, k)
			}
		},
		"another kind":     func(d map[string]any) { d["subject"].(map[string]any)["kind"] = "io.example.other" },
		"another version":  func(d map[string]any) { d["subject"].(map[string]any)["version"] = 2 },
		"another root fn":  func(d map[string]any) { d["subject"].(map[string]any)["rootFn"] = "plan/1" },
		"an unknown field": func(d map[string]any) { d["summary"] = map[string]any{} },
		"an op the type refuses": func(d map[string]any) {
			d["items"] = []any{map[string]any{"type": "index", "id": "users_email", "op": "update"}}
		},
		"an undeclared fact": func(d map[string]any) {
			d["subject"].(map[string]any)["facts"] = map[string]any{"engine": "postgres", "x": true}
		},
	} {
		m := pack()
		f(at(m, "tests", 0)["description"].(map[string]any))
		raw, _ := json.Marshal(m)
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m := pack()
	at(m, "tests", 0)["description"] = map[string]any{}
	at(m, "tests", 0)["expect"] = map[string]any{"refused": "DG-UNBOUND"}
	raw, _ := json.Marshal(m)
	if _, err := Parse(raw); err != nil {
		t.Fatalf("a refusal fixture: %v", err)
	}
}

// A kind's schema refers only to itself: an external $ref (even a metaschema the validator embeds) is refused.
func TestASchemaRefIsLocal(t *testing.T) {
	for ref, ok := range map[string]bool{"#/$defs/e": true, "https://json-schema.org/draft/2020-12/schema": false, "other.json#/x": false} {
		m := pack()
		ss := m["subjectSchema"].(map[string]any)
		ss["$defs"] = map[string]any{"e": map[string]any{"enum": []any{"postgres", "mysql"}}}
		ss["properties"].(map[string]any)["engine"] = map[string]any{"$ref": ref}
		raw, _ := json.Marshal(m)
		if _, err := Parse(raw); (err == nil) != ok {
			t.Errorf("$ref %s: %v", ref, err)
		}
	}
}

// Bind validates attrs and facts by their exact literals: canonicalization never rounds a fraction into an integer.
func TestBindChecksExactNumbers(t *testing.T) {
	raw, _ := json.Marshal(pack())
	k, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for lit, ok := range map[string]bool{"1": true, "1.0": true, "1.0000000000000001": false} {
		d := desc(describe.Item{Type: "table", ID: "t", Op: describe.OpCreate, Attrs: map[string]any{"rows": json.Number(lit)}})
		if err := k.Bind(d); (err == nil) != ok {
			t.Errorf("rows %s: %v", lit, err)
		}
	}
}

// The worked kind in docs/change-description.md loads as written, so a reader who copies it gets a kind.
func TestTheDocsExampleKindLoads(t *testing.T) {
	doc, err := os.ReadFile("../../docs/change-description.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	i := strings.Index(s, "## `clearance.kind/v1`")
	if i < 0 {
		t.Fatal("no kind section")
	}
	j := strings.Index(s[i:], "```json\n")
	k := strings.Index(s[i+j+8:], "```")
	if j < 0 || k < 0 {
		t.Fatal("no example")
	}
	c, err := Parse([]byte(s[i+j+8 : i+j+8+k]))
	if err != nil {
		t.Fatalf("the docs example does not load: %v", err)
	}
	// Its fixtures carry the merkle/1 root the code computes for their items and facts.
	for _, ft := range c.Tests {
		d, err := describe.Parse(ft.Description)
		if err != nil {
			t.Fatal(err)
		}
		if computed, err := d.VerifyRoot(); !computed || err != nil {
			want, _ := describe.Merkle1(d.Items, d.Subject.Facts)
			t.Errorf("fixture %q: root %s, the code computes %s (%v)", ft.Name, d.Subject.Root, want, err)
		}
	}
}

// SDK-11: itemTypes[].values declares the fields a readback compares; Bind takes valueDigests for those only, a
// sensitive one as "present" and never a digest.
func TestValueFieldsAreDeclaredAndBound(t *testing.T) {
	m := with(func(m map[string]any) {
		at(m, "itemTypes", 0)["values"] = []any{map[string]any{"pointer": "/checksum"}, map[string]any{"pointer": "/owner/password", "sensitive": true}}
	})
	raw, _ := json.Marshal(m)
	if err := kindSchema(t).Validate(mustInstance(t, raw)); err != nil {
		t.Fatalf("the schema refuses values: %v", err)
	}
	k, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	ok := desc(describe.Item{Type: "table", ID: "t", Op: describe.OpCreate,
		ValueDigests: map[string]string{"/checksum": digest, "/owner/password": describe.ValuePresent}})
	if err := k.Bind(ok); err != nil {
		t.Fatal(err)
	}
	for name, vd := range map[string]map[string]string{
		"an undeclared field":         {"/other": digest},
		"a digest of a sensitive one": {"/owner/password": digest},
		"presence for a value field":  {"/checksum": describe.ValuePresent},
	} {
		d := desc(describe.Item{Type: "table", ID: "t", Op: describe.OpCreate, ValueDigests: vd})
		var ke *Error
		if err := k.Bind(d); !errors.As(err, &ke) || ke.Code != "DG-UNBOUND" {
			t.Errorf("%s: %v, want DG-UNBOUND", name, err)
		}
	}
	// A type with no values takes none.
	if err := k.Bind(desc(describe.Item{Type: "index", ID: "i", Op: describe.OpCreate, ValueDigests: map[string]string{"/checksum": digest}})); err == nil {
		t.Error("an index declares no values")
	}
	for name, vs := range map[string][]any{
		"not a pointer": {map[string]any{"pointer": "checksum"}},
		"twice":         {map[string]any{"pointer": "/a"}, map[string]any{"pointer": "/a"}},
	} {
		raw, _ := json.Marshal(with(func(m map[string]any) { at(m, "itemTypes", 0)["values"] = vs }))
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func mustInstance(t *testing.T, raw []byte) any {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return v
}
