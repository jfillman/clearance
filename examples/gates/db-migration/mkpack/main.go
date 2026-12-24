// Command mkpack writes pack.json, the kind pack com.example.db-migration, with its fixture tests. The fixtures are
// change descriptions whose merkle/1 roots must be right, so they are computed here (with sdk/gate) rather than by
// hand: edit the rules or the cases below, then run
//
//	go run ./examples/gates/db-migration/mkpack > examples/gates/db-migration/pack.json
//
// A test in this directory fails when pack.json is not what this program prints.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/jfillman/clearance/sdk/gate"
)

const kindName = "com.example.db-migration"

// Pack is the pack's JSON.
func Pack() ([]byte, error) {
	attrs := map[string]any{"type": "object", "additionalProperties": false, "required": []any{"change", "migration"},
		"properties": map[string]any{"change": map[string]any{"type": "string"}, "migration": map[string]any{"type": "string"}}}
	allOps := []any{"create", "update", "delete"}
	itemType := func(typ, desc string, ops []any) map[string]any {
		return map[string]any{"type": typ, "description": desc, "ops": ops, "attrs": attrs}
	}
	kind := map[string]any{
		"apiVersion": "clearance.kind/v1", "name": kindName, "version": 1, "root": "merkle/1", "defaultTier": 1,
		"description": "Example pack for a database-migration gate (examples/gates/db-migration): one item per statement of a " +
			"pending PostgreSQL migration. A dropped or rewritten table or data is tier 3; a role, grant, owner or row-security " +
			"change is tier 3; a statement the gate does not recognise is tier 3; an index is tier 2; the statements it " +
			"recognises as harmless are the default tier 1. Copy it, rename it under your own reverse-DNS name, and sign it.",
		"itemTypes": []any{
			itemType("table", "A table, schema or column: create-table, add-column, drop-column, rewrite-column, rewrite-table, drop-table.", allOps),
			itemType("data", "Rows: insert, update, delete, truncate, or opaque code (a DO block) that may do any of them.", allOps),
			itemType("index", "An index: create, alter or drop.", allOps),
			itemType("role", "A database role: create, alter or drop.", allOps),
			itemType("grant", "A grant (create), a revoke (delete), or a change of owner or row security (update).", allOps),
			itemType("other", "A statement recognised as harmless: a new view, sequence or schema, a comment.", []any{"create"}),
			itemType("unknown", "A statement the gate does not recognise, or could not read.", []any{"update"}),
		},
		"itemRules": []any{
			map[string]any{"name": "db:data-loss", "types": []any{"table"}, "tier": 3, "class": []any{"data-integrity"},
				"when":   "item.op == 'delete' || item.attrs.change in ['drop-column', 'rewrite-column', 'rewrite-table']",
				"reason": "a dropped table or column, or a rewritten column or table, can lose data"},
			map[string]any{"name": "db:data-rewrite", "types": []any{"data"}, "tier": 3, "class": []any{"data-integrity"},
				"when":   "item.op != 'create'",
				"reason": "rows are updated, deleted, truncated or rewritten by code the gate cannot read"},
			map[string]any{"name": "db:privilege", "types": []any{"role", "grant"}, "tier": 3, "class": []any{"privilege"},
				"when": "true", "reason": "a role or a grant changes who can reach the data"},
			map[string]any{"name": "db:unrecognised", "types": []any{"unknown"}, "tier": 3, "class": []any{"data-integrity"},
				"when": "true", "reason": "the gate does not recognise the statement, so it cannot call it harmless"},
			map[string]any{"name": "db:index", "types": []any{"index"}, "tier": 2, "class": []any{"availability"},
				"when": "true", "reason": "an index build or drop changes how the database runs under load"},
		},
		"subjectSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []any{"bind"},
			"properties": map[string]any{"bind": map[string]any{"type": "object", "additionalProperties": false, "required": []any{"files"},
				"properties": map[string]any{
					"files":  map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "sha256 of the bound migration files (clearance gate: bind.files)"},
					"output": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "sha256 of the redacted dry-run output (bind.output), when a gate binds it"},
				}}}},
	}
	var tests []any
	for _, c := range cases {
		d, err := description(c)
		if err != nil {
			return nil, err
		}
		expect := map[string]any{}
		if c.refused != "" {
			expect["refused"] = c.refused
		} else {
			expect["tier"] = c.tier
			if len(c.rules) > 0 {
				expect["rules"] = c.rules
			}
		}
		tests = append(tests, map[string]any{"name": c.name, "description": d, "expect": expect})
	}
	kind["tests"] = tests
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(kind); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// testCase is one fixture: statements as type/op/change, and what the pack must say.
type testCase struct {
	name    string
	items   [][3]string
	unbound bool
	tier    int
	rules   []string
	refused string
}

var cases = []testCase{
	{name: "a new table and its rows are tier 1", tier: 1,
		items: [][3]string{{"table", "create", "create-table"}, {"data", "create", "insert"}}},
	{name: "a view is tier 1", tier: 1, items: [][3]string{{"other", "create", "statement"}}},
	{name: "an index is tier 2", tier: 2, rules: []string{"db:index"}, items: [][3]string{{"index", "create", "create-index"}}},
	{name: "an added column is tier 1", tier: 1, items: [][3]string{{"table", "update", "add-column"}}},
	{name: "a dropped column is tier 3", tier: 3, rules: []string{"db:data-loss"}, items: [][3]string{{"table", "update", "drop-column"}}},
	{name: "a column rewritten in place is tier 3", tier: 3, rules: []string{"db:data-loss"}, items: [][3]string{{"table", "update", "rewrite-column"}}},
	{name: "a dropped table is tier 3", tier: 3, rules: []string{"db:data-loss"}, items: [][3]string{{"table", "delete", "drop-table"}}},
	{name: "deleted rows are tier 3", tier: 3, rules: []string{"db:data-rewrite"}, items: [][3]string{{"data", "delete", "delete"}}},
	{name: "a rewritten table is tier 3", tier: 3, rules: []string{"db:data-loss"}, items: [][3]string{{"table", "update", "rewrite-table"}}},
	{name: "a change of owner is tier 3", tier: 3, rules: []string{"db:privilege"}, items: [][3]string{{"grant", "update", "change-owner"}}},
	{name: "an unrecognised statement is tier 3", tier: 3, rules: []string{"db:unrecognised"}, items: [][3]string{{"unknown", "update", "unrecognised"}}},
	{name: "a DO block is tier 3", tier: 3, rules: []string{"db:data-rewrite"}, items: [][3]string{{"data", "update", "opaque"}}},
	{name: "a grant is tier 3", tier: 3, rules: []string{"db:privilege"}, items: [][3]string{{"grant", "create", "grant"}}},
	{name: "a role is tier 3", tier: 3, rules: []string{"db:privilege"}, items: [][3]string{{"role", "create", "create-role"}}},
	{name: "the highest statement decides", tier: 3, rules: []string{"db:data-loss", "db:index"},
		items: [][3]string{{"index", "create", "create-index"}, {"table", "update", "drop-column"}}},
	{name: "an unbound change is refused", unbound: true, refused: "DG-UNBOUND", items: [][3]string{{"other", "create", "statement"}}},
}

func description(c testCase) (map[string]any, error) {
	var items []gate.Item
	for i, it := range c.items {
		items = append(items, gate.Item{Type: it[0], Op: it[1], ID: fmt.Sprintf("V%d:1", i+1),
			Attrs: map[string]any{"change": it[2], "migration": fmt.Sprintf("V%d", i+1)}})
	}
	var facts map[string]any
	if !c.unbound {
		facts = map[string]any{"bind": map[string]any{"files": zero}}
	}
	root, err := gate.Root(items, facts)
	if err != nil {
		return nil, err
	}
	subject := map[string]any{"kind": kindName, "version": 1, "rootFn": "merkle/1", "root": root}
	if facts != nil {
		subject["facts"] = facts
	}
	raw, err := json.Marshal(map[string]any{
		"describedBy": map[string]any{"provider": "example-ci", "version": "1.0.0"},
		"items":       items,
		"source":      map[string]any{"repo": "example/app", "commit": "0123456789abcdef0123456789abcdef01234567"},
		"subject":     subject,
		"target":      map[string]any{"app": "billing", "environment": "prod", "scope": "db-main"},
	})
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

const zero = "0000000000000000000000000000000000000000000000000000000000000000"

func main() {
	raw, err := Pack()
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkpack:", err)
		os.Exit(1)
	}
	os.Stdout.Write(raw)
}
