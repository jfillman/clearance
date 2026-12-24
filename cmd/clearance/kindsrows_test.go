package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/presets"
)

// SDK-13 Done when 2: gate init on the Flyway and Helm samples writes configs that pass kinds lint and gate test
// as written; every item type starts at tier 2.
func TestGateInitOnTheFlywayAndHelmSamples(t *testing.T) {
	for _, tc := range []struct{ tool, sample string }{
		{"flyway", "../../internal/kinds/presets/testdata/flyway-info.json"},
		{"helm", "../../internal/kinds/presets/testdata/helm-diff.json"},
	} {
		dir := t.TempDir()
		code, out, errw := runCLI("gate", "init", "--tool", tc.tool, "--sample", tc.sample, "--out", dir)
		if code != 0 {
			t.Fatalf("%s: gate init %d %q %q", tc.tool, code, out, errw)
		}
		pack := filepath.Join(dir, "pack.json")
		fixture := filepath.Join(dir, "fixtures", strings.TrimSuffix(filepath.Base(tc.sample), ".json")+".json")
		if code, out, errw := runCLI("kinds", "lint", pack); code != 0 || !strings.Contains(out, "fixture tests     1 run, 1 passed") {
			t.Fatalf("%s: kinds lint %d %q %q", tc.tool, code, out, errw)
		}
		if code, out, errw := runCLI("gate", "test", "--kind", pack, "--input", fixture); code != 0 || !strings.Contains(out, "change tier 2") {
			t.Fatalf("%s: gate test %d %q %q", tc.tool, code, out, errw)
		}
		// The pack never guesses lower than 2.
		raw, _ := os.ReadFile(pack)
		var k kinds.Kind
		if err := json.Unmarshal(raw, &k); err != nil {
			t.Fatal(err)
		}
		if k.Name != "com.example."+tc.tool || k.DefaultTier != 2 || len(k.Rows) == 0 || len(k.ItemRules) != 0 {
			t.Fatalf("%s: %s default %d, %d rows", tc.tool, k.Name, k.DefaultTier, len(k.Rows))
		}
		for _, r := range k.Rows {
			if r.Tier == nil || *r.Tier != 2 {
				t.Fatalf("%s: row %s is not at tier 2", tc.tool, r.Name)
			}
		}
		// gate.yaml is YAML, and its map is the preset the sample reads with, in one line.
		y, _ := os.ReadFile(filepath.Join(dir, "gate.yaml"))
		var cfg struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Describe   struct {
				Items string      `yaml:"items"`
				Map   presets.Map `yaml:"map"`
			} `yaml:"describe"`
		}
		if err := yaml.Unmarshal(y, &cfg); err != nil {
			t.Fatalf("%s: gate.yaml: %v\n%s", tc.tool, err, y)
		}
		sample, _ := os.ReadFile(tc.sample)
		var v any
		dec := json.NewDecoder(bytes.NewReader(sample))
		dec.UseNumber()
		_ = dec.Decode(&v)
		want, err := presets.Propose(v)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(cfg.Describe.Map)
		b, _ := json.Marshal(want.Map)
		if cfg.APIVersion != "clearance.gate/v1" || cfg.Kind != k.Name || !bytes.Equal(a, b) {
			t.Fatalf("%s: gate.yaml %+v, map %s, want %s", tc.tool, cfg, a, b)
		}
		if n := strings.Count(string(y), "map:"); n != 1 || !regexp.MustCompile(`(?m)^  map: \{.*\}$`).Match(y) {
			t.Fatalf("%s: the map is not one line:\n%s", tc.tool, y)
		}
		// Negative: gate init never replaces a file.
		if code, _, errw := runCLI("gate", "init", "--tool", tc.tool, "--sample", tc.sample, "--out", dir); code != 1 || !strings.Contains(errw, "exists") {
			t.Fatalf("%s: a second gate init: %d %q", tc.tool, code, errw)
		}
	}
	// Usage errors and a sample it cannot read.
	if code, _, _ := runCLI("gate", "init", "--tool", "x"); code != 2 {
		t.Fatalf("no sample: %d", code)
	}
	bad := writeJSON(t, "bad.json", []any{map[string]any{"type": "t", "id": "1"}})
	if code, _, errw := runCLI("gate", "init", "--tool", "x", "--sample", bad, "--out", t.TempDir()); code != 1 || !strings.Contains(errw, "action") {
		t.Fatalf("a sample with no action: %d %q", code, errw)
	}
}

// docRow is one row of docs/gate/subjects.md "The Terraform baseline": its tier and the rule names it gives.
type docRow struct {
	tier  string
	rules []string
}

func terraformBaselineDoc(t *testing.T) ([]docRow, map[string][]string) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/gate/subjects.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "**The Terraform baseline**")
	if start < 0 {
		t.Fatal("docs/gate/subjects.md has no Terraform baseline")
	}
	section := doc[start:]
	section = section[:strings.Index(section, "**Protected workspaces.**")]
	tick := regexp.MustCompile("`([^`]+)`")
	var rows []docRow
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if !strings.HasPrefix(line, "| ") || len(cells) != 3 || strings.TrimSpace(cells[1]) == "Tier" {
			continue
		}
		var rules []string
		prefix := ""
		for _, m := range tick.FindAllStringSubmatch(cells[2], -1) {
			name := m[1]
			if strings.Contains(name, " ") { // `the plan`: a subject, not a rule
				continue
			}
			if i := strings.Index(name, ":"); i >= 0 {
				prefix = name[:i+1]
			} else {
				name = prefix + name // `tf-type:iam` / `security-group`: the same prefix
			}
			rules = append(rules, name)
		}
		rows = append(rows, docRow{strings.TrimSpace(cells[1]), rules})
	}
	// The type globs, by category: "**iam** `aws_iam_*`, ...; **security-group** ...".
	globs := map[string][]string{}
	cat := regexp.MustCompile(`\*\*([a-z-]+)\*\*`)
	typesPara := section[strings.Index(section, "The type globs"):]
	typesPara = typesPara[:strings.Index(typesPara, "GET /v1/clearance-policy")]
	marks := cat.FindAllStringSubmatchIndex(typesPara, -1)
	for i, m := range marks {
		end := len(typesPara)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		name := typesPara[m[2]:m[3]]
		for _, g := range tick.FindAllStringSubmatch(typesPara[m[1]:end], -1) {
			globs[name] = append(globs[name], g[1])
		}
	}
	if len(rows) < 7 || len(globs) != 5 {
		t.Fatalf("read %d rows and %d categories from the doc", len(rows), len(globs))
	}
	return rows, globs
}

// SDK-13 Done when 3: `kinds explain terraform-plan --table` matches docs/gate/subjects.md "The Terraform baseline".
func TestKindsExplainTerraformMatchesTheDocs(t *testing.T) {
	code, out, errw := runCLI("kinds", "explain", "terraform-plan", "--table")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	type line struct{ typ, op, tier, why string }
	byRule := map[string]line{}
	var defaultLine, noItems line
	name := regexp.MustCompile("^`([^`]+)`")
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "| ") || strings.HasPrefix(l, "| Item type") {
			continue
		}
		c := strings.Split(strings.Trim(l, "| "), " | ")
		ln := line{c[0], c[1], c[2], c[3]}
		switch m := name.FindStringSubmatch(ln.why); {
		case m != nil:
			byRule[m[1]] = ln
		case strings.Contains(ln.why, "defaultTier"):
			defaultLine = ln
		case ln.op == "no items":
			noItems = ln
		}
	}
	rows, globs := terraformBaselineDoc(t)
	named := map[string]bool{}
	for _, r := range rows {
		for _, rule := range r.rules {
			named[rule] = true
			var got line
			switch rule {
			case "tf:create", "tf:update": // "everything else": the default tier
				got = defaultLine
			case "tf:no-change": // a plan that changes nothing: the core's no-items rule
				got = noItems
				if got.tier == "at least 1" {
					got.tier = "1"
				}
			default:
				got = byRule[rule]
			}
			if got.tier != r.tier {
				t.Errorf("%s: the table says tier %q, the doc %q", rule, got.tier, r.tier)
			}
		}
	}
	// Every rule of the table is in the doc, and every glob the doc names is in its category's row.
	for rule := range byRule {
		if !named[rule] {
			t.Errorf("the table's %s is not in the doc", rule)
		}
	}
	for cat, gs := range globs {
		l, ok := byRule["tf-type:"+cat]
		if !ok {
			t.Errorf("no row for %s", cat)
			continue
		}
		types := strings.Split(l.typ, ", ")
		for _, g := range gs {
			if !slices.Contains(types, g) {
				t.Errorf("%s: the doc names %s, the table does not", cat, g)
			}
		}
	}
	if byRule["tf:destroy"].op != "delete" || byRule["tf:tag-only"].op != "update" {
		t.Errorf("ops: %+v", byRule)
	}
	// manifest-tree has no table: its tiers are the core's Go.
	if code, _, _ := runCLI("kinds", "explain", "manifest-tree", "--table"); code != 1 {
		t.Errorf("manifest-tree: %d", code)
	}
	if code, _, _ := runCLI("kinds", "explain", "terraform-plan"); code != 2 {
		t.Errorf("no --table: %d", code)
	}
}

// kinds fmt prints CEL rules back as rows, and what it prints lints and decides the same.
func TestKindsFmt(t *testing.T) {
	p := testPack(3)
	p["itemRules"].([]any)[0].(map[string]any)["when"] = `item.op in ["delete"]`
	in := writeJSON(t, "cel.json", p)
	code, out, errw := runCLI("kinds", "fmt", in)
	if code != 0 {
		t.Fatalf("%d %q", code, errw)
	}
	var k kinds.Kind
	if err := json.Unmarshal([]byte(out), &k); err != nil {
		t.Fatal(err)
	}
	if len(k.Rows) != 1 || len(k.ItemRules) != 0 || k.Rows[0].Name != "db:drop" || !slices.Equal(k.Rows[0].When.Op, []string{"delete"}) {
		t.Fatalf("fmt: %s", out)
	}
	formatted := filepath.Join(t.TempDir(), "rows.json")
	if err := os.WriteFile(formatted, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI("kinds", "lint", formatted); code != 0 {
		t.Fatalf("the formatted pack: %d %q", code, out)
	}
	if code, _, _ := runCLI("kinds", "fmt"); code != 2 {
		t.Fatalf("no pack: %d", code)
	}
}

// kinds lint warns, without failing, when a fieldsUnder row raises above defaultTier.
func TestKindsLintWarnsOnARaisingFieldsUnderRow(t *testing.T) {
	p := testPack(3)
	p["rows"] = []any{map[string]any{"name": "db:replicas", "when": map[string]any{"fieldsUnder": []any{"/replicas"}}, "tier": 3}}
	code, out, _ := runCLI("kinds", "lint", writeJSON(t, "warn.json", p))
	if code != 0 || !strings.Contains(out, "warning           row db:replicas raises to tier 3 with fieldsUnder") {
		t.Fatalf("%d %q", code, out)
	}
	p["rows"] = []any{map[string]any{"name": "db:tags", "when": map[string]any{"fieldsUnder": []any{"/tags"}}, "tier": 1}}
	if code, out, _ := runCLI("kinds", "lint", writeJSON(t, "nowarn.json", p)); code != 0 || strings.Contains(out, "warning") {
		t.Fatalf("a lowering row: %d %q", code, out)
	}
}
