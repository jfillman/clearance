package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate/generic"
	"github.com/jfillman/clearance/internal/kinds"
)

// SDK-13 Done when 2: gate init on the Flyway and Helm samples (ours, and SDK-8's examples') writes configs that pass
// kinds lint, gate test and `gate hold --dry-run` as written; every item type starts at tier 2.
func TestGateInitOnTheFlywayAndHelmSamples(t *testing.T) {
	for _, tc := range []struct{ tool, sample string }{
		{"flyway", "../../internal/kinds/presets/testdata/flyway-info.json"},
		{"helm", "../../internal/kinds/presets/testdata/helm-diff.json"},
		{"flyway", "../../examples/gates/flyway/flyway-info.sample.json"},
		{"helm", "../../examples/gates/helm/helm-template.sample.yaml"},
	} {
		name := tc.tool + " " + filepath.Base(tc.sample)
		dir := t.TempDir()
		code, out, errw := runCLI("gate", "init", "--tool", tc.tool, "--sample", tc.sample, "--out", dir)
		if code != 0 {
			t.Fatalf("%s: gate init %d %q %q", name, code, out, errw)
		}
		pack := filepath.Join(dir, "pack.json")
		base := filepath.Base(tc.sample)
		fixture := filepath.Join(dir, "fixtures", slug(strings.TrimSuffix(base, filepath.Ext(base)))+".json")
		if code, out, errw := runCLI("kinds", "lint", pack); code != 0 || !strings.Contains(out, "fixture tests     1 run, 1 passed") {
			t.Fatalf("%s: kinds lint %d %q %q", name, code, out, errw)
		}
		if code, out, errw := runCLI("gate", "test", "--kind", pack, "--input", fixture); code != 0 || !strings.Contains(out, "change tier 2") {
			t.Fatalf("%s: gate test %d %q %q", name, code, out, errw)
		}
		// The pack never guesses lower than 2.
		raw, _ := os.ReadFile(pack)
		var k kinds.Kind
		if err := json.Unmarshal(raw, &k); err != nil {
			t.Fatal(err)
		}
		if k.Name != "com.example."+tc.tool || k.DefaultTier != 2 || len(k.Rows) == 0 || len(k.ItemRules) != 0 {
			t.Fatalf("%s: %s default %d, %d rows", name, k.Name, k.DefaultTier, len(k.Rows))
		}
		for _, r := range k.Rows {
			if r.Tier == nil || *r.Tier != 2 {
				t.Fatalf("%s: row %s is not at tier 2", name, r.Name)
			}
		}
		// gate.yaml is clearance.gate/v1 as SDK-8 loads it, with the map a one-line preset.
		cfgPath := filepath.Join(dir, "gate.yaml")
		g, err := generic.Load(cfgPath)
		if err != nil {
			y, _ := os.ReadFile(cfgPath)
			t.Fatalf("%s: SDK-8 refuses gate.yaml: %v\n%s", name, err, y)
		}
		if g.Config.Kind.Name != k.Name || g.Config.Describe.Map.Preset == nil {
			t.Fatalf("%s: %+v", name, g.Config)
		}
		y, _ := os.ReadFile(cfgPath)
		if n := strings.Count(string(y), "map:"); n != 1 || !regexp.MustCompile(`(?m)^  map: \{preset: .*\}$`).Match(y) {
			t.Fatalf("%s: the map is not one line:\n%s", name, y)
		}
		// `gate hold --dry-run` describes the sample with it, and the description is the fixture's and tiers as it.
		code, desc, errw := runCLI("gate", "hold", "--dry-run", "--config", cfgPath, "--repo", "example/"+tc.tool, "--head", strings.Repeat("0", 40))
		if code != 0 {
			t.Fatalf("%s: gate hold --dry-run %d %q", name, code, errw)
		}
		held := filepath.Join(dir, "held.json")
		if err := os.WriteFile(held, []byte(desc), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, errw := runCLI("gate", "test", "--kind", pack, "--input", held); code != 0 || !strings.Contains(out, "change tier 2") {
			t.Fatalf("%s: gate test of the dry run %d %q %q", name, code, out, errw)
		}
		var a, b map[string]any
		fx, _ := os.ReadFile(fixture)
		_ = json.Unmarshal(fx, &a)
		_ = json.Unmarshal([]byte(desc), &b)
		ra, _ := json.Marshal(a["items"])
		rb, _ := json.Marshal(b["items"])
		if !bytes.Equal(ra, rb) || a["subject"].(map[string]any)["root"] != b["subject"].(map[string]any)["root"] {
			t.Fatalf("%s: the dry run's items %s, the fixture's %s", name, rb, ra)
		}
		// Negative: gate init never replaces a file.
		if code, _, errw := runCLI("gate", "init", "--tool", tc.tool, "--sample", tc.sample, "--out", dir); code != 1 || !strings.Contains(errw, "exists") {
			t.Fatalf("%s: a second gate init: %d %q", name, code, errw)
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
	p["rows"] = []any{map[string]any{"name": "db:tags", "when": map[string]any{"fieldsUnder": []any{"/tags"}}, "tier": 1, "class": []any{"availability"}}}
	if code, out, _ := runCLI("kinds", "lint", writeJSON(t, "nowarn.json", p)); code != 0 || strings.Contains(out, "warning") {
		t.Fatalf("a lowering row: %d %q", code, out)
	}
}

// Samples whose names meet, one of them another's name with a number, each get a fixture of their own.
func TestGateInitNamesEveryFixtureOnce(t *testing.T) {
	dir := t.TempDir()
	args := []string{"gate", "init", "--tool", "x", "--out", filepath.Join(dir, "out")}
	for i, name := range []string{"first/a-3.json", "first/a.json", "second/a.json"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`[{"type": "t", "id": "id-%d", "action": "create"}]`, i)), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--sample", path)
	}
	if code, out, errw := runCLI(args...); code != 0 {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	files, err := os.ReadDir(filepath.Join(dir, "out", "fixtures"))
	if err != nil || len(files) != 3 {
		t.Fatalf("%v %v", files, err)
	}
}

// A number is one type to gate init and to the gate, however the tool writes it: the pack init writes has the row.
func TestGateInitReadsNumbersAsTheGateDoes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	if err := os.WriteFile(path, []byte(`[{"type": 1.0, "id": "x", "action": "create"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errw := runCLI("gate", "init", "--tool", "x", "--out", dir, "--sample", path); code != 0 {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pack.json"))
	var k kinds.Kind
	if err != nil || json.Unmarshal(raw, &k) != nil {
		t.Fatal(err)
	}
	if len(k.Rows) != 1 || !slices.Equal(k.Rows[0].When.Type, []string{"1"}) {
		t.Fatalf("%+v", k.Rows)
	}
}

// Rule names that are the same up to the limit stay apart, and within it.
func TestGateInitKeepsRuleNamesWithinTheLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	long := strings.Repeat("a", 70)
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`[{"type": "%s1", "id": "x", "action": "create"}, {"type": "%s2", "id": "y", "action": "create"}]`, long, long)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errw := runCLI("gate", "init", "--tool", "x", "--out", dir, "--sample", path); code != 0 {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pack.json"))
	var k kinds.Kind
	if err != nil || json.Unmarshal(raw, &k) != nil || len(k.Rows) != 2 {
		t.Fatal(err, string(raw))
	}
	if a, b := k.Rows[0].Name, k.Rows[1].Name; a == b || len(a) > 60 || len(b) > 60 {
		t.Fatalf("%q and %q", a, b)
	}
}

// The items expression gate init writes compiles for a list under any member name, CEL's own words too.
func TestGateInitWritesAnItemsExpressionThatCompiles(t *testing.T) {
	for _, member := range []string{"true", "false", "null", "in", "as", "for", "changes", "a-b"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "s.json")
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{%q: [{"type": "t", "id": "x", "action": "create"}]}`, member)), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, errw := runCLI("gate", "init", "--tool", "x", "--out", dir, "--sample", path); code != 0 {
			t.Fatalf("%s: %d %q %q", member, code, out, errw)
		}
		if _, err := generic.Load(filepath.Join(dir, "gate.yaml")); err != nil {
			t.Errorf("%s: %v", member, err)
		}
	}
}
