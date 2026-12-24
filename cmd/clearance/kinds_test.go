package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
)

func testPack(expectTier int) map[string]any {
	desc := map[string]any{
		"subject":     map[string]any{"kind": "io.example.db", "version": 1, "rootFn": "merkle/1", "root": strings.Repeat("0", 64)},
		"target":      map[string]any{"environment": "prod"},
		"items":       []any{map[string]any{"type": "table", "id": "public.users", "op": "delete"}},
		"source":      map[string]any{"repo": "example/m", "commit": strings.Repeat("a", 40)},
		"describedBy": map[string]any{"provider": "example"},
	}
	return map[string]any{
		"apiVersion": "clearance.kind/v1", "name": "io.example.db", "version": 1, "root": "merkle/1", "defaultTier": 1,
		"itemTypes": []any{map[string]any{"type": "table"}},
		"itemRules": []any{map[string]any{"name": "db:drop", "types": []any{"table"}, "when": "item.op == 'delete'", "tier": 3, "class": []any{"data-integrity"}}},
		"tests":     []any{map[string]any{"name": "a drop", "description": desc, "expect": map[string]any{"tier": expectTier, "rules": []any{"db:drop"}}}},
	}
}

func writeJSON(t *testing.T, name string, v any) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	b, _ := json.Marshal(v)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKindsLint(t *testing.T) {
	for _, n := range []string{"manifest-tree", "terraform-plan"} {
		code, out, errw := runCLI("kinds", "lint", "../../internal/kinds/builtin/"+n+".json")
		if code != 0 || !strings.Contains(out, n+" version 1") || !strings.Contains(out, "CEL               ok") {
			t.Errorf("%s: %d %q %q", n, code, out, errw)
		}
		// The core computes a built-in kind's classes itself, so its rules need none.
		if strings.Contains(out, "names no class") {
			t.Errorf("%s: a class warning for a built-in kind: %q", n, out)
		}
	}
	code, out, errw := runCLI("kinds", "lint", writeJSON(t, "good.json", testPack(3)))
	if code != 0 || !strings.Contains(out, "fixture tests     1 run, 1 passed") {
		t.Fatalf("a good pack: %d %q %q", code, out, errw)
	}
	// A wrong expectation fails, and says what differed.
	code, out, _ = runCLI("kinds", "lint", writeJSON(t, "bad.json", testPack(2)))
	if code != 1 || !strings.Contains(out, "FAIL") || !strings.Contains(out, "expected tier 2, got tier 3") {
		t.Fatalf("a wrong expectation: %d %q", code, out)
	}
	// CEL that does not compile fails.
	p := testPack(3)
	p["itemRules"].([]any)[0].(map[string]any)["when"] = "item.op =="
	if code, out, _ = runCLI("kinds", "lint", writeJSON(t, "cel.json", p)); code != 1 || !strings.Contains(out, "db:drop") {
		t.Fatalf("bad CEL: %d %q", code, out)
	}
	// One failing pack among good ones is exit 1; no argument is a usage error.
	if code, _, _ = runCLI("kinds", "lint", writeJSON(t, "g.json", testPack(3)), writeJSON(t, "b.json", testPack(1))); code != 1 {
		t.Fatal(code)
	}
	if code, _, _ = runCLI("kinds", "lint"); code != 2 {
		t.Fatal(code)
	}
}

// A rule with no class is a warning that says what is recorded, never a failure (#549).
func TestKindsLintWarnsOfARuleWithNoClass(t *testing.T) {
	code, out, _ := runCLI("kinds", "lint", writeJSON(t, "classed.json", testPack(3)))
	if code != 0 || strings.Contains(out, "warning") {
		t.Fatalf("every rule names a class: %d %q", code, out)
	}
	p := testPack(3)
	delete(p["itemRules"].([]any)[0].(map[string]any), "class")
	p["changeRules"] = []any{map[string]any{"name": "db:many", "when": "size(change.items) > 100", "tier": 2}}
	p["rows"] = []any{
		map[string]any{"name": "db:update", "when": map[string]any{"op": []any{"update"}}, "tier": 2},
		map[string]any{"name": "db:create", "when": map[string]any{"op": []any{"create"}}, "tier": 1, "class": []any{"availability"}},
	}
	code, out, errw := runCLI("kinds", "lint", writeJSON(t, "classless.json", p))
	if code != 0 || errw != "" {
		t.Fatalf("a warning is not a failure: %d %q %q", code, out, errw)
	}
	if strings.Contains(out, "rule db:create names no class") {
		t.Errorf("a warning for a table row that names a class: %q", out)
	}
	for _, rule := range []string{"db:drop", "db:many", "db:update"} {
		if !strings.Contains(out, "warning: rule "+rule+" names no class") {
			t.Errorf("no warning for %s: %q", rule, out)
		}
	}
	if !strings.Contains(out, "the change is recorded as availability\n") {
		t.Errorf("the warning does not say what is recorded: %q", out)
	}
}

func TestGateTest(t *testing.T) {
	pack := testPack(3)
	desc := pack["tests"].([]any)[0].(map[string]any)["description"]
	k, in := writeJSON(t, "k.json", pack), writeJSON(t, "d.json", desc)
	code, out, errw := runCLI("gate", "test", "--kind", k, "--input", in)
	if code != 0 || !strings.Contains(out, "tier 3  table public.users") || !strings.Contains(out, "fired db:drop (tier 3), class data-integrity") || !strings.Contains(out, "change tier 3") {
		t.Fatalf("%d %q %q", code, out, errw)
	}
	// A description the kind does not bind is refused.
	d := desc.(map[string]any)
	d["items"] = []any{map[string]any{"type": "view", "id": "v", "op": "create"}}
	if code, out, _ = runCLI("gate", "test", "--kind", k, "--input", writeJSON(t, "d2.json", d)); code != 1 || !strings.Contains(out, "DG-UNBOUND") {
		t.Fatalf("%d %q", code, out)
	}
	// A built-in kind binds, and says its tiers are not evaluated here.
	tf := "../../internal/kinds/builtin/manifest-tree.json"
	md := map[string]any{
		"subject": map[string]any{"kind": "manifest-tree", "version": 1, "rootFn": "tree/1", "root": strings.Repeat("a", 64)},
		"target":  map[string]any{"environment": "prod"}, "items": []any{map[string]any{"type": "v1/Secret", "id": "a/b", "op": "create"}},
		"source": map[string]any{"repo": "e/w", "commit": strings.Repeat("b", 40)}, "describedBy": map[string]any{"provider": "t"},
	}
	if code, out, _ = runCLI("gate", "test", "--kind", tf, "--input", writeJSON(t, "m.json", md)); code != 0 || !strings.Contains(out, "not evaluated") {
		t.Fatalf("%d %q", code, out)
	}
	if code, _, _ = runCLI("gate", "test", "--kind", k); code != 2 {
		t.Fatal(code)
	}
}

// A pack that lists a kind twice is one the core refuses (kinds.ParsePack), so lint fails it and gate test refuses it,
// whichever copy the description names (CodeRabbit, PR #514).
func TestLintAndGateTestRefuseAKindListedTwice(t *testing.T) {
	one, _ := json.Marshal(testPack(3))
	two := testPack(3)
	two["defaultTier"] = 2
	tb, _ := json.Marshal(two)
	dup := writeJSON(t, "dup.json", json.RawMessage("["+string(one)+","+string(tb)+"]"))
	if _, err := kinds.ParsePack(mustRead(t, dup)); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("the loader: %v", err)
	}
	code, out, _ := runCLI("kinds", "lint", dup)
	if code != 1 || !strings.Contains(out, "io.example.db is in the pack twice") {
		t.Fatalf("lint: %d %q", code, out)
	}
	desc := testPack(3)["tests"].([]any)[0].(map[string]any)["description"]
	code, _, errw := runCLI("gate", "test", "--kind", dup, "--input", writeJSON(t, "d.json", desc))
	if code != 1 || !strings.Contains(errw, "io.example.db is in the pack twice") {
		t.Fatalf("gate test: %d %q", code, errw)
	}
	// One copy is still a good pack.
	if code, out, _ = runCLI("kinds", "lint", writeJSON(t, "single.json", json.RawMessage("["+string(one)+"]"))); code != 0 {
		t.Fatalf("one copy: %d %q", code, out)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// SDK-2 Done when 6: `clearance gate test` prints each item's tier and the rules that fired, with their classes, for
// the SDK-2 test pack (internal/kinds/kindstest), as a one-kind file and as a pack of several kinds.
func TestGateTestPrintsTheTestPacksTiersAndRules(t *testing.T) {
	pack := kindstest.Pack(t)
	dir := t.TempDir()
	desc := kindstest.Description(t, "prod", map[string]any{"engine": "postgres"},
		kindstest.Item{Type: "table", ID: "public.users", Op: "delete"}, kindstest.Item{Type: "index", ID: "users_email", Op: "create"},
		kindstest.Item{Type: "table", ID: "public.orders", Op: "update", Fields: []string{"/columns/total"}})
	in := writeJSON(t, "d.json", desc)
	other := kindstest.Kind()
	other["name"] = "com.example.other"
	ob, _ := json.Marshal(other)
	for name, raw := range map[string][]byte{"one kind": pack, "a pack of two": []byte("[" + string(ob) + "," + string(pack) + "]")} {
		k := kindstest.Write(t, dir, strings.ReplaceAll(name, " ", "-")+".json", raw)
		code, out, errw := runCLI("gate", "test", "--kind", k, "--input", in)
		for _, want := range []string{
			"pack " + k + " (" + kinds.PackDigest(raw) + ")",
			"tier 3  table public.users", "fired db:drop (tier 3), class data-integrity",
			"tier 2  index users_email", "fired db:index (tier 2), class availability",
			"tier 1  table public.orders", "no rule fired: the kind's default tier",
			"change rule db:no-window fired (tier 3)", "change tier 3",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the output does not say %q:\n%s", name, want, out)
			}
		}
		if code != 0 {
			t.Fatalf("%s: %d %q", name, code, errw)
		}
		if code, out, _ := runCLI("kinds", "lint", k); code != 0 {
			t.Errorf("%s: lint %d %s", name, code, out)
		}
	}
}
