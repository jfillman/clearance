package decidetest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ExampleEdit is one edit of docs/examples/policy-bundle.json, and whether the loader (and the schema) accepts the
// result.
type ExampleEdit struct {
	Name  string
	Edit  func(m map[string]any)
	Valid bool
}

// ExampleEdits are the edits the policy schema and the loader must judge the same way.
func ExampleEdits() []ExampleEdit {
	scope := `{"name":"d","file":"f.yaml","rules":%s,"whole_file":{"rule":"R","hint":"h"},"human":{"rule":"R","hint":"h"},"loosened":{"rule":"R","hint":"h"}%s}`
	return []ExampleEdit{
		{"the example", func(m map[string]any) {}, true},
		{"wrong apiVersion", func(m map[string]any) { m["apiVersion"] = "clearance.policy/v2" }, false},
		{"name reserved", func(m map[string]any) { m["name"] = "clearance-core" }, false},
		{"name upper case", func(m map[string]any) { m["name"] = "Example" }, false},
		{"version empty", func(m map[string]any) { m["version"] = "" }, false},
		{"unknown key", func(m map[string]any) { m["owner"] = "x" }, false},
		{"unknown tool key", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["cost"] = 1 }, false},
		{"tool tier 4", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["tier"] = 4 }, false},
		{"tool target missing", func(m map[string]any) { delete(m["tools"].([]any)[0].(map[string]any), "target") }, false},
		{"tool target unknown", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["target"] = "middle" }, false},
		{"var type", func(m map[string]any) { m["vars"].([]any)[0].(map[string]any)["type"] = "string" }, false},
		{"var name with a dot", func(m map[string]any) { m["vars"].([]any)[0].(map[string]any)["name"] = "a.b" }, false},
		{"rule without a hint", func(m map[string]any) { delete(m["rules"].([]any)[0].(map[string]any), "hint") }, false},
		{"source without versions", func(m map[string]any) {
			m["sources"] = []any{map[string]any{"name": "s", "version_pointer": "/v", "compatible": []any{}}}
		}, false},
		{"source pointer without a slash", func(m map[string]any) {
			m["sources"] = []any{map[string]any{"name": "s", "version_pointer": "v", "compatible": []any{1}}}
		}, false},
		{"document with inline rules", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"open"}]}`, ""))}
		}, true},
		{"document rules neither inline nor source", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{}`, ""))}
		}, false},
		{"document rules both", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"source":"s","inline":[]}`, ""))}
		}, false},
		{"document rule scope unknown", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"agent"}]}`, ""))}
		}, false},
		{"propose rule without the propose finding", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"propose"}]}`, ""))}
		}, false},
		{"propose rule with the propose finding", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"propose"}]}`, `,"propose":{"rule":"R","hint":"h"}`))}
		}, true},
		{"proposeOn on an open rule", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"open","proposeOn":["added"]}]}`, ""))}
		}, false},
		{"keyed with protected values and no protected_change", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"keyed":[{"rule":"R","at":"/e","key":"name","attribute":"tier","changed":{"message":"m"},"protected":["flight"]}]`))}
		}, false},
		{"null description", func(m map[string]any) { m["description"] = nil }, true},
		{"null tools", func(m map[string]any) { m["tools"] = nil }, true},
		{"null pr_tools", func(m map[string]any) { m["pr_tools"] = nil }, true},
		{"null profile_sections", func(m map[string]any) { m["profile_sections"] = nil }, true},
		{"null sources", func(m map[string]any) { m["sources"] = nil }, true},
		{"null vars", func(m map[string]any) { m["vars"] = nil; m["rules"] = nil }, true},
		{"null arg_checks", func(m map[string]any) { m["arg_checks"] = nil }, true},
		{"null documents", func(m map[string]any) { m["documents"] = nil }, true},
		{"null app", func(m map[string]any) { m["app"] = nil }, true},
		{"null rules", func(m map[string]any) { m["rules"] = nil }, true},
		{"null apiVersion", func(m map[string]any) { m["apiVersion"] = nil }, false},
		{"null name", func(m map[string]any) { m["name"] = nil }, false},
		{"null version", func(m map[string]any) { m["version"] = nil }, false},
		{"empty tool name", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["name"] = "" }, true},
		{"null tool name", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["name"] = nil }, true},
		{"null tool tier", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["tier"] = nil }, true},
		{"null tool description", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["description"] = nil }, true},
		{"null tool required_args", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["required_args"] = nil }, true},
		{"null tool github_cost", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["github_cost"] = nil }, true},
		{"null tool propose_only", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["propose_only"] = nil }, true},
		{"null tool writes_files", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["writes_files"] = nil }, true},
		{"null tool reads_repo", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["reads_repo"] = nil }, true},
		{"null tool receipt", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["receipt"] = nil }, true},
		{"null tool target", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["target"] = nil }, false},
		{"null rule order", func(m map[string]any) { m["rules"].([]any)[0].(map[string]any)["order"] = nil }, true},
		{"null rule problems", func(m map[string]any) { m["rules"].([]any)[0].(map[string]any)["problems"] = nil }, true},
		{"null rule hint", func(m map[string]any) { m["rules"].([]any)[0].(map[string]any)["hint"] = nil }, false},
		{"null arg check checks", func(m map[string]any) {
			m["arg_checks"] = []any{map[string]any{"when": "true", "checks": nil}}
		}, true},
		{"document with null inline", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":null}`, ""))}
		}, true},
		{"document with null propose and null invariants", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"propose":null,"keyed":null,"counted":null`))}
		}, true},
		{"document null propose with a propose rule", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"propose"}]}`, `,"propose":null`))}
		}, false},
		{"pointer rule with null why, proposeOn, order and default", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"open","why":null,"proposeOn":null,"order":null,"default":null}]}`, ""))}
		}, true},
		{"keyed with null protected and protected_change", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"keyed":[{"rule":"R","at":"/e","key":"name","attribute":"tier","changed":{"message":"m"},"protected":null,"protected_change":null}]`))}
		}, true},
		{"keyed with null changed", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"keyed":[{"rule":"R","at":"/e","key":"name","attribute":"tier","changed":null}]`))}
		}, false},
		{"keyed with protected and null protected_change", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"keyed":[{"rule":"R","at":"/e","key":"name","attribute":"tier","changed":{"message":"m"},"protected":["x"],"protected_change":null}]`))}
		}, false},
		{"counted with null items, name and when", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","items":null,"counters":[{"name":null,"when":null,"fewer":{"message":"m"}}]}]`))}
		}, true},
		{"counted with null counters", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":null}]`))}
		}, false},
		{"propose finding empty with no propose rule", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"propose":{}`))}
		}, true},
		{"propose finding with an empty hint and a propose rule", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"propose"}]}`, `,"propose":{"rule":"R","hint":""}`))}
		}, false},
		{"counted condition with equals and a null is_not", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":[{"fewer":{"message":"m"},"when":[{"field":["a"],"equals":1,"is_not":null}]}]}]`))}
		}, true},
		{"counted condition with is_not and a null equals", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":[{"fewer":{"message":"m"},"when":[{"field":["a"],"equals":null,"is_not":2}]}]}]`))}
		}, true},
		{"counted condition with both operands null", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":[{"fewer":{"message":"m"},"when":[{"field":["a"],"equals":null,"is_not":null}]}]}]`))}
		}, false},
		{"counted condition with neither operand", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":[{"fewer":{"message":"m"},"when":[{"field":["a"]}]}]}]`))}
		}, false},
		{"counted condition with both equals and is_not", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":[{"fewer":{"message":"m"},"when":[{"field":["a"],"equals":1,"is_not":2}]}]}]`))}
		}, false},
	}
}

// BadFixture is a bundle the load refuses, with a part of its message.
type BadFixture struct {
	Name string
	Data []byte
	Want string
}

// BadFixtures are edits of the fixture bundle that the load refuses, its source being FixtureSource.
func BadFixtures(t testing.TB) []BadFixture {
	t.Helper()
	fixture := read(t, FixtureBundle())
	edit := func(f func(m map[string]any)) []byte { return edited(t, fixture, f) }
	return []BadFixture{
		{"var does not compile", edit(func(m map[string]any) { m["vars"].([]any)[0].(map[string]any)["expr"] = "args['app'] &&" }), "does not compile"},
		{"var is not its type", edit(func(m map[string]any) { m["vars"].([]any)[0].(map[string]any)["expr"] = "1" }), "not bool"},
		{"arg check reads nothing declared", edit(func(m map[string]any) {
			m["arg_checks"].([]any)[0].(map[string]any)["checks"] = []any{"nope.x"}
		}), "does not compile"},
		{"app is not a string", edit(func(m map[string]any) { m["app"] = "1" }), "not string"},
		{"app reads a var", edit(func(m map[string]any) { m["app"] = "ctx.has_forge_app ? 'x' : ''" }), "does not compile"},
		{"problems from no document", edit(func(m map[string]any) {
			for _, r := range m["rules"].([]any) {
				if _, ok := r.(map[string]any)["problems"]; ok {
					r.(map[string]any)["problems"] = "nope"
				}
			}
		}), "not one of its documents"},
		{"incompatible source", edit(func(m map[string]any) {
			m["sources"].([]any)[0].(map[string]any)["compatible"] = []any{7}
		}), "this bundle is written for [7]"},
		{"unknown field", edit(func(m map[string]any) { m["surprise"] = true }), "unknown field"},
		{"wrong format", edit(func(m map[string]any) { m["apiVersion"] = "v0" }), "apiVersion"},
		{"no such source", edit(func(m map[string]any) {
			m["documents"].([]any)[0].(map[string]any)["rules"] = map[string]any{"source": "x"}
		}), "unknown source"},
	}
}

func read(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func edited(t testing.TB, bundle []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(bundle, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// LoadCase is what one install loads: its bundle files in order and its source documents by name, and whether a core
// starts with them. Want is a part of the refusal, "" when it is accepted or when only the refusal matters.
type LoadCase struct {
	Name     string
	Bundles  [][]byte
	Sources  map[string][]byte
	Accepted bool
	Want     string
}

// CostlyRule is a bundle whose one rule, EX001, has a worst-case cost over the limit.
const CostlyRule = `{"apiVersion":"clearance.policy/v1","name":"costly","version":"1","rules":[{"id":"EX001","name":"n",
 "expr":"effective.tools.exists(a, effective.tools.exists(b, a + b == 'x'))","message":"m","hint":"h","order":501}]}`

// LoadCases are the bundles of the repository's tests, good and bad, as installs would load them: the example and the
// fixture, every edit of them, two or more bundles together, and sources that are missing or wrong.
func LoadCases(t testing.TB) []LoadCase {
	t.Helper()
	example := read(t, filepath.Join(Root(), "docs", "examples", "policy-bundle.json"))
	fixture, source := read(t, FixtureBundle()), read(t, FixtureSource())
	forge := map[string][]byte{"forge": source}
	named := func(name string, rest ...string) []byte {
		return []byte(`{"apiVersion":"clearance.policy/v1","name":"` + name + `","version":"1"` + strings.Join(rest, "") + `}`)
	}
	const (
		tool = `,"tools":[{"name":"a.b","target":"none"}]`
		rule = `,"rules":[{"id":"EX900","name":"n","expr":"false","message":"m","hint":"h","order":900}]`
		vars = `,"vars":[{"name":"v","type":"bool","expr":"true"}]`
	)
	field := `,"rules":[{"id":"EX002","name":"n","expr":"tool.nope == 1","message":"m","hint":"h","order":502}]`
	out := []LoadCase{
		{Name: "the fixture", Bundles: [][]byte{fixture}, Sources: forge, Accepted: true},
		{Name: "the fixture and the example", Bundles: [][]byte{fixture, example}, Sources: forge, Accepted: true},
		{Name: "a bundle with only a name", Bundles: [][]byte{named("bare")}, Accepted: true},
		{Name: "the invalid fixture", Bundles: [][]byte{read(t, filepath.Join(Root(), "testdata", "schemas", "invalid", "policy-bundle.json"))}, Want: "bad tier or target"},
		{Name: "a rule over the cost limit", Bundles: [][]byte{[]byte(CostlyRule)}, Want: "decide: rule EX001: worst-case cost "},
		{Name: "a rule over the cost limit in the second bundle", Bundles: [][]byte{example, []byte(strings.ReplaceAll(CostlyRule, "EX001", "EX009"))}, Want: "decide: rule EX009: worst-case cost "},
		{Name: "a rule that reads a field that is not there", Bundles: [][]byte{named("field", field)}, Want: "decide: rule EX002 does not compile"},
		{Name: "one bundle twice", Bundles: [][]byte{example, example}, Want: `"example" is loaded twice`},
		{Name: "two bundles with one tool", Bundles: [][]byte{named("one", tool), named("two", tool)}, Want: `tool "a.b" is registered twice`},
		{Name: "two bundles with one rule", Bundles: [][]byte{named("one", rule), named("two", rule)}, Want: "registered twice: [EX900]"},
		{Name: "two bundles with one variable", Bundles: [][]byte{named("one", vars), named("two", vars)}, Want: `"two" redefines context keys ["v"]`},
		{Name: "a rule of the core again", Bundles: [][]byte{named("one", strings.ReplaceAll(rule, "EX900", "R003"))}, Want: "registered twice: [R003]"},
		{Name: "two sources of one name", Bundles: [][]byte{named("one", `,"sources":[{"name":"s","version_pointer":"/v","compatible":[1]},{"name":"s","version_pointer":"/v","compatible":[1]}]`)}, Want: "repeated source name"},
		{Name: "two rules without an order", Bundles: [][]byte{named("one", `,"rules":[{"id":"X1","name":"n","expr":"true","message":"m","hint":"h"},{"id":"X2","name":"n","expr":"true","message":"m","hint":"h"}]`)}, Want: "rule order registered twice"},
		{Name: "a key that differs only in case", Bundles: [][]byte{named("one", `,"Description":"x"`)}, Accepted: true},
		{Name: "not JSON", Bundles: [][]byte{[]byte("{")}, Want: "decide: policy bundle"},
		{Name: "an empty file", Bundles: [][]byte{nil}, Want: "decide: policy bundle"},
		{Name: "a source that is not configured", Bundles: [][]byte{fixture}, Want: "source forge: "},
		{Name: "a source that is not JSON", Bundles: [][]byte{fixture}, Sources: map[string][]byte{"forge": []byte("{")}, Want: "source forge"},
		{Name: "a source without a version", Bundles: [][]byte{fixture}, Sources: map[string][]byte{"forge": []byte("{}")}, Want: "no integer version"},
		{Name: "a source whose version is a text", Bundles: [][]byte{fixture}, Sources: map[string][]byte{"forge": []byte(`{"contractVersion":"1"}`)}, Want: "no integer version"},
		{Name: "a source of another version", Bundles: [][]byte{fixture}, Sources: map[string][]byte{"forge": []byte(`{"contractVersion":99}`)}, Want: "source forge"},
	}
	for _, e := range ExampleEdits() {
		out = append(out, LoadCase{Name: "example: " + e.Name, Bundles: [][]byte{edited(t, example, e.Edit)}, Accepted: e.Valid})
	}
	for _, b := range BadFixtures(t) {
		out = append(out, LoadCase{Name: "fixture: " + b.Name, Bundles: [][]byte{b.Data}, Sources: forge, Want: b.Want})
	}
	return out
}
