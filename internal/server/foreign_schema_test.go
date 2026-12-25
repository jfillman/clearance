package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// GW-8: the request schema of POST /access/v1/evaluation is anyOf the native shape (closed, as DecodeEvaluation is
// strict) and the foreign one (open, as DecodeForeign ignores what it does not know). This test holds the schema to
// the two parsers, case by case, as the schema tests of SDK-2 hold change-description's `description` to its parser
// (schemas/formats_test.go): each body is read by DecodeEvaluation, by DecodeForeign and by the schema's branches, and
// the answers must be the same.

const (
	evalPath    = "contract.json#/paths/~1access~1v1~1evaluation/post/requestBody/content/application~1json/schema"
	nativeDef   = "contract.json#/components/schemas/DecideEvaluationRequest"
	foreignDef  = "contract.json#/components/schemas/DecideForeignRequest"
	nativeValid = `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":1}},` +
		`"action":{"name":"tool.call","properties":{"args":{"q":"up"}}},"resource":{"type":"tool","id":"catalog.read"},` +
		`"context":{"now":"2026-01-01T00:00:00Z"}}`
)

type evalSchemas struct{ either, native, foreign *jsonschema.Schema }

func compileEvalSchemas(t *testing.T) evalSchemas {
	t.Helper()
	raw, err := Contract()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("contract.json", doc); err != nil {
		t.Fatal(err)
	}
	var out evalSchemas
	for p, dst := range map[string]**jsonschema.Schema{evalPath: &out.either, nativeDef: &out.native, foreignDef: &out.foreign} {
		if *dst, err = c.Compile(p); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	return out
}

func valid(t *testing.T, s *jsonschema.Schema, body string) bool {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(strings.NewReader(body))
	if err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return s.Validate(v) == nil
}

// A body whose schema members are the foreign shape's: it needs no context.now.
const foreignDoc = `{"subject":{"type":"identity","id":"spiffe://example.org/ns/agents/sa/bot"},` +
	`"action":{"name":"tools/call","properties":{"args":{"query":"up"},"args_truncated":false}},` +
	`"resource":{"type":"tool","id":"catalog.read"},"context":{"agent":"anything the gateway maps"}}`

func foreignWith(action, resource string) string {
	return `{"subject":{"id":"spiffe://example.org/ns/agents/sa/bot"},"action":{"name":` + action + `}` + resource + `}`
}

// closed adds a member only the native parser refuses, so that the native branch is closed on the body
// and the case is about the foreign branch alone.
func closed(body string) string { return strings.TrimSuffix(body, "}") + `,"native_unknown":1}` }

// longID is body with n times c in place of the identifier id.
func longID(body, id, c string, n int) string {
	return strings.Replace(body, `"id":"`+id+`"`, `"id":"`+strings.Repeat(c, n)+`"`, 1)
}

var evalCases = []struct {
	name            string
	body            string
	native, foreign bool // the parsers' answers (accepted), which the schema must give too
	gap             string
}{
	// each shape validates
	{"native valid", nativeValid, true, true, ""},
	{"foreign valid (the docs' example)", foreignDoc, false, true, ""},
	{"foreign valid: MCP tools/call", closed(foreignWith(`"tools/call"`, `,"resource":{"id":"catalog.read"}`)), false, true, ""},
	{"foreign valid: native action name", closed(foreignWith(`"tool.call"`, `,"resource":{"id":"catalog.read"}`)), false, true, ""},
	{"foreign valid: args in context", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call"},"resource":{"id":"t"},"context":{"args":{"a":1},"args_truncated":true}}`), false, true, ""},

	// a native-only unknown member: refused by the native branch as by the native parser
	{"native with an unknown top-level member", closed(nativeValid), false, true, ""},
	{"native with an unknown subject member", strings.Replace(nativeValid, `"id":"user:a"`, `"id":"user:a","zzz":1`, 1), false, true, ""},
	{"native with an unknown properties member", strings.Replace(nativeValid, `"kind":"user"`, `"kind":"user","zzz":1`, 1), false, true, ""},
	{"native with an unknown context member", strings.Replace(nativeValid, `"now":`, `"zzz":1,"now":`, 1), false, true, ""},

	// mixed bodies: accepted by the foreign parser, so by the foreign branch, so by the schema
	{"mixed: foreign body with native members and a native-only one", `{"subject":{"type":"principal","id":"u","properties":{"kind":"user","tier_ceiling":1}},` +
		`"action":{"name":"tools/call","properties":{"est_tokens":3,"run":true}},"resource":{"id":"t"},"context":{"now":"2026-01-01T00:00:00Z","hold":{}},"extra":[1]}`, false, true, ""},
	{"mixed: native session.open body", strings.Replace(strings.Replace(nativeValid, `"tool.call"`, `"session.open"`, 1), `"type":"tool"`, `"type":"agent"`, 1), true, true, ""},

	// what DecodeForeign requires
	{"foreign without subject", closed(`{"action":{"name":"tools/call"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign with a null subject", closed(`{"subject":null,"action":{"name":"tools/call"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign without subject.id", closed(`{"subject":{"type":"x"},"action":{"name":"tools/call"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign with an empty subject.id", closed(`{"subject":{"id":""},"action":{"name":"tools/call"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign with a null subject.id", closed(`{"subject":{"id":null},"action":{"name":"tools/call"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign with a numeric subject.id", closed(`{"subject":{"id":7},"action":{"name":"tools/call"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign without action", closed(`{"subject":{"id":"a"},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign without action.name", closed(`{"subject":{"id":"a"},"action":{},"resource":{"id":"t"}}`), false, false, ""},
	{"foreign with an empty action.name", closed(foreignWith(`""`, `,"resource":{"id":"t"}`)), false, false, ""},
	{"foreign with a null action.name", closed(foreignWith(`null`, `,"resource":{"id":"t"}`)), false, false, ""},
	{"foreign without resource", closed(foreignWith(`"tools/call"`, ``)), false, false, ""},
	{"foreign with an empty resource", closed(foreignWith(`"tools/call"`, `,"resource":{}`)), false, false, ""},
	{"foreign with an empty resource.id", closed(foreignWith(`"tools/call"`, `,"resource":{"id":""}`)), false, false, ""},
	{"foreign with a null resource", closed(foreignWith(`"tool.call"`, `,"resource":null`)), false, false, ""},
	{"foreign with a numeric resource.type", closed(foreignWith(`"tools/call"`, `,"resource":{"type":1,"id":"t"}`)), false, false, ""},

	// resource is optional for an MCP protocol method (GW-7)
	{"protocol: initialize without resource", closed(foreignWith(`"initialize"`, ``)), false, true, ""},
	{"protocol: ping with an empty resource.id", closed(foreignWith(`"ping"`, `,"resource":{"id":""}`)), false, true, ""},
	{"protocol: tools/list with a null resource", closed(foreignWith(`"tools/list"`, `,"resource":null`)), false, true, ""},
	{"protocol: tools/list with a null resource.id", closed(foreignWith(`"tools/list"`, `,"resource":{"id":null}`)), false, true, ""},
	{"protocol: notifications/initialized", closed(foreignWith(`"notifications/initialized"`, ``)), false, true, ""},
	{"protocol: notifications with two segments", closed(foreignWith(`"notifications/a/b-c_d"`, ``)), false, true, ""},
	{"protocol: notifications/ with no method", closed(foreignWith(`"notifications/"`, ``)), false, false, ""},
	{"protocol: notifications//x", closed(foreignWith(`"notifications//x"`, ``)), false, false, ""},
	{"protocol: notifications/a/", closed(foreignWith(`"notifications/a/"`, ``)), false, false, ""},
	{"protocol: notifications/a b", closed(foreignWith(`"notifications/a b"`, ``)), false, false, ""},
	{"protocol: a method of 128 bytes", closed(foreignWith(`"notifications/`+strings.Repeat("a", 114)+`"`, ``)), false, true, ""},
	{"protocol: a method of 129 bytes", closed(foreignWith(`"notifications/`+strings.Repeat("a", 115)+`"`, ``)), false, false, ""},
	{"protocol: not a listed method (resources/read)", closed(foreignWith(`"resources/read"`, ``)), false, false, ""},
	{"protocol: a listed method with a different case", closed(foreignWith(`"Initialize"`, ``)), false, false, ""},
	{"protocol: tools/call is not a protocol method", closed(foreignWith(`"tools/call"`, ``)), false, false, ""},

	// null is absent for encoding/json: every member that is not required may be null
	{"nulls: context, properties and type", closed(`{"subject":{"type":null,"id":"a"},"action":{"name":"tools/call","properties":null},"resource":{"type":null,"id":"t"},"context":null}`), false, true, ""},
	{"nulls: args, args_truncated and gateway", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call","properties":{"args":null,"args_truncated":null,"gateway":null}},"resource":{"id":"t"}}`), false, true, ""},

	// arguments: a JSON object, in one of two places; args_truncated a boolean
	{"args: an empty object", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call","properties":{"args":{}}},"resource":{"id":"t"}}`), false, true, ""},
	{"args: a string", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call","properties":{"args":"x"}},"resource":{"id":"t"}}`), false, false, ""},
	{"args: an array", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call","properties":{"args":[1]}},"resource":{"id":"t"}}`), false, false, ""},
	{"args: a string in context", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call"},"resource":{"id":"t"},"context":{"args":"x"}}`), false, false, ""},
	{"args_truncated: a string", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call","properties":{"args_truncated":"yes"}},"resource":{"id":"t"}}`), false, false, ""},
	{"gateway: any JSON value", closed(`{"subject":{"id":"a"},"action":{"name":"tools/call"},"resource":{"id":"t"},"context":{"gateway":{"a":[1,2]}}}`), false, true, ""},
	{"unknown members everywhere", `{"subject":{"id":"a","z":1},"action":{"name":"tools/call","z":1,"properties":{"z":1}},"resource":{"id":"t","z":1},"context":{"z":1},"z":1}`, false, true, ""},

	// not an object at all
	{"an array", closed(`{}`)[:0] + `[]`, false, false, ""},
	{"a string", `"x"`, false, false, ""},
	{"a number", `1`, false, false, ""},
	{"null", `null`, false, false, ""},

	// identifiers at their caps, in bytes
	{"native: resource.id at the cap", longID(nativeValid, "catalog.read", "a", 512), true, true, ""},
	{"native: subject.id at the cap", longID(nativeValid, "user:a", "a", 2048), true, true, ""},
	{"foreign: resource.id at the cap", longID(foreignDoc, "catalog.read", "a", 512), false, true, ""},
	{"foreign: subject.id at the cap", longID(foreignDoc, "spiffe://example.org/ns/agents/sa/bot", "é", 1024), false, true, ""},

	// Known gaps, pinned: where the schema and a parser differ, and why. Nothing else may differ.
	{"gap: the native schema is shape only: {}", `{}`, false, false,
		"DecodeEvaluation's validate() (a principal subject, a known action, context.now) is semantic: the native schema, unchanged by GW-8, takes {}"},
	{"gap: the native schema is shape only: a foreign body", foreignWith(`"tools/call"`, `,"resource":{"id":"t"}`), false, true,
		"the native schema does not require subject.type principal, context.now or the action's resource type: only the parser does"},
	{"gap: encoding/json reads member names without case", `{"Subject":{"ID":"a"},"ACTION":{"Name":"tools/call"},"resource":{"id":"t"}}`, false, true,
		"encoding/json matches a member name in any case, JSON Schema in one"},
	{"gap: args in two places", `{"subject":{"id":"a"},"action":{"name":"tools/call","properties":{"args":{"a":1}}},"resource":{"id":"t"},"context":{"args":"x"}}`, false, true,
		"DecodeForeign reads context.args only when action.properties.args is empty, so a bad context.args is ignored behind a good one; the schema checks both"},
	{"gap: an identifier over its cap", longID(nativeValid, "catalog.read", "a", 513), false, false,
		"the parsers cap identifiers in bytes; the schema says so in each field's description, since maxLength counts characters"},
}

func TestForeignSchemaAgreesWithTheParsers(t *testing.T) {
	s := compileEvalSchemas(t)
	gaps := 0
	for _, c := range evalCases {
		t.Run(c.name, func(t *testing.T) {
			_, nerr := decide.DecodeEvaluation(strings.NewReader(c.body))
			_, ferr := decide.DecodeForeign(strings.NewReader(c.body))
			if got := nerr == nil; got != c.native {
				t.Fatalf("the native parser: accepted %v (%v), the table says %v", got, nerr, c.native)
			}
			if got := ferr == nil; got != c.foreign {
				t.Fatalf("the foreign parser: accepted %v (%v), the table says %v", got, ferr, c.foreign)
			}
			sn, sf, se := valid(t, s.native, c.body), valid(t, s.foreign, c.body), valid(t, s.either, c.body)
			if se != (sn || sf) {
				t.Fatalf("the request schema (anyOf) says %v, its branches native %v foreign %v", se, sn, sf)
			}
			if c.gap != "" {
				gaps++
				if sn == c.native && sf == c.foreign {
					t.Fatalf("the gap %q is gone: remove it from the table", c.gap)
				}
				return
			}
			if sn != c.native {
				t.Errorf("the native branch says %v, the native parser %v", sn, c.native)
			}
			if sf != c.foreign {
				t.Errorf("the foreign branch says %v, the foreign parser %v", sf, c.foreign)
			}
		})
	}
	if gaps != 5 {
		t.Fatalf("%d known gaps, want 5: a new one needs its reason in the table and in docs/consumers.md", gaps)
	}
	if len(evalCases) < 50 {
		t.Fatal("the table has been emptied")
	}
}

// The shapes of the two branches, as the contract states them.
func TestTheEvaluationSchemaStatesTheTwoShapes(t *testing.T) {
	raw, err := Contract()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	comps := doc["components"].(map[string]any)["schemas"].(map[string]any)
	body := doc["paths"].(map[string]any)["/access/v1/evaluation"].(map[string]any)["post"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	alts, _ := body["anyOf"].([]any)
	if len(alts) != 2 || fmt.Sprint(alts[0]) != "map[$ref:#/components/schemas/DecideEvaluationRequest]" ||
		fmt.Sprint(alts[1]) != "map[$ref:#/components/schemas/DecideForeignRequest]" {
		t.Fatalf("the request body is %v", body)
	}
	if comps["DecideEvaluationRequest"].(map[string]any)["additionalProperties"] != false {
		t.Error("the native branch is not closed")
	}
	f := comps["DecideForeignRequest"].(map[string]any)
	if f["additionalProperties"] != true {
		t.Error("the foreign branch is not open")
	}
	if fmt.Sprint(f["required"]) != "[action subject]" {
		t.Errorf("the foreign branch requires %v", f["required"])
	}
	for _, n := range []string{"DecideForeignRequest", "DecideForeignSubject", "DecideForeignEntity", "DecideForeignAction", "DecideForeignArgs"} {
		if comps[n].(map[string]any)["additionalProperties"] != true {
			t.Errorf("%s is not open", n)
		}
	}
}
