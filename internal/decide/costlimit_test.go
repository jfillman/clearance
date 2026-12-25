package decide

import (
	"context"
	"os"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
)

// overLimit is a program that always runs into its cost limit.
func overLimit(t *testing.T) cel.Program {
	t.Helper()
	env, err := cel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Compile("[1, 2, 3].all(x, x > 0)")
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	prg, err := env.Program(ast, cel.CostLimit(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := prg.Eval(map[string]any{}); err == nil || !strings.Contains(err.Error(), "cost limit exceeded") {
		t.Fatalf("the program does not reach its limit: %v", err)
	}
	return prg
}

// An expression cut off at its cost limit denies the call (R000), whatever the expression was for: a rule, a bundle's
// variable, the condition of an argument check or the check itself. It never reads as "the rule did not match".
func TestAnExpressionOverItsCostLimitDenies(t *testing.T) {
	data, err := os.ReadFile("../../testdata/bundles/sample/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	const call = `{"subject":{"type":"principal","id":"user:alice","properties":{"kind":"user","tier_ceiling":1}},
 "action":{"name":"tool.call","properties":{"args":{"app":"x"}}},
 "resource":{"type":"tool","id":"forge.runs.list"},
 "context":{"now":"2026-09-26T12:00:00Z","session_id":"s-1","session":{"id":"s-1","principal":"user:alice",
  "agent":"coding-agent","task_id":"t-1","parent_id":null,"depth":0,
  "limits":{"tier_ceiling":"T2","ttl_minutes":30,"tool_calls":10,"github_calls":10,"open_prs":1,"model_tokens":0,
   "children":0,"tools":["forge.runs.list"],"models":[],"network":"clearance","compute":"small"},
  "used":{"tool_calls":0,"github_calls":0,"open_prs":0,"model_tokens":0,"children":0},
  "reserved":{"tool_calls":0,"github_calls":0,"open_prs":0,"model_tokens":0,"children":0},
  "expires_at":"2026-09-26T12:30:00Z","closed":false,"tripped":false,"denials":0},
  "scope":{"agent_kind":"task","deny_paths":[],"repos_allow":["jfillman/*"],"api_allow":[],
   "field_deny":["/release"],"field_allow":[],"profile":{"forge":{"apps":["x"]}}}}}`
	for _, c := range []struct {
		name string
		cut  func(*bundle)
	}{
		{"nothing", nil},
		{"a rule", func(b *bundle) { b.rules[0].prg = overLimit(t) }},
		{"a variable", func(b *bundle) { b.bundles[0].vars[0].prg = overLimit(t) }},
		{"an argument check's condition", func(b *bundle) { b.bundles[0].argChecks[0].when.prg = overLimit(t) }},
		{"an argument check", func(b *bundle) { b.bundles[0].argChecks[0].checks[0].prg = overLimit(t) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := LoadBundle(data, func(string, SourceSpec) ([]byte, string, error) {
				raw, err := os.ReadFile("../../testdata/bundles/sample/forge-contract.json")
				return raw, "forge-contract.json", err
			})
			if err != nil {
				t.Fatal(err)
			}
			e, err := New(Options{Bundles: []*Bundle{b}})
			if err != nil {
				t.Fatal(err)
			}
			if c.cut != nil {
				c.cut(e.cur.Load().b)
			}
			req, err := DecodeEvaluation(strings.NewReader(call))
			if err != nil {
				t.Fatal(err)
			}
			r := e.Decide(context.Background(), req)
			if c.cut == nil {
				if !r.Decision {
					t.Fatalf("the call is refused before anything is cut off, so the cases below show nothing: %+v", r.Context)
				}
				return
			}
			if r.Decision || r.Context.Rule != errorRuleID {
				t.Fatalf("not refused: %v %+v", r.Decision, r.Context)
			}
		})
	}
}
