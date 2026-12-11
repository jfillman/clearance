package decide

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/pycompat"
)

var t0 = time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)

func baseLimits() Limits {
	return Limits{TierCeiling: "T2", TTLMinutes: I(30), ToolCalls: I(10), GithubCalls: I(10), OpenPRs: I(2),
		ModelTokens: I(100), Children: I(3), Tools: []string{"catalog.read", "repo.pr.open_upper"},
		Models: []string{"m1", "m2"}, Network: "clearance", Compute: "medium"}
}

func coreEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// reqJSON builds an evaluation request from a JSON document and fails the test when it does not decode.
func reqJSON(t *testing.T, doc string) *EvaluationRequest {
	t.Helper()
	r, err := DecodeEvaluation(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	return r
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parseReq(t *testing.T, doc string) (*limitRequest, error) {
	t.Helper()
	v, err := pycompat.DecodeJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return parseLimitRequest(v)
}

func TestParseLimitRequestRefusals(t *testing.T) {
	for _, c := range []struct{ name, doc, want string }{
		{"not an object", `[1]`, "requested limits must be an object"},
		{"unknown fields sorted", `{"zeta":1,"alpha":2}`, "unknown limit fields: ['alpha', 'zeta']"},
		{"unknown tier", `{"tier_ceiling":"T9"}`, "unknown tier ceiling 'T9'"},
		{"ttl is a float", `{"ttl_minutes":1.5}`, "ttl_minutes must be an integer"},
		{"ttl is a bool", `{"ttl_minutes":true}`, "ttl_minutes must be an integer"},
		{"budget is a string", `{"tool_calls":"3"}`, "tool_calls must be an integer"},
		{"children is a float", `{"children":2.0}`, "children must be an integer"},
		{"tools not a list", `{"tools":"a"}`, "tools must be a list of names"},
		{"tools hold a number", `{"tools":["a",1]}`, "tools must be a list of names"},
		{"models not a list", `{"models":{"a":1}}`, "models must be a list of names"},
		{"network not a string", `{"network":3}`, "network must be a string"},
		{"unknown network", `{"network":"internet"}`, "unknown network mode 'internet'"},
		{"compute not a string", `{"compute":[1]}`, "compute must be a string"},
		{"unknown compute", `{"compute":"huge"}`, "unknown compute class 'huge'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseReq(t, c.doc)
			re, ok := err.(*requestError)
			if !ok || !strings.Contains(re.msg, c.want) || re.widen {
				t.Fatalf("got %#v, want a refusal containing %q", err, c.want)
			}
		})
	}
}

func TestParseLimitRequestAccepts(t *testing.T) {
	for _, doc := range []string{`null`, `{}`, `0`, `""`, `[]`, `false`} {
		r, err := parseReq(t, doc)
		if err != nil || !reflect.DeepEqual(r, &limitRequest{}) {
			t.Errorf("%s: %+v %v", doc, r, err)
		}
	}
	r, err := parseReq(t, `{"tier_ceiling":"T1","ttl_minutes":5,"tool_calls":1,"github_calls":2,"open_prs":3,
	  "model_tokens":4,"children":5,"tools":["b","a","a"],"models":[],"network":"Clearance+Model","compute":"gpu"}`)
	if err != nil {
		t.Fatal(err)
	}
	if *r.tier != 1 || r.ttl.String() != "5" || r.budgets[4].String() != "5" || !r.hasTools || !r.hasModels ||
		!reflect.DeepEqual(r.tools, []string{"a", "b"}) || len(r.models) != 0 || *r.network != 2 || *r.compute != 3 {
		t.Fatalf("%+v", r)
	}
	// A hyphen reads as an underscore in a network mode, as + does.
	if r, err = parseReq(t, `{"network":"clearance-model"}`); err != nil || *r.network != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	// An empty tier or network is "not asked".
	if r, err = parseReq(t, `{"tier_ceiling":"","network":"","compute":null}`); err != nil || r.tier != nil || r.network != nil || r.compute != nil {
		t.Fatalf("%+v %v", r, err)
	}
	// An integer outside int64 is kept exactly.
	if r, err = parseReq(t, `{"ttl_minutes":123456789012345678901234567890}`); err != nil || r.ttl.String() != "123456789012345678901234567890" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestNarrowOnlyNarrows(t *testing.T) {
	parent := baseLimits()
	for _, c := range []struct{ name, doc, want string }{
		{"tier", `{"tier_ceiling":"T3"}`, "tier_ceiling"},
		{"ttl", `{"ttl_minutes":31}`, "ttl_minutes"},
		{"tool calls", `{"tool_calls":11}`, "tool_calls"},
		{"github calls", `{"github_calls":11}`, "github_calls"},
		{"open prs", `{"open_prs":3}`, "open_prs"},
		{"model tokens", `{"model_tokens":101}`, "model_tokens"},
		{"children", `{"children":4}`, "children"},
		{"tools", `{"tools":["catalog.read","k8s.get","a.b"]}`, "tools:a.b,k8s.get"},
		{"models", `{"models":["m3"]}`, "models:m3"},
		{"network", `{"network":"allowlist"}`, "network"},
		{"compute", `{"compute":"large"}`, "compute"},
		{"several", `{"ttl_minutes":99,"compute":"gpu"}`, "ttl_minutes, compute"},
	} {
		t.Run(c.name, func(t *testing.T) {
			lr, err := parseReq(t, c.doc)
			if err != nil {
				t.Fatal(err)
			}
			_, err = narrow(parent, lr)
			re, ok := err.(*requestError)
			if !ok || !re.widen || re.msg != "requested limits widen: "+c.want {
				t.Fatalf("got %#v", err)
			}
		})
	}
	// The same values at the boundary, or below it, narrow.
	lr, _ := parseReq(t, `{"tier_ceiling":"T1","ttl_minutes":30,"tool_calls":10,"github_calls":0,"open_prs":2,
	  "model_tokens":50,"children":1,"tools":["repo.pr.open_upper"],"models":[],"network":"none","compute":"small"}`)
	got, err := narrow(parent, lr)
	if err != nil {
		t.Fatal(err)
	}
	want := Limits{TierCeiling: "T1", TTLMinutes: I(30), ToolCalls: I(10), GithubCalls: I(0), OpenPRs: I(2),
		ModelTokens: I(50), Children: I(1), Tools: []string{"repo.pr.open_upper"}, Models: []string{}, Network: "none",
		Compute: "small"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	// Narrowing never touches the parent's slices.
	if len(parent.Tools) != 2 || parent.Models[0] != "m1" {
		t.Fatalf("parent changed: %+v", parent)
	}
	// Nothing asked: the parent's limits come back, tools and models sorted.
	parent.Tools = []string{"b", "a"}
	got, err = narrow(parent, &limitRequest{})
	if err != nil || !reflect.DeepEqual(got.Tools, []string{"a", "b"}) || got.Network != "clearance" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestSetHelpers(t *testing.T) {
	if got := minus([]string{"c", "a", "b"}, []string{"b"}); !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Error(got)
	}
	if got := minus([]string{"a"}, []string{"a"}); got != nil {
		t.Error(got)
	}
	if got := intersect([]string{"c", "a", "b"}, []string{"b", "c", "x"}); !reflect.DeepEqual(got, []string{"b", "c"}) {
		t.Error(got)
	}
	if got := intersect([]string{"a"}, nil); got == nil || len(got) != 0 {
		t.Errorf("an empty intersection is an empty list, not nil: %#v", got)
	}
	if label(networks, 2) != "clearance+model" || label(computes, 3) != "gpu" || label(networks, 9) != "" {
		t.Error("label")
	}
	if minInt(I(3), I(5)).String() != "3" || minInt(I(5), I(3)).String() != "3" || minInt(I(4), I(4)).String() != "4" {
		t.Error("minInt")
	}
}

func TestMinutesLeftRoundsDownAndNeverGoesNegative(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		want string
	}{
		{30 * time.Minute, "30"},
		{30*time.Minute + 59*time.Second, "30"},
		{59 * time.Second, "0"},
		{0, "0"},
		{-time.Second, "0"},
		{-90 * time.Minute, "0"},
	} {
		s := &SessionState{ExpiresAt: t0.Add(c.left)}
		if got := minutesLeft(s, t0); got.String() != c.want {
			t.Errorf("%v left: %s, want %s", c.left, got, c.want)
		}
	}
}

func TestAddMinutesBounds(t *testing.T) {
	if got, ok := addMinutes(t0, I(30)); !ok || !got.Equal(t0.Add(30*time.Minute)) {
		t.Errorf("%v %v", got, ok)
	}
	for _, i := range []Int{I(maxTTLMinutes + 1), I(-maxTTLMinutes - 1), intFromBig(new(big.Int).Lsh(big.NewInt(1), 70))} {
		if _, ok := addMinutes(t0, i); ok {
			t.Errorf("%s is past the bound", i)
		}
	}
	if _, ok := addMinutes(t0, I(maxTTLMinutes)); !ok {
		t.Error("the bound itself is allowed")
	}
}

func TestIntArithmeticAndJSON(t *testing.T) {
	huge := intFromBig(new(big.Int).Lsh(big.NewInt(1), 70))
	if _, ok := huge.Small(); ok {
		t.Fatal("2^70 is not small")
	}
	if huge.Value().(*big.Int).BitLen() != 71 || huge.Big().BitLen() != 71 {
		t.Error("big value")
	}
	if v := I(7).Value(); v != int64(7) || I(7).Big().Int64() != 7 {
		t.Error("small value")
	}
	if huge.Cmp(I(1)) != 1 || I(1).Cmp(huge) != -1 || huge.Cmp(huge) != 0 || I(1).Cmp(I(2)) != -1 || I(2).Cmp(I(1)) != 1 || I(2).Cmp(I(2)) != 0 {
		t.Error("cmp")
	}
	max := I(1<<63 - 1)
	min := I(-1 << 63)
	if s := max.Add(I(1)); s.String() != "9223372036854775808" {
		t.Errorf("overflow on add: %s", s)
	}
	if s := min.Sub(I(1)); s.String() != "-9223372036854775809" {
		t.Errorf("overflow on sub: %s", s)
	}
	if s := max.Add(min); s.String() != "-1" {
		t.Errorf("mixed signs: %s", s)
	}
	if s := I(5).Add(I(-7)); s.String() != "-2" {
		t.Error(s)
	}
	if s := huge.Add(I(1)).Sub(huge); s.String() != "1" {
		t.Errorf("big round trip: %s", s)
	}
	if _, ok := huge.Sub(huge).Small(); !ok {
		t.Error("a big result that fits int64 is small again")
	}
	b, err := json.Marshal(huge)
	if err != nil || string(b) != "1180591620717411303424" {
		t.Fatalf("%s %v", b, err)
	}
	for _, in := range []string{`12`, `-3`, `1180591620717411303424`, ` 7 `} {
		var i Int
		if err := json.Unmarshal([]byte(in), &i); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for _, in := range []string{`1.5`, `1e3`, `null`, `"1"`, `true`, `--1`, `1-`, `+1`, `-`, strings.Repeat("1", 401)} {
		var i Int
		if err := i.UnmarshalJSON([]byte(in)); err == nil {
			t.Errorf("%s decoded as %s", in, i)
		}
	}
	if err := (&Int{}).UnmarshalJSON(nil); err == nil {
		t.Error("empty input decoded")
	}
}

func TestBudgetFieldsRejectUnknownNames(t *testing.T) {
	var l Limits
	var b Budgets
	if l.budget("nope") != nil || b.field("nope") != nil {
		t.Error("an unknown budget name has no counter")
	}
	for _, f := range budgetFields {
		if l.budget(f) == nil || b.field(f) == nil {
			t.Errorf("%s has no counter", f)
		}
	}
}

func TestCelIntFailsClosedOnOverflow(t *testing.T) {
	if _, err := celInt(intFromBig(new(big.Int).Lsh(big.NewInt(1), 70))); err == nil || classOf(err) != ErrClassValue {
		t.Fatalf("%v", err)
	}
	if v, err := celInt(I(4)); err != nil || v.Value() != int64(4) {
		t.Fatalf("%v %v", v, err)
	}
}

func TestErrorClassesAndMessages(t *testing.T) {
	inner := fmt.Errorf("boom")
	ee := &EvalError{Class: ErrClassValue, Err: inner}
	if ee.Error() != "ValueError: boom" || ee.Unwrap() != inner || classOf(ee) != ErrClassValue {
		t.Error(ee)
	}
	if classOf(inner) != ErrClassCEL {
		t.Error("an error of no known class is a CEL evaluation error")
	}
	if (&requestError{msg: "m"}).Error() != "m" {
		t.Error("requestError")
	}
	d := failClosed(&degradedError{msg: "bundle down"})
	if d.Rule != "R000" || !d.uncharged || !strings.HasSuffix(d.Message, ": bundle down") || d.Hint != degradedHint {
		t.Errorf("%+v", d)
	}
	d = failClosed(inner)
	if d.uncharged || d.Message != "the policy could not be evaluated: CELEvalError" {
		t.Errorf("%+v", d)
	}
}

const openDoc = `{"subject":{"type":"principal","id":%q,"properties":{"kind":%q,"tier_ceiling":2}},
 "action":{"name":"session.open","properties":%s},
 "resource":{"type":"agent","id":"coder"},
 "context":{"now":"2026-09-26T12:00:00Z","new_session_id":"s-abc"%s}}`

func agentJSON(t *testing.T, name, kind, identity string, sa *string, l Limits) string {
	t.Helper()
	return mustJSON(t, AgentDef{Name: name, Kind: kind, IdentityType: identity, ServiceAccount: sa, Limits: l})
}

func openReq(t *testing.T, subject, kind, props, extra string) *EvaluationRequest {
	t.Helper()
	return reqJSON(t, fmt.Sprintf(openDoc, subject, kind, props, extra))
}

func decideReq(t *testing.T, e *Engine, r *EvaluationRequest) *EvaluationResponse {
	t.Helper()
	return e.Decide(context.Background(), r)
}

func TestSessionOpenDecisions(t *testing.T) {
	e := coreEngine(t)
	sa := "svc:bot"
	delegated := `,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, baseLimits())
	workload := `,"agent":` + agentJSON(t, "coder", "service", "workload", &sa, baseLimits())
	noTime := baseLimits()
	noTime.TTLMinutes = I(0)
	longTime := baseLimits()
	longTime.TTLMinutes = I(maxTTLMinutes + 1)
	for _, c := range []struct {
		name, subject, kind, props, extra string
		rule                              string
		msg                               string
	}{
		{"no definition", "user:a", "user", `{}`, ``, "R003", "unknown agent definition"},
		{"workload definition, other principal", "svc:other", "workload", `{}`, workload, "R001", "principal does not match the definition's workload identity"},
		{"workload definition without an account", "svc:bot", "workload", `{}`,
			`,"agent":` + agentJSON(t, "coder", "service", "workload", nil, baseLimits()), "R001", "principal does not match the definition's workload identity"},
		{"delegated definition, workload caller", "svc:bot", "workload", `{}`, delegated, "R001", "definition is for a delegated agent"},
		{"limits not JSON object", "user:a", "user", `{"limits":[1]}`, delegated, "R008", "requested limits must be an object"},
		{"limits malformed", "user:a", "user", `{"limits":{"zz":1}}`, delegated, "R008", "unknown limit fields: ['zz']"},
		{"limits widen", "user:a", "user", `{"limits":{"tool_calls":11}}`, delegated, "R007", "requested limits widen: tool_calls"},
		{"limits not an integer", "user:a", "user", `{"limits":{"ttl_minutes":"x"}}`, delegated, "R008", "requested limits: ttl_minutes must be an integer"},
		{"no time left", "user:a", "user", `{"limits":{"ttl_minutes":0}}`, delegated, "R008", "no time left to run"},
		{"definition without time", "user:a", "user", `{}`,
			`,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, noTime), "R008", "no time left to run"},
		{"ttl beyond the bound", "user:a", "user", `{}`,
			`,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, longTime), "R008", "requested limits: ttl_minutes is out of range"},
		{"trigger, no definition", "trigger:nightly", "workload", `{"trigger":"nightly"}`, ``, "R003", "unknown agent definition"},
		{"trigger, delegated definition", "trigger:nightly", "workload", `{"trigger":"nightly"}`, delegated, "R001",
			"only workload agents of kind scheduled, event or service can be triggered"},
		{"trigger, workload task", "trigger:nightly", "workload", `{"trigger":"nightly"}`,
			`,"agent":` + agentJSON(t, "coder", "task", "workload", &sa, baseLimits()), "R001",
			"only workload agents of kind scheduled, event or service can be triggered"},
		{"trigger held", "trigger:nightly", "workload", `{"trigger":"nightly"}`,
			workload + `,"hold":{"by":"user:boss","until":"2026-09-26T13:00:00Z","reason":"freeze"}`, "R024",
			"triggers held by user:boss until 2026-09-26T13:00:00Z: freeze"},
		{"trigger, no time left", "trigger:nightly", "workload", `{"trigger":"nightly"}`,
			`,"agent":` + agentJSON(t, "coder", "scheduled", "workload", &sa, noTime), "R008", "no time left to run"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := decideReq(t, e, openReq(t, c.subject, c.kind, c.props, c.extra))
			if r.Decision || r.Context.Rule != c.rule || r.Context.Message != c.msg || r.Context.Grant != nil || r.Context.Tier != nil {
				t.Fatalf("got %+v", r.Context)
			}
		})
	}
}

func TestSessionOpenGrants(t *testing.T) {
	e := coreEngine(t)
	sa := "svc:bot"
	delegated := `,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, baseLimits())
	workload := `,"agent":` + agentJSON(t, "coder", "service", "workload", &sa, baseLimits())

	r := decideReq(t, e, openReq(t, "user:a", "user", `{"limits":{"ttl_minutes":10,"tools":["catalog.read"]}}`, delegated))
	g := r.Context.Grant
	if !r.Decision || g == nil || g.Session != "s-abc" || g.TaskID != "t-abc" || g.Principal != "user:a" || g.Agent != "coder" ||
		g.Limits.TTLMinutes.String() != "10" || !reflect.DeepEqual(g.Limits.Tools, []string{"catalog.read"}) ||
		!g.ExpiresAt.Equal(t0.Add(10*time.Minute)) || g.Parent != nil || g.Deduped {
		t.Fatalf("%+v %+v", r.Context, g)
	}
	// A task id the caller asked for is kept.
	r = decideReq(t, e, openReq(t, "user:a", "user", `{"task_id":"t-mine"}`, delegated))
	if !r.Decision || r.Context.Grant.TaskID != "t-mine" {
		t.Fatalf("%+v", r.Context)
	}
	// Null limits ask for nothing.
	r = decideReq(t, e, openReq(t, "user:a", "user", `{"limits":null}`, delegated))
	if !r.Decision || r.Context.Grant.Limits.TTLMinutes.String() != "30" {
		t.Fatalf("%+v", r.Context)
	}
	// A workload opens as its own service account.
	r = decideReq(t, e, openReq(t, "svc:bot", "workload", `{}`, workload))
	if !r.Decision || r.Context.Grant.Principal != "svc:bot" {
		t.Fatalf("%+v", r.Context)
	}
	// A trigger opens as the definition's service account.
	r = decideReq(t, e, openReq(t, "trigger:nightly", "workload", `{"trigger":"nightly"}`, workload))
	if !r.Decision || r.Context.Grant.Principal != "svc:bot" || r.Context.Grant.Deduped {
		t.Fatalf("%+v", r.Context)
	}
	// A trigger whose definition has no account still opens, as the empty principal.
	r = decideReq(t, e, openReq(t, "trigger:nightly", "workload", `{"trigger":"nightly"}`,
		`,"agent":`+agentJSON(t, "coder", "event", "workload", nil, baseLimits())))
	if !r.Decision || r.Context.Grant.Principal != "" {
		t.Fatalf("%+v", r.Context)
	}
	// A trigger that names a task already live lands on that session and creates nothing.
	live := mustJSON(t, SessionState{ID: "s-live", Principal: "svc:bot", Agent: "coder", TaskID: "t-9", Depth: 0,
		Limits: baseLimits(), ExpiresAt: t0.Add(5 * time.Minute)})
	r = decideReq(t, e, openReq(t, "trigger:nightly", "workload", `{"trigger":"nightly","task_id":"t-9"}`, workload+`,"live":`+live))
	g = r.Context.Grant
	if !r.Decision || g == nil || !g.Deduped || g.Session != "s-live" || g.TaskID != "t-9" || g.Principal != "svc:bot" {
		t.Fatalf("%+v %+v", r.Context, g)
	}
	// With no live session the same task id opens a new one under that id.
	r = decideReq(t, e, openReq(t, "trigger:nightly", "workload", `{"trigger":"nightly","task_id":"t-9"}`, workload))
	if !r.Decision || r.Context.Grant.Deduped || r.Context.Grant.TaskID != "t-9" || r.Context.Grant.Session != "s-abc" {
		t.Fatalf("%+v", r.Context)
	}
}

func TestSessionOpenRecords(t *testing.T) {
	e := coreEngine(t)
	sa := "svc:bot"
	delegated := `,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, baseLimits())
	workload := `,"agent":` + agentJSON(t, "coder", "service", "workload", &sa, baseLimits())
	live := `,"live":` + mustJSON(t, SessionState{ID: "s-live", Principal: "svc:bot", Agent: "coder", TaskID: "t-9",
		Limits: baseLimits(), ExpiresAt: t0.Add(5 * time.Minute)})
	for _, c := range []struct {
		name, subject, kind, props, extra string
		result                            string
		decision                          string
	}{
		{"opened", "user:a", "user", `{"limits":{"tool_calls":3}}`, delegated, "opened", "allow"},
		{"opened without limits", "user:a", "user", `{}`, delegated, "opened", "allow"},
		{"a person's run", "user:a", "user", `{"run":true}`, delegated, "opened to run", "allow"},
		{"a run via a delegate", "user:a", "user", `{"run":true,"via":"svc:tower"}`, delegated, "opened to run via svc:tower", "allow"},
		{"triggered", "trigger:n", "workload", `{"trigger":"n"}`, workload, "opened", "allow"},
		{"deduped", "trigger:n", "workload", `{"trigger":"n","task_id":"t-9"}`, workload + live, "deduped", "allow"},
		{"denied", "user:a", "user", `{}`, ``, "unknown agent definition", "deny"},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := openReq(t, c.subject, c.kind, c.props, c.extra)
			resp := decideReq(t, e, req)
			ev := e.RecordFields(req, resp)
			if ev["decision"] != c.decision || ev["result"] != c.result || ev["tool"] != "session.open" || ev["args_sha256"] == "" {
				t.Fatalf("%v", ev)
			}
			if c.decision == "deny" && (ev["rule"] != "R003" || ev["session"] != nil || ev["agent"] != "coder") {
				t.Fatalf("%v", ev)
			}
			if c.decision == "allow" && (ev["session"] == nil || ev["rule"] != nil) {
				t.Fatalf("%v", ev)
			}
		})
	}
	// Two different asks never share a digest.
	a := openReq(t, "user:a", "user", `{"limits":{"tool_calls":3}}`, delegated)
	b := openReq(t, "user:a", "user", `{}`, delegated)
	if e.RecordFields(a, decideReq(t, e, a))["args_sha256"] == e.RecordFields(b, decideReq(t, e, b))["args_sha256"] {
		t.Error("the limits asked for are part of the record's digest")
	}
}

func TestDecodeRejectsRunMisuse(t *testing.T) {
	delegated := `,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, baseLimits())
	for name, props := range map[string]string{
		"via without run":  `{"via":"svc:x"}`,
		"run with trigger": `{"run":true,"trigger":"n"}`,
		"run with limits":  `{"run":true,"limits":{"tool_calls":1}}`,
		"via with control": `{"run":true,"via":"a\nb"}`,
		"via too long":     `{"run":true,"via":"` + strings.Repeat("x", MaxVia+1) + `"}`,
	} {
		if _, err := DecodeEvaluation(strings.NewReader(fmt.Sprintf(openDoc, "user:a", "user", props, delegated))); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	// A null limits is "none", so it is allowed beside run.
	if _, err := DecodeEvaluation(strings.NewReader(fmt.Sprintf(openDoc, "user:a", "user", `{"run":true,"limits":null}`, delegated))); err != nil {
		t.Error(err)
	}
	// run on another action.
	doc := fmt.Sprintf(openDoc, "user:a", "user", `{"run":true}`, delegated)
	doc = strings.Replace(doc, `"session.open"`, `"model.call"`, 1)
	if _, err := DecodeEvaluation(strings.NewReader(doc)); err == nil {
		t.Error("run on model.call decoded")
	}
}

func TestDecodeValidation(t *testing.T) {
	delegated := `,"agent":` + agentJSON(t, "coder", "task", "delegated", nil, baseLimits())
	good := fmt.Sprintf(openDoc, "user:a", "user", `{}`, delegated)
	if _, err := DecodeEvaluation(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"subject type":        strings.Replace(good, `"type":"principal"`, `"type":"user"`, 1),
		"empty subject id":    strings.Replace(good, `"id":"user:a"`, `"id":""`, 1),
		"subject kind":        strings.Replace(good, `"kind":"user"`, `"kind":"robot"`, 1),
		"tier ceiling high":   strings.Replace(good, `"tier_ceiling":2`, `"tier_ceiling":4`, 1),
		"tier ceiling low":    strings.Replace(good, `"tier_ceiling":2`, `"tier_ceiling":-1`, 1),
		"unknown action":      strings.Replace(good, `"session.open"`, `"session.close"`, 1),
		"empty resource id":   strings.Replace(good, `"id":"coder"`, `"id":""`, 1),
		"spawn of other tool": strings.Replace(strings.Replace(good, `"session.open"`, `"session.spawn"`, 1), `"type":"agent","id":"coder"`, `"type":"tool","id":"catalog.read"`, 1),
		"model without est":   strings.Replace(strings.Replace(good, `"session.open"`, `"model.call"`, 1), `"type":"agent"`, `"type":"model"`, 1),
		"agent bad network":   strings.Replace(good, `"network":"clearance"`, `"network":"x"`, 1),
		"agent bad compute":   strings.Replace(good, `"compute":"medium"`, `"compute":"x"`, 1),
		"agent bad tier":      strings.Replace(good, `"tier_ceiling":"T2"`, `"tier_ceiling":"T7"`, 1),
		"session missing id": strings.Replace(good, `"new_session_id":"s-abc"`,
			`"session":{"principal":"p","expires_at":"2026-09-26T12:30:00Z","limits":`+mustJSON(t, baseLimits())+`}`, 1),
		"live bad limits": strings.Replace(good, `"new_session_id":"s-abc"`,
			`"live":{"id":"x","principal":"p","expires_at":"2026-09-26T12:30:00Z","limits":`+
				strings.Replace(mustJSON(t, baseLimits()), `"clearance"`, `"zzz"`, 1)+`}`, 1),
		"spawn without new id": strings.Replace(strings.Replace(strings.Replace(good, `"session.open"`, `"session.spawn"`, 1),
			`"type":"agent","id":"coder"`, `"type":"tool","id":"run.spawn"`, 1), `"new_session_id":"s-abc"`,
			`"session":{"id":"x","principal":"p","expires_at":"2026-09-26T12:30:00Z","limits":`+mustJSON(t, baseLimits())+`}`, 1),
		"args is a number": strings.Replace(strings.Replace(good, `"session.open","properties":{}`, `"tool.call","properties":{"args":5}`, 1),
			`"type":"agent","id":"coder"`, `"type":"tool","id":"catalog.read"`, 1),
	} {
		if doc == good {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if _, err := DecodeEvaluation(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func spawnDoc(t *testing.T, parent SessionState, child *AgentDef, args string, now string) *EvaluationRequest {
	t.Helper()
	ctx := fmt.Sprintf(`"now":%q,"session_id":%q,"session":%s,"new_session_id":"s-child",
	  "scope":{"agent_kind":"task","deny_paths":[],"repos_allow":[],"api_allow":[],"field_deny":[],"field_allow":[]}`,
		now, parent.ID, mustJSON(t, parent))
	if child != nil {
		ctx += `,"agent":` + mustJSON(t, child)
	}
	return reqJSON(t, fmt.Sprintf(`{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
	 "action":{"name":"session.spawn","properties":{"args":%s}},
	 "resource":{"type":"tool","id":"run.spawn"},"context":{%s}}`, args, ctx))
}

func parentSession() SessionState {
	l := baseLimits()
	l.Tools = []string{"run.spawn", "catalog.read"}
	return SessionState{ID: "s-par", Principal: "user:a", Agent: "boss", TaskID: "t-par", Depth: 0, Limits: l,
		ExpiresAt: t0.Add(20 * time.Minute)}
}

const spawnArgs = `{"agent":"kid","limits":{}}`

func TestSessionSpawn(t *testing.T) {
	e := coreEngine(t)
	child := func() *AgentDef {
		l := baseLimits()
		l.Tools = []string{"catalog.read", "k8s.get"}
		return &AgentDef{Name: "kid", Kind: "task", IdentityType: "delegated", Limits: l}
	}
	now := "2026-09-26T12:00:00Z"
	refused := func(t *testing.T, p SessionState, c *AgentDef, args, rule, msg string) *EvaluationResponse {
		t.Helper()
		r := decideReq(t, e, spawnDoc(t, p, c, args, now))
		if r.Decision || r.Context.Rule != rule || r.Context.Name != "refused" || !strings.Contains(r.Context.Message, msg) ||
			r.Context.Grant != nil || !r.Context.Spend.Denial || r.Context.Hint == "" {
			t.Fatalf("got %+v", r.Context)
		}
		return r
	}

	t.Run("allowed and narrowed to the parent", func(t *testing.T) {
		r := decideReq(t, e, spawnDoc(t, parentSession(), child(), spawnArgs, now))
		g := r.Context.Grant
		if !r.Decision || g == nil {
			t.Fatalf("%+v", r.Context)
		}
		if g.Session != "s-child" || g.TaskID != "t-par" || g.Principal != "user:a" || g.Agent != "kid" || g.Depth != 1 ||
			g.Parent == nil || *g.Parent != "s-par" || !reflect.DeepEqual(g.Limits.Tools, []string{"catalog.read"}) ||
			!g.ExpiresAt.Equal(t0.Add(20*time.Minute)) || g.Limits.TTLMinutes.String() != "20" {
			t.Fatalf("%+v", g)
		}
		sp := r.Context.Spend
		if sp.Children != 1 || sp.ToolCalls != 1 || sp.Reserve == nil {
			t.Fatalf("%+v", sp)
		}
		// The child is cut from what the parent has left after this call's own charge.
		if sp.Reserve.ToolCalls.String() != "9" {
			t.Errorf("reserve %+v", sp.Reserve)
		}
	})
	t.Run("a child asks for less", func(t *testing.T) {
		r := decideReq(t, e, spawnDoc(t, parentSession(), child(), `{"agent":"kid","limits":{"tier_ceiling":"T0","tool_calls":2,"ttl_minutes":5}}`, now))
		g := r.Context.Grant
		if !r.Decision || g.Limits.TierCeiling != "T0" || g.Limits.ToolCalls.String() != "2" || !g.ExpiresAt.Equal(t0.Add(5*time.Minute)) {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("the child is capped by the parent's tier, network and compute", func(t *testing.T) {
		p := parentSession()
		p.Limits.TierCeiling, p.Limits.Network, p.Limits.Compute = "T1", "none", "small"
		r := decideReq(t, e, spawnDoc(t, p, child(), spawnArgs, now))
		if !r.Decision || r.Context.Grant == nil {
			t.Fatalf("%+v", r.Context)
		}
		if l := r.Context.Grant.Limits; l.TierCeiling != "T1" || l.Network != "none" || l.Compute != "small" {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("no definition", func(t *testing.T) {
		refused(t, parentSession(), nil, spawnArgs, "R003", "unknown agent definition")
	})
	t.Run("bad limits", func(t *testing.T) {
		refused(t, parentSession(), child(), `{"agent":"kid","limits":{"tool_calls":"x"}}`, "R008", "tool_calls must be an integer")
	})
	t.Run("limits widen the parent's remainder", func(t *testing.T) {
		refused(t, parentSession(), child(), `{"agent":"kid","limits":{"tool_calls":10}}`, "R007", "requested limits widen: tool_calls")
	})
	t.Run("children budget exhausted", func(t *testing.T) {
		p := parentSession()
		p.Used.Children = I(3)
		refused(t, p, child(), spawnArgs, "R016", "children budget exhausted")
	})
	t.Run("children reserved count", func(t *testing.T) {
		p := parentSession()
		p.Reserved.Children = I(3)
		refused(t, p, child(), spawnArgs, "R016", "children budget exhausted")
	})
	t.Run("too deep", func(t *testing.T) {
		p := parentSession()
		p.Depth = maxDepth
		refused(t, p, child(), spawnArgs, "R016", "run tree deeper than 3")
	})
	t.Run("the last level is allowed", func(t *testing.T) {
		p := parentSession()
		p.Depth = maxDepth - 1
		r := decideReq(t, e, spawnDoc(t, p, child(), spawnArgs, now))
		if !r.Decision || r.Context.Grant.Depth != maxDepth {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("parent time is nearly out", func(t *testing.T) {
		p := parentSession()
		p.ExpiresAt = t0.Add(59 * time.Second)
		refused(t, p, child(), spawnArgs, "R016", "no time left to run")
	})
	t.Run("parent calls are nearly out", func(t *testing.T) {
		// run.spawn itself spends one call, leaving none for the child.
		p := parentSession()
		p.Used.ToolCalls = I(9)
		r := decideReq(t, e, spawnDoc(t, p, child(), spawnArgs, now))
		if !r.Decision || r.Context.Grant.Limits.ToolCalls.String() != "0" {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("an exhausted tool-call budget denies the call itself", func(t *testing.T) {
		p := parentSession()
		p.Used.ToolCalls = I(10)
		r := decideReq(t, e, spawnDoc(t, p, child(), spawnArgs, now))
		if r.Decision || r.Context.Name == "refused" || r.Context.Grant != nil {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("parent expired", func(t *testing.T) {
		r := decideReq(t, e, spawnDoc(t, parentSession(), child(), spawnArgs, "2026-09-26T12:20:00Z"))
		if r.Decision || r.Context.Grant != nil {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("parent tripped", func(t *testing.T) {
		p := parentSession()
		p.Tripped = true
		r := decideReq(t, e, spawnDoc(t, p, child(), spawnArgs, now))
		if r.Decision || r.Context.Grant != nil {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("the fifth denial trips the breaker", func(t *testing.T) {
		p := parentSession()
		p.Denials = denialTrip - 1
		r := refused(t, p, nil, spawnArgs, "R003", "unknown agent definition")
		if r.Context.Spend.Trip != "5 denied calls" {
			t.Fatalf("%+v", r.Context.Spend)
		}
	})
	t.Run("a session already tripped is not tripped twice", func(t *testing.T) {
		// A tripped parent is refused by the call's own rules, which spend a denial only.
		p := parentSession()
		p.Denials, p.Tripped = denialTrip, true
		r := decideReq(t, e, spawnDoc(t, p, child(), spawnArgs, now))
		if r.Decision || r.Context.Spend.Trip != "" || !r.Context.Spend.Denial {
			t.Fatalf("%+v", r.Context)
		}
	})
	t.Run("child ttl beyond the bound", func(t *testing.T) {
		p := parentSession()
		p.ExpiresAt = t0.Add(time.Duration(maxTTLMinutes+10) * time.Minute)
		c := child()
		c.Limits.TTLMinutes = I(maxTTLMinutes + 5)
		p.Limits.TTLMinutes = I(maxTTLMinutes + 5)
		refused(t, p, c, spawnArgs, "R008", "ttl_minutes is out of range")
	})
	t.Run("a spawn with no session is an expired session", func(t *testing.T) {
		r := decideReq(t, e, reqJSON(t, `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
		 "action":{"name":"session.spawn","properties":{"args":{}}},"resource":{"type":"tool","id":"run.spawn"},
		 "context":{"now":"2026-09-26T12:00:00Z","session_id":"s-gone"}}`))
		if r.Decision || r.Context.Rule != "R004" || r.Context.Message != "no such session" {
			t.Fatalf("%+v", r.Context)
		}
	})
}

func TestModelCallDecisions(t *testing.T) {
	e := coreEngine(t)
	sess := func(f func(*SessionState)) SessionState {
		l := baseLimits()
		l.Network = "clearance+model"
		s := SessionState{ID: "s-1", Principal: "user:a", Agent: "a", TaskID: "t", Limits: l, ExpiresAt: t0.Add(10 * time.Minute)}
		if f != nil {
			f(&s)
		}
		return s
	}
	call := func(t *testing.T, s *SessionState, routes []string, est string, actingAs string) *EvaluationResponse {
		t.Helper()
		ctx := `"now":"2026-09-26T12:00:00Z","session_id":"s-1"`
		if s != nil {
			ctx += `,"session":` + mustJSON(t, s)
		}
		if routes != nil {
			ctx += `,"models":{"routes":` + mustJSON(t, routes) + `}`
		}
		props := ""
		if actingAs != "" {
			props = `,"acting_as":"` + actingAs + `"`
		}
		return decideReq(t, e, reqJSON(t, `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2`+props+`}},
		 "action":{"name":"model.call","properties":{"est_tokens":`+est+`}},"resource":{"type":"model","id":"m1"},"context":{`+ctx+`}}`))
	}
	good := sess(nil)
	routes := []string{"m1"}
	for _, c := range []struct {
		name   string
		s      *SessionState
		routes []string
		est    string
		acting string
		rule   string
	}{
		{"allowed", &good, routes, "100", "", ""},
		{"allowed at the budget edge", &good, routes, "100", "", ""},
		{"zero tokens", &good, routes, "0", "", ""},
		{"over budget by one", &good, routes, "101", "", "M007"},
		{"negative estimate", &good, routes, "-1", "", "M007"},
		{"no routes at all", &good, nil, "1", "", "M006"},
		{"no route for the model", &good, []string{"m2"}, "1", "", "M006"},
		{"no session", nil, routes, "1", "", "M001"},
		{"other principal", &good, routes, "1", "user:b", "M002"},
		{"model not allowlisted", func() *SessionState { s := sess(func(s *SessionState) { s.Limits.Models = []string{"m2"} }); return &s }(), routes, "1", "", "M005"},
		{"network without the proxy", func() *SessionState { s := sess(func(s *SessionState) { s.Limits.Network = "clearance" }); return &s }(), routes, "1", "", "M004"},
		{"tripped", func() *SessionState { s := sess(func(s *SessionState) { s.Tripped = true }); return &s }(), routes, "1", "", "M003"},
		{"expired", func() *SessionState { s := sess(func(s *SessionState) { s.ExpiresAt = t0 }); return &s }(), routes, "1", "", "M001"},
		{"closed", func() *SessionState { s := sess(func(s *SessionState) { s.Closed = true }); return &s }(), routes, "1", "", "M001"},
		{"budget spent by earlier calls", func() *SessionState {
			s := sess(func(s *SessionState) { s.Used.ModelTokens = I(60); s.Reserved.ModelTokens = I(41) })
			return &s
		}(), routes, "1", "", "M007"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := call(t, c.s, c.routes, c.est, c.acting)
			if c.rule == "" {
				if !r.Decision || r.Context.Message != "allowed" || r.Context.Spend.Denial {
					t.Fatalf("%+v", r.Context)
				}
				return
			}
			if r.Decision || r.Context.Rule != c.rule {
				t.Fatalf("got %+v", r.Context)
			}
			// A denial counts against a session only when there is one and the deployment has model routes.
			if want := c.s != nil && c.routes != nil; r.Context.Spend.Denial != want {
				t.Errorf("denial spend %v, want %v", r.Context.Spend.Denial, want)
			}
		})
	}
	t.Run("records", func(t *testing.T) {
		req := reqJSON(t, `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
		 "action":{"name":"model.call","properties":{"est_tokens":5}},"resource":{"type":"model","id":"m1"},
		 "context":{"now":"2026-09-26T12:00:00Z","session_id":"s-1","session":`+mustJSON(t, good)+`,"models":{"routes":["m1"]}}}`)
		ok := decideReq(t, e, req)
		ev := e.RecordFields(req, ok)
		if ev["decision"] != "allow" || ev["result"] != "ok" || ev["agent"] != "a" || ev["task_id"] != "t" || ev["tool"] != "model.call" {
			t.Fatalf("%v", ev)
		}
		req.Context.Session = nil
		bad := decideReq(t, e, req)
		ev = e.RecordFields(req, bad)
		if ev["decision"] != "deny" || ev["rule"] != "M001" || ev["result"] != "no live session" || ev["agent"] != nil {
			t.Fatalf("%v", ev)
		}
		req.Context.Models = nil
		if got := e.RecordFields(req, decideReq(t, e, req)); got != nil {
			t.Errorf("a deployment with no routes records nothing: %v", got)
		}
		// A request built in Go with no estimate records a zero.
		req.Context.Models = &Models{Routes: []string{"m1"}}
		req.Action.Properties.EstTokens = nil
		if got := e.RecordFields(req, &EvaluationResponse{}); got["decision"] != "deny" || got["args_sha256"] == "" {
			t.Errorf("%v", got)
		}
	})
}

func TestRecordFieldsForToolCalls(t *testing.T) {
	e := coreEngine(t)
	s := parentSession()
	parent := "s-root"
	s.ParentID = &parent
	mk := func(tool, args string, sess *SessionState) *EvaluationRequest {
		ctx := `"now":"2026-09-26T12:00:00Z","session_id":"s-par"`
		if sess != nil {
			ctx += `,"session":` + mustJSON(t, sess)
		}
		return reqJSON(t, `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
		 "action":{"name":"tool.call","properties":{"args":`+args+`}},"resource":{"type":"tool","id":"`+tool+`"},
		 "context":{`+ctx+`,"scope":{"agent_kind":"task","deny_paths":[],"repos_allow":[],"api_allow":[],"field_deny":[],"field_allow":[]}}}`)
	}
	// A call with no session is the unknown-session record.
	req := mk("catalog.read", `{}`, nil)
	resp := decideReq(t, e, req)
	if resp.Decision || resp.Context.Rule != "R004" {
		t.Fatalf("%+v", resp.Context)
	}
	ev := e.RecordFields(req, resp)
	if ev["session"] != "s-par" || ev["task_id"] != nil || ev["rule"] != "R004" || ev["decision"] != "deny" || ev["result"] != "no such session" {
		t.Fatalf("%v", ev)
	}
	// An unknown tool is denied, and the record keeps the parent and the (absent) tier.
	req = mk("no.such.tool", `{}`, &s)
	resp = decideReq(t, e, req)
	ev = e.RecordFields(req, resp)
	if resp.Decision || ev["rule"] != "R003" || ev["parent"] != "s-root" || ev["target"] != nil {
		t.Fatalf("%+v %v", resp.Context, ev)
	}
	// A known, allowed tool records its tier and its target.
	req = mk("catalog.read", `{"query":"x"}`, &s)
	resp = decideReq(t, e, req)
	ev = e.RecordFields(req, resp)
	if !resp.Decision || ev["decision"] != "allow" || ev["result"] != "ok" || ev["tier"] == nil || ev["target"] == nil {
		t.Fatalf("%+v %v", resp.Context, ev)
	}
	// Arguments the policy cannot parse still record, hashed as empty.
	req = mk("catalog.read", `{}`, &s)
	req.Action.Properties.Args = json.RawMessage(`[1]`)
	req.args = parsed{}
	resp = decideReq(t, e, req)
	if resp.Decision || resp.Context.Rule != "R000" || resp.Context.Message != "the policy could not be evaluated: ValueError" || !resp.Context.Spend.Denial {
		t.Fatalf("%+v", resp.Context)
	}
	ev = e.RecordFields(req, resp)
	if ev["args_sha256"] != digest(pycompat.NewMap(0)) {
		t.Fatalf("%v", ev)
	}
}

func TestEngineAccessors(t *testing.T) {
	e := coreEngine(t)
	if p := e.Policy(); !strings.HasPrefix(p.Bundle, "clearance-core") || p.Version == "" {
		t.Errorf("%+v", p)
	}
	if len(e.Rules()) == 0 || len(e.Tools()) == 0 || len(e.Tripwires()) == 0 || e.Globs() == nil {
		t.Error("the core has rules, tools and tripwires")
	}
	if len(e.BundleNames()) != 0 || len(e.Degraded()) != 0 {
		t.Errorf("%v %v", e.BundleNames(), e.Degraded())
	}
	if e.RuleBundle(e.Rules()[0].ID) != "" || e.RuleBundle("R-none") != "" {
		t.Error("a core rule belongs to no bundle")
	}
	for _, tw := range e.Tripwires() {
		if e.Tool(tw) != nil {
			t.Errorf("tripwire %s is a tool", tw)
		}
	}
	if e.Tool("catalog.read") == nil || e.Tool("no.such.tool") != nil {
		t.Error("Tool")
	}
	// The copies handed out cannot change the engine.
	tools := e.Tools()
	tools[0].Name = "mutated"
	if e.Tools()[0].Name == "mutated" {
		t.Error("Tools hands out the registry itself")
	}
}

func TestReloadNeedsALoadedBundle(t *testing.T) {
	e := coreEngine(t)
	err := e.Reload(&Bundle{Spec: PolicyBundle{Name: "ghost"}})
	if err == nil || !strings.Contains(err.Error(), `no loaded bundle named "ghost"`) {
		t.Fatalf("%v", err)
	}
	before := e.Policy()
	if after := e.Policy(); after.Version != before.Version {
		t.Error("a refused reload changed the policy")
	}
}

func TestEvaluateActivation(t *testing.T) {
	e := coreEngine(t)
	run := func(doc string) Decision {
		v, err := pycompat.DecodeJSON([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return e.EvaluateActivation(context.Background(), v.(*pycompat.Map))
	}
	// Whatever the activation holds, a name the policy does not know is skipped, and a value it cannot hold is R000.
	d := run(`{"nope":{"x":1},"tool":{"unknown_field":1},"ctx":7}`)
	if d.Allow || d.Rule != "R000" {
		t.Fatalf("an empty activation errors in a rule and fails closed: %+v", d)
	}
	d = run(`{"tool":{"name":123456789012345678901234567890}}`)
	if d.Allow || d.Rule != "R000" || d.Message != "the policy could not be evaluated: ValueError" {
		t.Fatalf("%+v", d)
	}
	// Every kind of value converts.
	// Every kind of value converts; the rules then run (an empty or partial activation errors in one).
	d = run(`{"tool":{"name":"x","tier":2,"args":{"a":[1,2.5,null,true,"s",{"k":"v"}]}}}`)
	if d.Allow {
		t.Fatalf("a partial activation must not allow: %+v", d)
	}
	if _, err := celValue(struct{}{}); err == nil || classOf(err) != ErrClassValue {
		t.Errorf("an unsupported value must be a ValueError: %v", err)
	}
	for _, v := range []any{nil, true, int64(1), 1.5, "s", []any{int64(1), "a"}, pycompat.NewMap(0)} {
		if _, err := celValue(v); err != nil {
			t.Errorf("%#v: %v", v, err)
		}
	}
	nested := pycompat.NewMap(1)
	nested.Set("k", []any{big.NewInt(1)})
	if _, err := celValue(nested); err == nil {
		t.Error("a *big.Int has no CEL value")
	}
	if _, err := celValue([]any{big.NewInt(1)}); err == nil {
		t.Error("a *big.Int in a list has no CEL value")
	}
}

func TestTraceOfAValidCall(t *testing.T) {
	e := coreEngine(t)
	s := parentSession()
	mk := func(tool string, sess *SessionState, action string) *EvaluationRequest {
		ctx := `"now":"2026-09-26T12:00:00Z","session_id":"s-par","new_session_id":"s-x"`
		if sess != nil {
			ctx += `,"session":` + mustJSON(t, sess)
		}
		return reqJSON(t, `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
		 "action":{"name":"`+action+`","properties":{"args":{"query":"x"}}},"resource":{"type":"tool","id":"`+tool+`"},
		 "context":{`+ctx+`,"scope":{"agent_kind":"task","deny_paths":[],"repos_allow":[],"api_allow":[],"field_deny":[],"field_allow":[]}}}`)
	}
	out := e.Trace(context.Background(), mk("catalog.read", &s, "tool.call"))
	matched := 0
	for _, v := range out {
		if v.Error {
			t.Errorf("%+v errored", v)
		}
		if v.Matched != nil && *v.Matched {
			matched++
		}
	}
	if len(out) != len(e.Rules()) || matched != 0 {
		t.Errorf("an allowed call matches no rule: %d verdicts, %d matched", len(out), matched)
	}
	out = e.Trace(context.Background(), mk("k8s.exec", &s, "tool.call"))
	hit := ""
	for _, v := range out {
		if v.Matched != nil && *v.Matched && hit == "" {
			hit = v.ID
		}
	}
	if hit != "R002" {
		t.Errorf("a tripwire call first matches R002, got %q", hit)
	}
	// No session, or another action, is every rule erroring.
	for _, r := range [][]RuleVerdict{
		e.Trace(context.Background(), mk("catalog.read", nil, "tool.call")),
		e.Trace(context.Background(), mk("run.spawn", &s, "session.spawn")),
	} {
		for _, v := range r {
			if !v.Error || v.Matched != nil {
				t.Fatalf("%+v", v)
			}
		}
	}
	// Arguments that cannot be parsed are every rule erroring too.
	bad := mk("catalog.read", &s, "tool.call")
	bad.Action.Properties.Args = json.RawMessage(`[1]`)
	bad.args = parsed{}
	for _, v := range e.Trace(context.Background(), bad) {
		if !v.Error {
			t.Fatalf("%+v", v)
		}
	}
}
