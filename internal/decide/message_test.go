package decide_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/decide/decidetest"
	"github.com/jfillman/clearance/internal/evidence"
)

const agentLimits = `{"tier_ceiling":"T2","ttl_minutes":30,"tool_calls":10,"github_calls":10,"open_prs":1,"model_tokens":10,
 "children":1,"tools":["run.spawn","catalog.read"],"models":["m"],"network":"clearance","compute":"small"}`

// openWith is a session.open that asks for the limits; spawnWith is the same request from a session, for a child.
func openWith(limits string) string {
	return `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
 "action":{"name":"session.open","properties":{"limits":` + limits + `}},"resource":{"type":"agent","id":"coder"},
 "context":{"now":"2026-09-26T12:00:00Z","new_session_id":"s-1","agent":{"name":"coder","kind":"task","identity_type":"delegated",
  "limits":` + agentLimits + `}}}`
}

func spawnWith(limits string) string {
	const none = `{"tool_calls":0,"github_calls":0,"open_prs":0,"model_tokens":0,"children":0}`
	return `{"subject":{"type":"principal","id":"user:a","properties":{"kind":"user","tier_ceiling":2}},
 "action":{"name":"session.spawn","properties":{"args":{"agent":"coder","limits":` + limits + `}}},"resource":{"type":"tool","id":"run.spawn"},
 "context":{"now":"2026-09-26T12:00:00Z","session_id":"s-0","new_session_id":"s-1","session":{"id":"s-0","principal":"user:a","agent":"boss",
  "task_id":"t-0","parent_id":null,"depth":0,"limits":` + agentLimits + `,"used":` + none + `,"reserved":` + none + `,
  "expires_at":"2026-09-26T12:30:00Z","closed":false,"tripped":false,"denials":0},
  "scope":{"agent_kind":"task","deny_paths":[],"repos_allow":[],"api_allow":[],"field_deny":[],"field_allow":[]},
  "agent":{"name":"coder","kind":"task","identity_type":"delegated","limits":` + agentLimits + `}}}`
}

func quoted(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// longMessages are requests whose refusal quotes more of them than a message may hold, with how the message starts.
func longMessages(t *testing.T, big string) map[string]struct{ limits, starts string } {
	t.Helper()
	b := quoted(t, big)
	many, fields := make([]string, 40000), map[string]int{}
	for i := range many {
		many[i] = fmt.Sprintf("tool-%d", i)
		fields[many[i]] = 1
	}
	return map[string]struct{ limits, starts string }{
		"network":           {`{"network":` + b + `}`, "unknown network mode "},
		"compute":           {`{"compute":` + b + `}`, "unknown compute class "},
		"unknown field":     {`{` + b + `:1}`, "unknown limit fields: "},
		"tier_ceiling":      {`{"tier_ceiling":` + b + `}`, "unknown tier ceiling "},
		"tier_ceiling list": {`{"tier_ceiling":[` + b + `]}`, "unknown tier ceiling "},
		"tools":             {`{"tools":[` + b + `]}`, "requested limits widen: tools:"},
		"models":            {`{"models":[` + b + `]}`, "requested limits widen: models:"},
		"many tools":        {`{"tools":` + quoted(t, many) + `}`, "requested limits widen: tools:tool-0,"},
		"many models":       {`{"models":` + quoted(t, many) + `}`, "requested limits widen: models:tool-0,"},
		"many fields":       {quoted(t, fields), "unknown limit fields: ['tool-0', "},
	}
}

// checkBounded decides the request and holds the answer's message and the record's result to the bound.
func checkBounded(t *testing.T, e *decide.Engine, doc, starts string) *decide.EvaluationResponse {
	t.Helper()
	req, err := decide.DecodeEvaluation(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%.300s", err)
	}
	r := e.Decide(context.Background(), req)
	m := r.Context.Message
	if r.Decision || !strings.HasPrefix(m, starts) {
		t.Fatalf("decision %v, rule %s, message %.200q", r.Decision, r.Context.Rule, m)
	}
	if len(m) > decide.MaxMessage || len(m) < decide.MaxMessage-100 {
		t.Fatalf("the message is %d bytes, want at most %d and near it", len(m), decide.MaxMessage)
	}
	if !utf8.ValidString(m) || !strings.HasSuffix(m, " [cut: the message was longer than 8192 bytes]") {
		t.Fatalf("the message is not cut on a character and marked: %q", m[len(m)-80:])
	}
	ev := e.RecordFields(req, r)
	if ev["result"] != m {
		t.Fatal("the record's result is not the answer's message")
	}
	raw, err := canon.Canonical(map[string]any(ev))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 12<<10 {
		t.Fatalf("the record's fields are %d bytes", len(raw))
	}
	return r
}

func TestALongMessageIsCutInTheAnswerAndTheRecord(t *testing.T) {
	e := engine(t)
	for kind, big := range map[string]string{"ascii": strings.Repeat("x", 2<<20), "three-byte": strings.Repeat("の", (2<<20)/3),
		"three-byte, one off": "x" + strings.Repeat("の", (2<<20)/3), "three-byte, two off": "xx" + strings.Repeat("の", (2<<20)/3)} {
		for name, c := range longMessages(t, big) {
			t.Run("open/"+name+"/"+kind, func(t *testing.T) { checkBounded(t, e, openWith(c.limits), c.starts) })
			t.Run("spawn/"+name+"/"+kind, func(t *testing.T) { checkBounded(t, e, spawnWith(c.limits), c.starts) })
		}
	}
}

// The findings of a call's files are joined into one message. The answer lists them all in problems, which is not recorded.
func TestALongListOfProblemsIsCutInTheAnswerAndTheRecord(t *testing.T) {
	const n = 1000
	files := make([]map[string]string, n)
	for i := range files {
		files[i] = map[string]string{"path": fmt.Sprintf("d%d/cicd.yaml", i), "before": "", "content": "[]"}
	}
	args := quoted(t, map[string]any{"repo": "jfillman/gitops-x", "branch": "b", "title": "t", "files": files})
	r := checkBounded(t, decidetest.Engine(t), sprintf(base, args, "repo.pr.open_upper"), "d0/cicd.yaml: the new content is not a YAML mapping; d1/cicd.yaml: ")
	if len(r.Context.Problems) != n {
		t.Fatalf("%d problems, want %d", len(r.Context.Problems), n)
	}
}

func TestAMessageAtTheBoundIsNotCut(t *testing.T) {
	const starts = "unknown network mode '"
	name := strings.Repeat("x", decide.MaxMessage-len(starts)-1)
	for _, c := range []struct {
		v   string
		cut bool
	}{{name, false}, {name + "x", true}} {
		req, err := decide.DecodeEvaluation(strings.NewReader(openWith(`{"network":"` + c.v + `"}`)))
		if err != nil {
			t.Fatal(err)
		}
		m := engine(t).Decide(context.Background(), req).Context.Message
		if (m != starts+c.v+"'") != c.cut || len(m) > decide.MaxMessage {
			t.Errorf("a name of %d bytes: a message of %d, cut %v, want %v", len(c.v), len(m), !c.cut, c.cut)
		}
	}
	if decide.MaxMessage != evidence.MaxResult {
		t.Error("the record's cap is not the message's")
	}
}
