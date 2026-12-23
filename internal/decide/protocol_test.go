package decide

import (
	"context"
	"strings"
	"testing"
)

// GW-7: the MCP protocol methods the core decides under the foreign profile.

func protocolReq(t *testing.T, method string) *EvaluationRequest {
	t.Helper()
	// A session whose tool list names nothing and whose ceiling is T0: only a protocol call's own standing can allow it.
	lim := Limits{TierCeiling: "T0", TTLMinutes: I(1440), ToolCalls: I(1 << 40), GithubCalls: I(1 << 40), OpenPRs: I(1 << 40),
		ModelTokens: I(1 << 40), Children: I(1 << 40), Tools: []string{}, Models: []string{}, Network: "clearance", Compute: "small"}
	return &EvaluationRequest{
		Subject:  Subject{Type: "principal", ID: "agent:a", Properties: SubjectProperties{Kind: "workload", TierCeiling: 0}},
		Action:   Action{Name: ActionToolCall},
		Resource: Resource{Type: ResourceTool, ID: method},
		Context: Context{Now: t0, SessionID: "s", Session: &SessionState{ID: "s", Principal: "agent:a", Agent: "a", Limits: lim,
			ExpiresAt: t0.AddDate(0, 0, 1)}, Scope: &Scope{AgentKind: "session"}},
	}
}

func TestProtocolMethodIsAClosedList(t *testing.T) {
	for m, want := range map[string]bool{"initialize": true, "ping": true, "tools/list": true,
		"notifications/initialized": true, "notifications/cancelled": true, "notifications/x/y": true,
		"notifications/": false, "notifications//": false, "notifications/a//b": false, "notifications/a/": false, "notifications/../tools/call": false,
		"notifications/a b": false, "notifications/a\nb": false, "notifications/a?x=1": false, "notifications/a#b": false, "notifications/%2e": false,
		"notifications/tools/list_changed": true, "notifications/resources/updated": true, "notifications/message": true,
		"notifications/" + strings.Repeat("a", 120): false, "notifications": false, "tools/call": false, "resources/read": false, "resources/list": false,
		"prompts/list": false, "completion/complete": false, "Initialize": false, "initialize ": false, "": false, "tools/list/x": false,
		"sampling/createMessage": false} {
		if got := ProtocolMethod(m); got != want {
			t.Errorf("ProtocolMethod(%q) = %v, want %v", m, got, want)
		}
	}
}

func TestEachProtocolMethodIsAllowedAtTierZero(t *testing.T) {
	e := coreEngine(t)
	for _, m := range []string{"initialize", "ping", "tools/list", "notifications/initialized", "notifications/cancelled"} {
		resp := e.DecideProtocol(context.Background(), protocolReq(t, m))
		if !resp.Decision || resp.Context.Tier == nil || *resp.Context.Tier != 0 {
			t.Errorf("%s: %+v", m, resp.Context)
		}
	}
	// Not a tool: the same name sent through Decide (not as a protocol call) is an unknown tool, never allowed.
	if resp := e.Decide(context.Background(), protocolReq(t, "tools/list")); resp.Decision || resp.Context.Rule != "R002" && resp.Context.Rule != "R003" {
		t.Errorf("a protocol name decided as a tool: %+v", resp.Context)
	}
}

func TestATripwireOnAProtocolMethodDeniesIt(t *testing.T) {
	core, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	core.Tripwires = append(core.Tripwires, "tools/list")
	e, err := NewFromData(core, Options{})
	if err != nil {
		t.Fatal(err)
	}
	resp := e.DecideProtocol(context.Background(), protocolReq(t, "tools/list"))
	if resp.Decision || resp.Context.Rule != "R002" || resp.Context.Name != "tripwire" {
		t.Fatalf("%+v", resp.Context)
	}
	if resp := e.DecideProtocol(context.Background(), protocolReq(t, "ping")); !resp.Decision {
		t.Fatalf("ping: %+v", resp.Context)
	}
}
