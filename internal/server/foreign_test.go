package server_test

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/server"
)

// The foreign profile (GW-2, ADR 0009): a plain AuthZEN 1.0 request from a provider registered with profile foreign.

const edgePrincipal = "edgePrincipal/gateway/clearance"

const foreignProviders = `[{"name": "autopilot-gateway", "version": "0.3.27", "principals": ["autopilot-system/clearance"],
  "definitions": true},
 {"name": "mcp-edge", "version": "1.0.0", "principals": ["edgePrincipal/gateway/clearance"], "profile": "foreign",
  "subjects": ["spiffe://example.org/ns/agents/sa/*", "agent:*"]}]`

// The bot has no tool-call, GitHub or pull-request budget at all: natively it could do nothing (R009), and the foreign
// profile, which does not evaluate the budgets, decides on the rest.
const botYAML = `name: bot
description: "A session agent behind a foreign gateway."
kind: session
identity: { type: workload, serviceAccount: agents/bot, subjects: ["agent:bot-1"] }
profile:
  tierCeiling: T1
  tools: [catalog.read, chat.recv, human.request]
  models: [claude-sonnet-5]
  network: clearance
  compute: small
  limits: { ttlMinutes: 1, toolCalls: 0, githubCalls: 0, openPrs: 0, modelTokens: 0, children: 0 }
`

const twinYAML = `name: twin
description: "Claims the same identity as the bot."
kind: session
identity: { type: delegated, subjects: ["agent:twin", "agent:bot-1"] }
profile:
  tierCeiling: T0
  tools: [chat.recv]
  models: [claude-sonnet-5]
  network: clearance
  compute: small
  limits: { ttlMinutes: 1, toolCalls: 1, githubCalls: 0, openPrs: 0, modelTokens: 0, children: 0 }
`

func foreignFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	for name, doc := range map[string]string{"bot": botYAML, "twin": twinYAML} {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := server.ParseProviders(foreignProviders)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir, cfg.AuthzenPublicURL = ps, dir, "https://clearance.example"
	return newFixture(t, cfg)
}

// call is a Hub-shaped AuthZEN request: subject, the MCP method as the action, the tool as the resource, no context.now.
func foreignCall(subject, tool string, extra map[string]any) map[string]any {
	req := map[string]any{"subject": map[string]any{"type": "identity", "id": subject},
		"action":   map[string]any{"name": "tools/call"},
		"resource": map[string]any{"type": "tool", "id": tool}, "context": map[string]any{"agent": "x"}}
	for k, v := range extra {
		req["action"].(map[string]any)["properties"] = map[string]any{k: v}
	}
	return req
}

const botSpiffeID = "spiffe://example.org/ns/agents/sa/bot"

func foreignCtx(a answer) map[string]any { return a.body["context"].(map[string]any) }

func lastForeign(t *testing.T, f *fixture) map[string]any {
	t.Helper()
	recs := f.records()
	if len(recs) == 0 {
		t.Fatal("nothing recorded")
	}
	return recs[len(recs)-1]
}

func TestAForeignCallResolvesItsAgentAndIsDecidedAndRecorded(t *testing.T) {
	f := foreignFixture(t)
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil))
	a.want(t, 200, "")
	if a.body["decision"] != true || a.body["decision_id"] == nil {
		t.Fatal(a.body)
	}
	r := lastForeign(t, f)
	if r["profile"] != "foreign" || r["agent"] != "bot" || r["principal"] != botSpiffeID || r["tool"] != "chat.recv" ||
		r["decision"] != "allow" || r["outcome_state"] != "not-observed" || r["args_complete"] != true {
		t.Fatal(r)
	}
	if r["session"] != nil || r["task_id"] != nil {
		t.Fatal("a foreign decision has no session", r)
	}
	if c := r["caller"].(map[string]any); c["provider"] != "mcp-edge" || c["principal"] != edgePrincipal {
		t.Fatal(c)
	}
	ver, cl := anyStrings(r["verified"]), anyStrings(r["claimed"])
	for _, k := range []string{"agent", "caller", "profile", "skipped_rules", "outcome_state"} {
		if !slices.Contains(ver, k) {
			t.Errorf("%s is not verified: %v", k, ver)
		}
	}
	for _, k := range []string{"principal", "args_complete"} { // what the gateway asserted
		if !slices.Contains(cl, k) || slices.Contains(ver, k) {
			t.Errorf("%s is not claimed: %v %v", k, ver, cl)
		}
	}
}

func TestEverySessionStateRuleIsRecordedAsSkipped(t *testing.T) {
	f := foreignFixture(t)
	// The bot's definition has toolCalls 0: R009 would refuse every native call. It is skipped, not evaluated.
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil))
	if a.body["decision"] != true {
		t.Fatal(a.body)
	}
	var got []string
	for _, e := range lastForeign(t, f)["skipped_rules"].([]any) {
		m := e.(map[string]any)
		if m["reason"] != "foreign-profile" || m["name"] == "" {
			t.Fatal(m)
		}
		got = append(got, m["rule"].(string))
	}
	if want := []string{"R001", "R004", "R005", "R009", "R010", "R011"}; !slices.Equal(got, want) {
		t.Fatalf("skipped %v, want %v", got, want)
	}
}

func TestAnIdentityInTheDefinitionsSubjectsResolves(t *testing.T) {
	f := foreignFixture(t)
	// agent:bot-1 is listed by bot and by twin: more than one agent is known by it, and neither is guessed.
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall("agent:bot-1", "chat.recv", nil))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "ambiguous-agent" {
		t.Fatal(a.status, a.body)
	}
	if r := lastForeign(t, f); r["decision"] != "deny" || r["reason"] != "ambiguous-agent" || r["agent"] != nil {
		t.Fatal(r)
	}
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall("agent:twin", "chat.recv", nil))
	if a.body["decision"] != true || lastForeign(t, f)["agent"] != "twin" {
		t.Fatal(a.body)
	}
}

func TestAnUnknownAgentIsDeniedAndRecorded(t *testing.T) {
	f := foreignFixture(t)
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall("agent:nobody", "chat.recv", nil))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "unknown-agent" || a.body["decision_id"] == nil {
		t.Fatal(a.status, a.body)
	}
	r := lastForeign(t, f)
	if r["decision"] != "deny" || r["reason"] != "unknown-agent" || r["principal"] != "agent:nobody" || r["profile"] != "foreign" {
		t.Fatal(r)
	}
}

func TestAnIdentityTheProviderMayNotAssertIsDenied(t *testing.T) {
	f := foreignFixture(t)
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall("spiffe://example.org/ns/other/sa/bot", "chat.recv", nil))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "subject-not-permitted" {
		t.Fatal(a.status, a.body)
	}
	if lastForeign(t, f)["reason"] != "subject-not-permitted" {
		t.Fatal("not recorded")
	}
}

func TestAnUnparsableForeignRequestAnswers200Deny(t *testing.T) {
	f := foreignFixture(t)
	for name, body := range map[string]string{
		"not json": "this is not json", "empty": "", "an array": "[]", "no subject id": `{"subject":{"type":"x"},"action":{"name":"tools/call"},"resource":{"id":"a"}}`,
		"no action": `{"subject":{"id":"agent:twin"},"resource":{"id":"a"}}`, "args a string": `{"subject":{"id":"agent:twin"},"action":{"name":"tools/call","properties":{"args":"x"}},"resource":{"id":"a"}}`,
		"trailing data": `{"subject":{"id":"agent:twin"},"action":{"name":"tools/call"},"resource":{"id":"a"}} {}`,
	} {
		before := len(f.records())
		a := f.do("POST", "/access/v1/evaluation", edgePrincipal, body)
		if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "unparsable-request" {
			t.Errorf("%s: %d %v", name, a.status, a.body)
		}
		if len(f.records()) != before+1 {
			t.Errorf("%s: not recorded", name)
		}
	}
	if r := lastForeign(t, f); r["tool"] != "foreign.unparsable" || r["decision"] != "deny" {
		t.Fatal(r)
	}
}

func TestAForeignAuthenticationFailureStaysAnErrorStatus(t *testing.T) {
	f := foreignFixture(t)
	f.do("POST", "/access/v1/evaluation", "", "{}").want(t, 401, "a bearer token is required")
	f.do("POST", "/access/v1/evaluation", "someone/else", "{}").want(t, 403, "")
}

func TestAnUnsupportedActionIsDenied(t *testing.T) {
	f := foreignFixture(t)
	req := foreignCall(botSpiffeID, "chat.recv", nil)
	for _, m := range []string{"resources/read", "resources/list", "prompts/get", "sampling/createMessage", "no/such/method", "notifications/", "Tools/List"} {
		req["action"] = map[string]any{"name": m}
		a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
		if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "unsupported-action" {
			t.Fatal(m, a.status, a.body)
		}
		if r := lastForeign(t, f); r["reason"] != "unsupported-action" || r["profile"] != "foreign" {
			t.Fatal(m, r)
		}
	}
}

// GW-7: the MCP protocol methods are allowed at tier 0 and recorded like any foreign decision.
func TestTheMCPProtocolMethodsAreAllowedAndRecorded(t *testing.T) {
	f := foreignFixture(t)
	for _, m := range []string{"initialize", "ping", "tools/list", "notifications/initialized", "notifications/cancelled"} {
		// The bot does not list the method as a tool, and a gateway may send no resource at all.
		req := map[string]any{"subject": map[string]any{"type": "identity", "id": botSpiffeID}, "action": map[string]any{"name": m}}
		a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
		if a.status != 200 || a.body["decision"] != true || a.body["decision_id"] == nil {
			t.Fatal(m, a.status, a.body)
		}
		r := lastForeign(t, f)
		if r["profile"] != "foreign" || r["agent"] != "bot" || r["tool"] != m || r["decision"] != "allow" ||
			fmt.Sprint(r["tier"]) != "0" || r["outcome_state"] != "not-observed" || r["session"] != nil {
			t.Fatal(m, r)
		}
		if got := len(r["skipped_rules"].([]any)); got != 6 {
			t.Fatal(m, "skipped rules", got)
		}
	}
	// An unknown agent is denied a handshake too: the agent is resolved first.
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, map[string]any{"subject": map[string]any{"id": "agent:nobody"}, "action": map[string]any{"name": "initialize"}})
	if a.body["decision"] != false || foreignCtx(a)["reason"] != "unknown-agent" || lastForeign(t, f)["tool"] != "initialize" {
		t.Fatal(a.body, lastForeign(t, f))
	}
	// A truncated body does not refuse a protocol method on a tool's account: no registered tool is decided here.
	req := map[string]any{"subject": map[string]any{"id": botSpiffeID}, "action": map[string]any{"name": "initialize", "properties": map[string]any{"args_truncated": true}}}
	if a = f.do("POST", "/access/v1/evaluation", edgePrincipal, req); a.body["decision"] != true {
		t.Fatal(a.body)
	}
	// tools/call still needs a resource.
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, map[string]any{"subject": map[string]any{"id": botSpiffeID}, "action": map[string]any{"name": "tools/call"}})
	if a.body["decision"] != false || foreignCtx(a)["reason"] != "unparsable-request" {
		t.Fatal(a.body)
	}
}

func TestThePolicyStillDecidesAForeignCall(t *testing.T) {
	f := foreignFixture(t)
	// A tool the definition does not grant: R006, by name as the reason, with the rule's own fields.
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "metrics.query", map[string]any{"args": map[string]any{"promql": "up"}}))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["rule"] != "R006" || foreignCtx(a)["reason"] != "tool-not-permitted" {
		t.Fatal(a.status, a.body)
	}
	if r := lastForeign(t, f); r["rule"] != "R006" || r["reason"] != "tool-not-permitted" || r["agent"] != "bot" {
		t.Fatal(r)
	}
	// An unregistered tool is R003. Arguments a tool needs are checked (R008), from action.properties or context.
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "no.such.tool", nil))
	if foreignCtx(a)["rule"] != "R003" {
		t.Fatal(a.body)
	}
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "catalog.read", nil))
	if foreignCtx(a)["rule"] != "R008" {
		t.Fatal(a.body)
	}
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "catalog.read", map[string]any{"args": map[string]any{"query": "x"}}))
	if a.body["decision"] != true {
		t.Fatal(a.body)
	}
	req := foreignCall(botSpiffeID, "catalog.read", nil)
	req["context"] = map[string]any{"args": map[string]any{"query": "x"}}
	if a = f.do("POST", "/access/v1/evaluation", edgePrincipal, req); a.body["decision"] != true {
		t.Fatal(a.body)
	}
}

func TestATruncatedBodyDeniesAnyRuleThatNeedsTheArguments(t *testing.T) {
	f := foreignFixture(t)
	req := foreignCall(botSpiffeID, "catalog.read", nil)
	req["action"].(map[string]any)["properties"] = map[string]any{"args_truncated": true}
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "args-truncated" {
		t.Fatal(a.status, a.body)
	}
	if r := lastForeign(t, f); r["args_complete"] != false || r["reason"] != "args-truncated" {
		t.Fatal(r)
	}
	// A tool that takes no arguments has none to miss; the record still says the body was partial.
	req = foreignCall(botSpiffeID, "chat.recv", map[string]any{"args_truncated": true})
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
	if a.body["decision"] != true || lastForeign(t, f)["args_complete"] != false {
		t.Fatal(a.body)
	}
}

func TestACallThatNeedsAPersonIsRefusedAsApprovalRequired(t *testing.T) {
	f := foreignFixture(t)
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "human.request", map[string]any{"args": map[string]any{"question": "ok?"}}))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "approval-required" {
		t.Fatal(a.status, a.body)
	}
	if r := lastForeign(t, f); r["decision"] != "deny" || r["reason"] != "approval-required" || r["result"] == "allowed" {
		t.Fatal(r)
	}
}

func TestTheNativeProfileIsUnchangedBesideAForeignProvider(t *testing.T) {
	f := foreignFixture(t)
	// The native provider still gets a 400 for a request it cannot send, and a plain foreign body is not native.
	f.do("POST", "/access/v1/evaluation", gw, foreignCall(botSpiffeID, "chat.recv", nil)).want(t, 400, "")
	a := f.evaluate(prOpenAllowed, nil)
	if a.body["decision"] != true {
		t.Fatal(a.body)
	}
	if r := lastForeign(t, f); r["profile"] != nil || r["skipped_rules"] != nil || slices.Contains(anyStrings(r["verified"]), "principal") == false {
		t.Fatal("a native record changed", r)
	}
}

func TestTheDiscoveryDocumentNamesTheConfiguredURLAndNeedsNoAuthentication(t *testing.T) {
	f := foreignFixture(t)
	req, _ := http.NewRequest("GET", f.srv.URL+"/.well-known/authzen-configuration", nil)
	req.Host = "evil.example" // nothing of the request is taken
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("X-Forwarded-Host", "evil.example")
	a := f.send(req)
	a.want(t, 200, "")
	if !strings.HasPrefix(a.ctype, "application/json") {
		t.Fatal(a.ctype)
	}
	if a.body["policy_decision_point"] != "https://clearance.example" ||
		a.body["access_evaluation_endpoint"] != "https://clearance.example/access/v1/evaluation" {
		t.Fatal(a.body)
	}
	if n := len(f.records()); n != 0 {
		t.Fatal("discovery recorded", n)
	}
}

func TestWithoutAConfiguredURLTheDiscoveryDocumentIs404(t *testing.T) {
	cfg := config(t, "")
	f := newFixture(t, cfg)
	f.do("GET", "/.well-known/authzen-configuration", "", nil).want(t, 404, "")
	req, _ := http.NewRequest("GET", f.srv.URL+"/.well-known/authzen-configuration", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	if a := f.send(req); a.status != 404 {
		t.Fatal(a.status, a.body)
	}
}

func TestAnIdentityOfAnotherTrustDomainIsDeniedAndRecorded(t *testing.T) {
	f := foreignFixture(t)
	// Same namespace and service account as the bot, another trust domain: not the bot's authority.
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall("spiffe://other.example/ns/agents/sa/bot", "chat.recv", nil))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "subject-not-permitted" {
		t.Fatal(a.status, a.body)
	}
	if r := lastForeign(t, f); r["decision"] != "deny" || r["agent"] != nil {
		t.Fatal(r)
	}
}

func TestAStoreThatCannotRecordMakesTheDecisionADeny(t *testing.T) {
	f := foreignFixture(t)
	// The background index warm-up reads the store: let it finish before the store is swapped.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		a := f.do("GET", "/readyz", "", nil)
		if ix, _ := a.body["indexes"].(map[string]any); ix != nil && ix["receipts"] == true && ix["revocations"] == true {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the indexes never warmed", a.body)
		}
	}
	f.core.Server.FailAtomicForTest("before")
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "not-recorded" || a.body["decision_id"] != nil {
		t.Fatal(a.status, a.body)
	}
	if n := len(f.records()); n != 0 {
		t.Fatal("a record was written", n)
	}
	// The next call, with the store back, decides and records again.
	if a = f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil)); a.body["decision"] != true {
		t.Fatal(a.body)
	}
}

func TestForeignProvidersAreRegisteredStrictly(t *testing.T) {
	for name, tc := range map[string]struct{ json, want string }{
		"a foreign provider names subjects":          {`[{"name":"a","version":"1","principals":["x"],"profile":"foreign"}]`, "needs subjects"},
		"subjects need foreign":                      {`[{"name":"a","version":"1","principals":["x"],"subjects":["agent:*"]}]`, "subjects belong to profile"},
		"a profile is native or foreign":             {`[{"name":"a","version":"1","principals":["x"],"profile":"other"}]`, "profile is"},
		"every identity is not a grant":              {`[{"name":"a","version":"1","principals":["x"],"profile":"foreign","subjects":["*"]}]`, "not a wildcard"},
		"an assurance provider asks for no decision": {`[{"name":"a","version":"1","class":"assurance","keys":["k"],"profile":"foreign"}]`, "no profile"},
	} {
		if _, err := server.ParseProviders(tc.json); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, g := range []string{"spiffe://*", "spiffe://*/ns/a/sa/b", "spiffe://td*/ns/a/sa/b", "spiffe://td", "spiffe://", "**", "?*", "[a]*",
		"s*", "spiffe:*", "sp?ffe://x/*"} {
		doc := `[{"name":"a","version":"1","principals":["x"],"profile":"foreign","subjects":["` + g + `"]}]`
		if _, err := server.ParseProviders(doc); err == nil {
			t.Errorf("subjects glob %q was accepted", g)
		}
	}
	for _, g := range []string{"spiffe://example.org/*", "spiffe://example.org/ns/a/sa/b", "agent:*", "alice"} {
		doc := `[{"name":"a","version":"1","principals":["x"],"profile":"foreign","subjects":["` + g + `"]}]`
		if _, err := server.ParseProviders(doc); err != nil {
			t.Errorf("subjects glob %q: %v", g, err)
		}
	}
	if _, err := server.ParseProviders(`[{"name":"a","version":"1","principals":["x"],"profile":"native"}]`); err != nil {
		t.Fatal(err)
	}
}

func TestForeignRecordsVerifyAndValidateAgainstTheSchema(t *testing.T) {
	f := foreignFixture(t)
	for _, c := range []struct {
		subject, tool string
		extra         map[string]any
	}{
		{botSpiffeID, "chat.recv", nil},
		{botSpiffeID, "chat.recv", map[string]any{"args_truncated": true}},
		{botSpiffeID, "metrics.query", nil},
		{botSpiffeID, "human.request", map[string]any{"args": map[string]any{"question": "?"}}},
		{"agent:nobody", "chat.recv", nil},
	} {
		f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(c.subject, c.tool, c.extra)).want(t, 200, "")
	}
	f.do("POST", "/access/v1/evaluation", edgePrincipal, "{").want(t, 200, "")
	f.evaluate(prOpenAllowed, nil)
	validate(t, f.records())
}

func TestAForeignDecisionStoresTheGatewayItClaimsAndNothingReadsIt(t *testing.T) {
	f := foreignFixture(t)
	const gw = "spiffe://example.org/ns/edge/sa/envoy"
	withGW := foreignCall(botSpiffeID, "chat.recv", nil)
	withGW["context"].(map[string]any)["gateway"] = gw
	f.do("POST", "/access/v1/evaluation", edgePrincipal, withGW).want(t, 200, "")
	r := lastForeign(t, f)
	if r["gateway_claimed"] != gw {
		t.Fatal(r)
	}
	if cl, ver := anyStrings(r["claimed"]), anyStrings(r["verified"]); !slices.Contains(cl, "gateway_claimed") || slices.Contains(ver, "gateway_claimed") {
		t.Errorf("gateway_claimed is not claimed: %v %v", ver, cl)
	}
	// Absent when the request has none, and when it is not a short plain string.
	f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil)).want(t, 200, "")
	if _, ok := lastForeign(t, f)["gateway_claimed"]; ok {
		t.Fatal("gateway_claimed is set without context.gateway")
	}
	for _, bad := range []any{42, map[string]any{"id": gw}, "", strings.Repeat("g", 513), "a\nb"} {
		req := foreignCall(botSpiffeID, "chat.recv", nil)
		req["context"].(map[string]any)["gateway"] = bad
		a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
		a.want(t, 200, "")
		if a.body["decision"] != true {
			t.Fatalf("a malformed context.gateway changed the decision: %v", a.body)
		}
		if _, ok := lastForeign(t, f)["gateway_claimed"]; ok {
			t.Fatalf("gateway_claimed was stored for %v", bad)
		}
	}
	// The limit is 512 characters, not bytes: 300 two-byte characters are kept, 513 are not.
	req := foreignCall(botSpiffeID, "chat.recv", nil)
	req["context"].(map[string]any)["gateway"] = strings.Repeat("é", 300)
	f.do("POST", "/access/v1/evaluation", edgePrincipal, req).want(t, 200, "")
	if r := lastForeign(t, f); r["gateway_claimed"] != strings.Repeat("é", 300) {
		t.Fatalf("a 300-character gateway claim was not stored: %v", r["gateway_claimed"])
	}
	req["context"].(map[string]any)["gateway"] = strings.Repeat("é", 513)
	f.do("POST", "/access/v1/evaluation", edgePrincipal, req).want(t, 200, "")
	if _, ok := lastForeign(t, f)["gateway_claimed"]; ok {
		t.Fatal("a 513-character gateway claim was stored")
	}
	// A byte that is not UTF-8 inside the string is not repaired into U+FFFD and stored: the claim is left out, and a
	// literal U+FFFD is a valid claim.
	bad := `{"subject":{"type":"identity","id":"` + botSpiffeID + `"},"action":{"name":"tools/call"},"resource":{"type":"tool","id":"chat.recv"},"context":{"agent":"x","gateway":"gw` + "\xff" + `"}}`
	f.do("POST", "/access/v1/evaluation", edgePrincipal, bad).want(t, 200, "")
	if _, ok := lastForeign(t, f)["gateway_claimed"]; ok {
		t.Fatal("a gateway claim with an invalid UTF-8 byte was stored")
	}
	req["context"].(map[string]any)["gateway"] = "gw\uFFFD"
	f.do("POST", "/access/v1/evaluation", edgePrincipal, req).want(t, 200, "")
	if r := lastForeign(t, f); r["gateway_claimed"] != "gw\uFFFD" {
		t.Fatalf("a literal U+FFFD claim was not stored: %v", r["gateway_claimed"])
	}
	// The claim feeds no rule: the same call decided with, without and with another gateway gives the same decision,
	// allowed or denied.
	for _, tool := range []string{"chat.recv", "not.a.tool"} {
		var got []any
		for _, g := range []any{nil, gw, "spiffe://other.example/ns/x/sa/y"} {
			req := foreignCall(botSpiffeID, tool, nil)
			if g != nil {
				req["context"].(map[string]any)["gateway"] = g
			}
			a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
			rec := lastForeign(t, f)
			got = append(got, [3]any{a.body["decision"], foreignCtx(a)["reason"], rec["rule"]})
		}
		if got[0] != got[1] || got[1] != got[2] {
			t.Errorf("%s: the gateway claim changed the decision: %v", tool, got)
		}
	}
}

// peekBundle is a policy bundle with a tool that takes no arguments and an arg_check on it: the check denies a call that
// sends the argument x.
const peekBundle = `{"apiVersion": "clearance.policy/v1", "name": "peek", "version": "1.0.0",
 "tools": [{"name": "test.peek", "tier": 0, "description": "peeks", "required_args": [], "github_cost": 0, "target": "none",
   "propose_only": false, "writes_files": false, "reads_repo": false, "receipt": []}],
 "arg_checks": [{"when": "tool.name == 'test.peek'", "checks": ["'x' in args"]}]}`

const peekerYAML = `name: peeker
description: "Calls a tool whose bundle checks its arguments."
kind: session
identity: { type: workload, serviceAccount: agents/peeker }
profile:
  tierCeiling: T1
  tools: [test.peek]
  models: [claude-sonnet-5]
  network: clearance
  compute: small
  limits: { ttlMinutes: 1, toolCalls: 0, githubCalls: 0, openPrs: 0, modelTokens: 0, children: 0 }
`

func TestATruncatedBodyIsRefusedWhenABundleChecksArguments(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{"peeker.yaml": peekerYAML, "peek.json": peekBundle} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := server.ParseProviders(foreignProviders)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir, cfg.AuthzenPublicURL = ps, dir, "https://clearance.example"
	cfg.Policy.Files = []string{filepath.Join(dir, "peek.json")}
	f := newFixture(t, cfg)
	const peeker = "spiffe://example.org/ns/agents/sa/peeker"
	// Whole: the check sees x and denies; without x the call is allowed.
	if a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(peeker, "test.peek", map[string]any{"args": map[string]any{"x": 1}})); a.body["decision"] != false {
		t.Fatal("the bundle's check did not deny a call that sends x", a.body)
	}
	if a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(peeker, "test.peek", map[string]any{"args": map[string]any{"y": 1}})); a.body["decision"] != true {
		t.Fatal(a.body)
	}
	// Truncated: the arguments the check would read are missing, so the call is refused, not allowed.
	req := foreignCall(peeker, "test.peek", map[string]any{"args_truncated": true})
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "args-truncated" {
		t.Fatal("a truncated call passed a bundle's arg_checks", a.status, a.body)
	}
}

// varsBundle has a tool that takes no arguments and a var that reads them, but no arg_checks: a truncated body hides the
// argument the var looks for, so the call must be refused all the same.
const varsBundle = `{"apiVersion": "clearance.policy/v1", "name": "peekvars", "version": "1.0.0",
 "tools": [{"name": "test.peek", "tier": 0, "description": "peeks", "required_args": [], "github_cost": 0, "target": "none",
   "propose_only": false, "writes_files": false, "reads_repo": false, "receipt": []}],
 "vars": [{"name": "has_x", "type": "bool", "expr": "'x' in args"}]}`

func TestATruncatedBodyIsRefusedWhenABundleHasOnlyVars(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{"peeker.yaml": peekerYAML, "vars.json": varsBundle} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := server.ParseProviders(foreignProviders)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir, cfg.AuthzenPublicURL = ps, dir, "https://clearance.example"
	cfg.Policy.Files = []string{filepath.Join(dir, "vars.json")}
	f := newFixture(t, cfg)
	const peeker = "spiffe://example.org/ns/agents/sa/peeker"
	if a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(peeker, "test.peek", map[string]any{"args": map[string]any{"y": 1}})); a.body["decision"] != true {
		t.Fatal(a.body)
	}
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(peeker, "test.peek", map[string]any{"args_truncated": true}))
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "args-truncated" {
		t.Fatal("a truncated call passed a bundle whose var reads the arguments", a.status, a.body)
	}
}

// A reload between the truncation guard and the decision must not let a call the guard passed be decided by a policy
// that reads the arguments the call does not carry (#551).
func TestAReloadBetweenTheTruncationGuardAndTheDecisionDoesNotChangeThePolicy(t *testing.T) {
	// The same bundle without its check, then with it. The check denies a call that sends x; without the arguments it
	// does not fire, so a truncated call decided by it would be allowed.
	plain := strings.Replace(peekBundle, `"arg_checks": [{"when": "tool.name == 'test.peek'", "checks": ["'x' in args"]}]}`, `"arg_checks": []}`, 1)
	if plain == peekBundle {
		t.Fatal("the bundle under test still has its check")
	}
	dir := t.TempDir()
	for name, doc := range map[string]string{"peeker.yaml": peekerYAML, "peek.json": plain} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := server.ParseProviders(foreignProviders)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir, cfg.AuthzenPublicURL = ps, dir, "https://clearance.example"
	cfg.Policy.Files = []string{filepath.Join(dir, "peek.json")}
	f := newFixture(t, cfg)
	next, err := decide.LoadBundle([]byte(peekBundle), nil)
	if err != nil {
		t.Fatal(err)
	}
	before := f.core.Engine.Policy().Version
	f.core.Server.AfterForeignGuard(func() {
		if err := f.core.Engine.Reload(next); err != nil {
			t.Error(err)
		}
	})
	const peeker = "spiffe://example.org/ns/agents/sa/peeker"
	req := foreignCall(peeker, "test.peek", map[string]any{"args_truncated": true})
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
	a.want(t, 200, "")
	after := f.core.Engine.Policy().Version
	if after == before {
		t.Fatal("the hook did not reload the policy")
	}
	if got := foreignCtx(a)["policy"].(map[string]any)["version"]; got != before {
		t.Fatalf("the call was decided by policy %v, not %s, the one its truncation guard read: %v", got, before, a.body)
	}
	// The next call reads the new policy throughout, and is refused.
	a = f.do("POST", "/access/v1/evaluation", edgePrincipal, req)
	if a.status != 200 || a.body["decision"] != false || foreignCtx(a)["reason"] != "args-truncated" {
		t.Fatal("a truncated call passed the reloaded bundle's check", a.status, a.body)
	}
}

func TestAnOutcomeOnAForeignDecisionKeepsThePrincipalClaimed(t *testing.T) {
	f := foreignFixture(t)
	a := f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, "chat.recv", nil))
	a.want(t, 200, "")
	id := fmt.Sprint(a.body["decision_id"])
	f.do("POST", "/v1/decisions/"+id+"/outcome", edgePrincipal, map[string]any{"result": "ok"}).want(t, 200, "")
	r := lastForeign(t, f)
	if r["outcome_of"] == nil || r["principal"] != botSpiffeID {
		t.Fatal(r)
	}
	ver, cl := anyStrings(r["verified"]), anyStrings(r["claimed"])
	if slices.Contains(ver, "principal") || !slices.Contains(cl, "principal") {
		t.Errorf("the gateway's principal was verified by the outcome: %v %v", ver, cl)
	}
	for _, k := range []string{"agent", "caller", "tool", "decision"} {
		if !slices.Contains(ver, k) {
			t.Errorf("%s is not verified on the outcome: %v", k, ver)
		}
	}
}
