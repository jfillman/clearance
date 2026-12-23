package traefikhub_test

// The card's premise is that a Traefik Hub customer can point Hub's AuthZEN middleware at Clearance's
// POST /access/v1/evaluation and get Clearance's tiers and structured denials. The bodies below are AuthZEN 1.0
// evaluations shaped as Traefik's published mapping reference says Hub builds them (subject type and id, action name,
// resource type and id, a context map; https://doc.traefik.io/traefik-hub/api-gateway/reference/routing/http/middlewares/ref-authzen
// and https://doc.traefik.io/traefik-hub/mcp-gateway/guides/authzen-mcp). Hub's exact wire bytes are Unverified.
//
// Before the foreign profile (GW-2, ADR 0009) the core refused both shapes (a 400, which Hub reads as a PDP failure). A
// provider registered with profile foreign now has them decided: an answer with decision true, or a 200 with decision
// false and a reason. The native profile is unchanged, and still refuses them.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
)

// The two shapes. The first is authzen-mcp's built-in default for tools/call: subject identity/$token.sub, action = the
// MCP method, context.agent = $token.?client_id; the resource names the tool. The second is the closest a customer's
// mapping gets to Clearance's own vocabulary; Hub's mapping has no subject.properties and no clock.
const (
	hubDefaultMCP = `{"subject":{"type":"identity","id":"%s"},"action":{"name":"tools/call"},
	  "resource":{"type":"tool","id":"%s"},"context":{"agent":"coding-agent"}}`
	hubClosestMapping = `{"subject":{"type":"principal","id":"%s"},"action":{"name":"tool.call"},
	  "resource":{"type":"tool","id":"%s"},"context":{}}`
)

const hubAgent = `name: hub-agent
description: "An agent behind a foreign gateway."
kind: session
identity: { type: delegated, subjects: ["alice"] }
profile:
  tierCeiling: T1
  tools: [chat.recv]
  models: [claude-sonnet-5]
  network: clearance
  compute: small
  limits: { ttlMinutes: 5, toolCalls: 10, githubCalls: 0, openPrs: 0, modelTokens: 0, children: 0 }
`

// hubPDP is a core with a foreign provider and one agent that Hub's token subject, alice, names.
func hubPDP(t *testing.T) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hub-agent.yaml"), []byte(hubAgent), 0o644); err != nil {
		t.Fatal(err)
	}
	ps, err := server.ParseProviders(`[{"name": "hub-pdp", "version": "3.21.0", "principals": ["traefik-hub-system/pdp"],
	  "profile": "foreign", "subjects": ["alice"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{Memory: true, Version: "test", Providers: ps, Auth: core.DevAuthenticator(), MaxClockSkew: -1,
		AgentLogins: []string{vocabtest.AgentLogin}, AgentsDir: dir}
	c, err := core.Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	srv := httptest.NewServer(c.Server.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func evaluate(t *testing.T, srv *httptest.Server, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+"/access/v1/evaluation", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer traefik-hub-system/pdp")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func TestHubsRequestShapesNowDecide(t *testing.T) {
	srv := hubPDP(t)
	for name, shape := range map[string]string{"default MCP mapping": hubDefaultMCP, "closest mapping": hubClosestMapping} {
		// Allowed: the agent's definition grants chat.recv.
		status, out := evaluate(t, srv, sprintf(shape, "alice", "chat.recv"))
		if status != 200 || out["decision"] != true {
			t.Errorf("%s allow: %d %v", name, status, out)
		}
		// Denied: a tool the definition does not grant is a structured 200, with the rule and a reason.
		status, out = evaluate(t, srv, sprintf(shape, "alice", "transfer_funds"))
		c, _ := out["context"].(map[string]any)
		if status != 200 || out["decision"] != false || c["rule"] != "R003" || c["reason"] != "unknown-tool" || !nonEmptyString(c["hint"]) {
			t.Errorf("%s deny: %d %v", name, status, out)
		}
		// A subject no definition names is a deny, not a failure.
		status, out = evaluate(t, srv, sprintf(shape, "mallory", "chat.recv"))
		if status != 200 || out["decision"] != false {
			t.Errorf("%s unknown: %d %v", name, status, out)
		}
	}
}

func sprintf(shape string, subject, tool string) string {
	return strings.Replace(strings.Replace(shape, "%s", subject, 1), "%s", tool, 1)
}

func TestTheNativeProfileStillRefusesHubsShapes(t *testing.T) {
	if _, err := decide.DecodeEvaluation(strings.NewReader(sprintf(hubDefaultMCP, "alice", "transfer_funds"))); err == nil {
		t.Fatal("the native profile took Hub's default MCP evaluation")
	}
	_, err := decide.DecodeEvaluation(strings.NewReader(sprintf(hubClosestMapping, "alice", "repo.read")))
	if err == nil || !strings.Contains(err.Error(), "subject kind") {
		t.Fatalf("got %v", err)
	}
}

func TestTheForeignDecoderReadsHubsShapes(t *testing.T) {
	for _, shape := range []string{hubDefaultMCP, hubClosestMapping} {
		fr, err := decide.DecodeForeign(strings.NewReader(sprintf(shape, "alice", "transfer_funds")))
		if err != nil || fr.Subject.ID != "alice" || fr.Resource.ID != "transfer_funds" || !fr.IsToolCall() {
			t.Fatalf("%v %+v", err, fr)
		}
	}
}

func nonEmptyString(v any) bool { s, ok := v.(string); return ok && s != "" }
