package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/protobuf/encoding/protojson"
)

var settings = Settings{AgentExtension: "clearance.agent", ModelPaths: DefaultModelPaths}

// fixture loads a recorded CheckRequest (protojson, as Envoy sends it) from testdata/fixtures.
func fixture(t *testing.T, name string) *authv3.CheckRequest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "fixtures", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	req := &authv3.CheckRequest{}
	if err := protojson.Unmarshal(b, req); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return req
}

func TestMapping(t *testing.T) {
	const bot = "spiffe://example.org/ns/agents/sa/bot"
	for _, tc := range []struct {
		fixture, subject, action, resType, resource string
		args                                        string // "" none
		truncated                                   bool
	}{
		{"mcp-tools-call", bot, "tools/call", "tool", "catalog.read", `{"query": "up", "limit": 5}`, false},
		{"mcp-tools-list", bot, "tools/list", "tool", "unknown", "", false},
		// A cut JSON-RPC body is never mapped to its method or tool: what follows the cut could rename them.
		{"mcp-truncated", bot, "unknown", "tool", "unknown", "", true},
		{"mcp-unparsable", bot, "unknown", "tool", "unknown", "", false},
		{"model-call", "spiffe://example.org/ns/agents/sa/summarizer", "model.call", "model", "claude-sonnet-5-5", `{"path":"/v1/chat/completions"}`, false},
		// A cut model call keeps model.call, but its model is unknown: what follows the cut could rename it.
		{"model-truncated", "unidentified", "model.call", "model", "unknown", `{"path":"/v1/messages"}`, true},
		{"no-identity", "unidentified", "tools/call", "tool", "catalog.read", "", false},
		{"unknown-route", "spiffe://example.org/ns/agents/sa/bot", "unknown", "tool", "unknown", "", false},
		// Keys that repeat or differ only in case are not read: the core and the server behind the gateway could read
		// different values from them.
		{"mcp-case-variant-key", bot, "unknown", "tool", "unknown", "", false},
		{"mcp-duplicate-key", bot, "unknown", "tool", "unknown", "", false},
		{"mcp-case-variant-method", bot, "unknown", "tool", "unknown", "", false},
		{"mcp-only-capitalised-keys", bot, "unknown", "tool", "unknown", "", false},
		{"mcp-truncated-duplicate-key", bot, "unknown", "tool", "unknown", "", true},
		{"model-case-variant-key", "spiffe://example.org/ns/agents/sa/summarizer", "model.call", "model", "unknown", `{"path":"/v1/chat/completions"}`, false},
		{"model-truncated-duplicate-key", "spiffe://example.org/ns/agents/sa/summarizer", "model.call", "model", "unknown", `{"path":"/v1/chat/completions"}`, true},
		// A non-ASCII key is refused: encoding/json folds "argumentſ" (U+017F) to "arguments", strings.ToLower does not.
		{"mcp-non-ascii-key", bot, "unknown", "tool", "unknown", "", false},
		// A key repeated anywhere in the arguments, or repeated but for case (Unicode folding), makes the body unparsable.
		{"mcp-repeated-argument-key", bot, "unknown", "tool", "unknown", "", false},
		{"mcp-case-variant-argument-keys", bot, "unknown", "tool", "unknown", "", false},
		{"mcp-folded-argument-keys", bot, "unknown", "tool", "unknown", "", false},
		// The route decides first: a JSON-RPC body sent to a model path is a model call.
		{"model-path-jsonrpc-body", "spiffe://example.org/ns/agents/sa/summarizer", "model.call", "model", "unknown", `{"path":"/v1/chat/completions"}`, false},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			ev := Map(fixture(t, tc.fixture), "", settings)
			if ev.Subject.ID != tc.subject || ev.Action.Name != tc.action || ev.Resource.Type != tc.resType || ev.Resource.ID != tc.resource {
				t.Errorf("got subject %q action %q resource %s/%q", ev.Subject.ID, ev.Action.Name, ev.Resource.Type, ev.Resource.ID)
			}
			if got := string(ev.Action.Properties.Args); got != tc.args {
				t.Errorf("args %q, want %q", got, tc.args)
			}
			if ev.Action.Properties.ArgsTruncated != tc.truncated {
				t.Errorf("args_truncated %v, want %v", ev.Action.Properties.ArgsTruncated, tc.truncated)
			}
		})
	}
}

func TestUnicodeFoldAgreesWithEqualFold(t *testing.T) {
	for _, pair := range [][2]string{{"q", "Q"}, {"ask", "aſk"}, {"kind", "\u212aind"}, {"path", "PATH"}, {"q", "r"}, {"ss", "ß"}} {
		if got, want := unicodeFold(pair[0]) == unicodeFold(pair[1]), strings.EqualFold(pair[0], pair[1]); got != want {
			t.Errorf("%q %q: fold equal %v, EqualFold %v", pair[0], pair[1], got, want)
		}
	}
}

func TestAPrefixOfTheArgumentsIsNeverSentOn(t *testing.T) {
	ev := Map(fixture(t, "mcp-truncated"), "", settings)
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "README") || strings.Contains(string(b), `"args":`) {
		t.Errorf("a cut body's arguments were sent: %s", b)
	}
}

func TestTheContentLengthAloneMarksATruncatedBody(t *testing.T) {
	req := fixture(t, "mcp-tools-call")
	req.Attributes.Request.Http.Headers["content-length"] = "9999"
	if ev := Map(req, "", settings); !ev.Action.Properties.ArgsTruncated || len(ev.Action.Properties.Args) != 0 {
		t.Errorf("%+v", ev.Action)
	}
}

func TestTheGatewaysCertificateIdentityIsClaimedInTheContext(t *testing.T) {
	ev := Map(fixture(t, "mcp-tools-call"), "spiffe://example.org/ns/gateway/sa/envoy", settings)
	if ev.Context.Gateway != "spiffe://example.org/ns/gateway/sa/envoy" || ev.Context.Path != "/mcp" {
		t.Errorf("%+v", ev.Context)
	}
}

func TestAHeaderNamesTheAgentOnlyWhenConfigured(t *testing.T) {
	req := fixture(t, "no-identity")
	req.Attributes.Request.Http.Headers["x-agent"] = "spiffe://example.org/ns/agents/sa/h"
	if got := Map(req, "", settings).Subject.ID; got != "unidentified" {
		t.Errorf("a header named the agent without configuration: %q", got)
	}
	s := settings
	s.AgentHeader = "X-Agent"
	if got := Map(req, "", s).Subject.ID; got != "spiffe://example.org/ns/agents/sa/h" {
		t.Errorf("configured header: %q", got)
	}
}

// fakeCore stands in for the core's foreign profile: it records what it was asked, and refuses a truncated call to a
// tool that needs its arguments, as the core does (args-truncated).
type fakeCore struct {
	got    []Evaluation
	answer func(Evaluation) (*Answer, error)
}

func (f *fakeCore) Evaluate(ctx context.Context, ev Evaluation) (*Answer, error) {
	f.got = append(f.got, ev)
	return f.answer(ev)
}

func answer(allow bool, id, reason, rule, hint string) *Answer {
	a := &Answer{Decision: allow}
	if id != "" {
		a.DecisionID = &id
	}
	a.Context.Reason, a.Context.Rule, a.Context.Hint, a.Context.Message = reason, rule, hint, "m"
	return a
}

func server(c Decider) *Server {
	return &Server{Core: c, Settings: settings, Timeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestAnAllowIsOKWithTheRecordHeader(t *testing.T) {
	c := &fakeCore{answer: func(Evaluation) (*Answer, error) { return answer(true, "1042", "", "", ""), nil }}
	resp, err := server(c).Check(context.Background(), fixture(t, "mcp-tools-call"))
	if err != nil || resp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("%v %v", resp, err)
	}
	h := resp.GetOkResponse().GetResponseHeadersToAdd()
	if len(h) != 1 || h[0].Header.Key != "clearance-record" || h[0].Header.Value != "1042" {
		t.Errorf("headers %v", h)
	}
	if c.got[0].Resource.ID != "catalog.read" {
		t.Errorf("asked %+v", c.got[0])
	}
}

func TestADenyCarriesTheRuleAndTheHint(t *testing.T) {
	c := &fakeCore{answer: func(Evaluation) (*Answer, error) {
		return answer(false, "1043", "tool-not-permitted", "R006", "Grant the tool in the agent's definition."), nil
	}}
	resp, _ := server(c).Check(context.Background(), fixture(t, "mcp-tools-call"))
	if resp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("status %v", resp.GetStatus())
	}
	d := resp.GetDeniedResponse()
	var b denyBody
	if err := json.Unmarshal([]byte(d.Body), &b); err != nil {
		t.Fatal(err)
	}
	if b.Rule != "R006" || b.Hint != "Grant the tool in the agent's definition." || b.Reason != "tool-not-permitted" || b.Decision {
		t.Errorf("%+v", b)
	}
	if d.Status.Code != 403 {
		t.Errorf("http status %v", d.Status.Code)
	}
}

func TestATruncatedToolCallIsDeniedEvenForAnAllowedTool(t *testing.T) {
	// The core allows catalog.read, which needs no arguments, and refuses an action it does not know, as the foreign
	// profile does (unsupported-action).
	c := &fakeCore{answer: func(ev Evaluation) (*Answer, error) {
		if ev.Action.Name == actionToolsCall && ev.Resource.ID == "catalog.read" {
			return answer(true, "8", "", "", ""), nil
		}
		return answer(false, "7", "unsupported-action", "", "Send action.name tools/call."), nil
	}}
	// The part before the cut names catalog.read; after the cut a second "name" could name another tool.
	req := fixture(t, "mcp-tools-call")
	req.Attributes.Request.Http.Body = `{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "catalog.read", "arguments": {"q`
	req.Attributes.Request.Http.Headers[partialBodyHeader] = "true"
	resp, _ := server(c).Check(context.Background(), req)
	if resp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Errorf("a cut tools/call was allowed: %v", resp)
	}
	got := c.got[0]
	if got.Action.Name != unknownAction || got.Resource.ID != unknownResource || !got.Action.Properties.ArgsTruncated {
		t.Errorf("the core was asked %+v", got)
	}
}

func TestACutModelCallNeverNamesTheModelBeforeTheCut(t *testing.T) {
	req := fixture(t, "model-call")
	req.Attributes.Request.Http.Body = `{"model": "claude-haiku-5-5", "messages": [{"role": "user", "content": "hel`
	req.Attributes.Request.Http.Headers[partialBodyHeader] = "true"
	ev := Map(req, "", settings)
	if ev.Action.Name != actionModelCall || ev.Resource.ID != unknownResource || !ev.Action.Properties.ArgsTruncated {
		t.Errorf("a cut model call was mapped as %+v %+v", ev.Action, ev.Resource)
	}
}

func TestEveryFailureIsAPermissionDenied(t *testing.T) {
	for name, f := range map[string]func(context.Context, Evaluation) (*Answer, error){
		"error":   func(context.Context, Evaluation) (*Answer, error) { return nil, errors.New("connection refused") },
		"timeout": func(ctx context.Context, _ Evaluation) (*Answer, error) { <-ctx.Done(); return nil, ctx.Err() },
	} {
		t.Run(name, func(t *testing.T) {
			s := server(deciderFunc(f))
			s.Timeout = 50 * time.Millisecond
			resp, err := s.Check(context.Background(), fixture(t, "mcp-tools-call"))
			if err != nil || resp.GetStatus().GetCode() != int32(codes.PermissionDenied) || !strings.Contains(resp.GetDeniedResponse().Body, "core-unavailable") {
				t.Errorf("%v %v", resp, err)
			}
		})
	}
}

type deciderFunc func(context.Context, Evaluation) (*Answer, error)

func (f deciderFunc) Evaluate(ctx context.Context, ev Evaluation) (*Answer, error) { return f(ctx, ev) }

func TestTheCoreClient(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("workload-token\n"), 0o600)
	for name, tc := range map[string]struct {
		status  int
		body    string
		wantErr bool
	}{
		"allow":                 {200, `{"decision":true,"decision_id":"5"}`, false},
		"deny":                  {200, `{"decision":false,"decision_id":"6","context":{"reason":"x"}}`, false},
		"allow without id":      {200, `{"decision":true}`, true},
		"not an answer":         {200, `<html>`, true},
		"unauthenticated":       {401, `{}`, true},
		"core error":            {500, `{}`, true},
		"not found (old core)":  {404, `{}`, true},
		"decision with no body": {200, ``, true},
	} {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/access/v1/evaluation" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer workload-token" {
					t.Errorf("%s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer ts.Close()
			c := &Core{URL: ts.URL, TokenFile: tok, Client: ts.Client()}
			_, err := c.Evaluate(context.Background(), Map(fixture(t, "mcp-tools-call"), "", settings))
			if (err != nil) != tc.wantErr {
				t.Errorf("err %v", err)
			}
		})
	}
	c := &Core{URL: "http://127.0.0.1:1", TokenFile: tok, Client: http.DefaultClient}
	if _, err := c.Evaluate(context.Background(), Evaluation{}); err == nil {
		t.Error("an unreachable core was not an error")
	}
	c = &Core{URL: "http://127.0.0.1:1", TokenFile: filepath.Join(dir, "missing"), Client: http.DefaultClient}
	if _, err := c.Evaluate(context.Background(), Evaluation{}); err == nil {
		t.Error("a missing token was not an error")
	}
}

func TestConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if _, err := configFromEnv(env(nil)); err == nil {
		t.Error("no core URL accepted")
	}
	if _, err := configFromEnv(env(map[string]string{"CLEARANCE_URL": "http://c", "CLEARANCE_EXTAUTHZ_CLIENT_CA_FILE": "/ca"})); err == nil {
		t.Error("a client CA without a server certificate accepted")
	}
	c, err := configFromEnv(env(map[string]string{"CLEARANCE_URL": "http://c", "CLEARANCE_EXTAUTHZ_TIMEOUT": "750ms"}))
	if err != nil || c.timeout != 750*time.Millisecond || c.listen != ":9191" {
		t.Errorf("%+v %v", c, err)
	}
}

func withBody(t *testing.T, name, body string) *authv3.CheckRequest {
	t.Helper()
	req := fixture(t, name)
	h := req.Attributes.Request.Http
	h.Body, h.RawBody = body, nil
	return req
}

// An escaped member name is the same name: the request is still read as the tool call it is.
func TestAnEscapedJSONRPCMemberNameIsRecognised(t *testing.T) {
	ev := Map(withBody(t, "mcp-tools-call", `{"\u006asonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"catalog.read","arguments":{}}}`), "", settings)
	if ev.Action.Name != "tools/call" || ev.Resource.ID != "catalog.read" {
		t.Errorf("%+v %+v", ev.Action, ev.Resource)
	}
}

// A cut body that is not recognised as JSON-RPC still tells the core it was cut.
func TestACutBodyOfAnUnknownShapeIsStillMarkedTruncated(t *testing.T) {
	req := withBody(t, "mcp-tools-call", `{"method":"tools/call","params":{"name":"repo.write"`)
	req.Attributes.Request.Http.Headers["x-envoy-auth-partial-body"] = "true"
	ev := Map(req, "", settings)
	if ev.Action.Name != "unknown" || !ev.Action.Properties.ArgsTruncated {
		t.Errorf("%+v", ev.Action)
	}
}

type fakeServer struct {
	graceful chan struct{} // GracefulStop returns when it is closed
	stopped  chan struct{}
}

func (f *fakeServer) GracefulStop() { <-f.graceful }
func (f *fakeServer) Stop()         { close(f.stopped); close(f.graceful) }

// Serve returns as soon as a stop begins; the process must not exit until the drain has finished.
func TestServeWaitsForTheDrainBeforeReturning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stopping := make(chan struct{})
	var drained atomic.Bool
	go cancel()
	err := serveUntilDrained(ctx, func() error { <-stopping; return nil }, func() {
		close(stopping) // Serve returns now, as grpc-go's does once a stop begins
		time.Sleep(50 * time.Millisecond)
		drained.Store(true)
	})
	if err != nil || !drained.Load() {
		t.Fatalf("returned before the drain finished (err %v, drained %v)", err, drained.Load())
	}
}

func TestDrainStopsHardWhenAStreamStaysOpen(t *testing.T) {
	f := &fakeServer{graceful: make(chan struct{}), stopped: make(chan struct{})}
	drain(f, 20*time.Millisecond)
	select {
	case <-f.stopped:
	default:
		t.Fatal("Stop was not called")
	}
	g := &fakeServer{graceful: make(chan struct{}), stopped: make(chan struct{})}
	close(g.graceful)
	drain(g, time.Minute)
	select {
	case <-g.stopped:
		t.Fatal("Stop was called after a clean drain")
	default:
	}
}

// After the stop signal a new connection is still served for a while, because the Service may still route to the pod
// (clearance#675). Then the listener closes and the process ends in time, although a client keeps a stream open.
func TestAStopServesNewConnectionsForAWhile(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	healthpb.RegisterHealthServer(gs, health.NewServer())
	check := func() error {
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
		return err
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	stopping, ended := make(chan struct{}), make(chan error, 1)
	const wait, max = time.Second, 200 * time.Millisecond
	go func() {
		ended <- serveUntilDrained(ctx, func() error { return gs.Serve(lis) }, func() { close(stopping); linger(gs, wait, max) })
	}()
	if err := check(); err != nil {
		t.Fatalf("before the stop: %v", err)
	}
	open, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	w, err := healthpb.NewHealthClient(open).Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Recv(); err != nil {
		t.Fatal(err)
	}

	stop()
	<-stopping
	if err := check(); err != nil {
		t.Errorf("a new connection right after the stop signal: %v", err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(wait + max + 10*time.Second):
		t.Fatal("the stop did not end")
	}
	if err := check(); err == nil {
		t.Error("a connection is still served after the stop has ended")
	}
	if lingerPeriod+drainPeriod > 20*time.Second {
		t.Errorf("a stop may take %s, too near the chart's 30 s", lingerPeriod+drainPeriod)
	}
}
