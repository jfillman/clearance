package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// waitFor polls until ok or the test's time is up.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestTheCallOverThePodWideBoundIsRefusedAndTheOthersComplete(t *testing.T) {
	const bound = 3
	core := &heldCore{release: make(chan struct{})}
	a := newAdmission(bound, 5*time.Second, slog.Default())
	_, addr := serveBounded(t, core, a)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req := fixture(t, "mcp-tools-call")
	errs := make(chan error, bound)
	for range bound { // one connection each: the bound is over all of them
		client := dial(t, addr)
		go func() { _, err := client.Check(ctx, req); errs <- err }()
	}
	waitFor(t, "the calls to be in flight", func() bool { return core.count() == bound })

	extra := dial(t, addr)
	if _, err := extra.Check(ctx, req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("the call over the bound: %v", err)
	}
	if core.count() != bound || a.refused.Load() != 1 {
		t.Errorf("core asked %d times, refused %d", core.count(), a.refused.Load())
	}
	close(core.release)
	for range bound {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	waitFor(t, "the slots to be free", func() bool { return len(a.slots) == 0 })
	if _, err := extra.Check(ctx, req); err != nil {
		t.Errorf("after the others finished: %v", err)
	}
}

// deafCore holds an evaluation until released, even after its call is cancelled.
type deafCore struct{ heldCore }

func (d *deafCore) Evaluate(ctx context.Context, ev Evaluation) (*Answer, error) {
	return d.heldCore.Evaluate(context.WithoutCancel(ctx), ev)
}

func TestACancelledCallFreesItsSlotWhenItsHandlerReturns(t *testing.T) {
	for _, tc := range []struct {
		name string
		deaf bool
	}{{"the handler returns on cancel", false}, {"the handler is still working", true}} {
		t.Run(tc.name, func(t *testing.T) {
			held := &deafCore{heldCore{release: make(chan struct{})}}
			var core Decider = held
			if !tc.deaf {
				core = &held.heldCore
			}
			a := newAdmission(1, 5*time.Second, slog.Default())
			client, _ := serveBounded(t, core, a)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { _, err := client.Check(ctx, fixture(t, "mcp-tools-call")); done <- err }()
			waitFor(t, "the call to be in flight", func() bool { return held.count() == 1 })
			cancel()
			if err := <-done; status.Code(err) != codes.Canceled {
				t.Fatalf("cancelled call: %v", err)
			}
			if tc.deaf {
				time.Sleep(100 * time.Millisecond)
				if len(a.slots) != 1 {
					t.Fatal("the slot was freed while the handler held the call")
				}
				close(held.release)
			}
			waitFor(t, "the slot to be free", func() bool { return len(a.slots) == 0 })
		})
	}
}

// A call that never reaches the handler (its message never comes, or is over the limit) frees its slot when it ends.
func TestACallThatNeverReachesTheHandlerFreesItsSlot(t *testing.T) {
	a := newAdmission(1, 5*time.Second, slog.Default())
	core := &fakeCore{answer: func(Evaluation) (*Answer, error) { return answer(true, "1", "", "", ""), nil }}
	client, _ := serveBounded(t, core, a)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req := fixture(t, "mcp-tools-call")
	req.Attributes.Request.Http.Body = strings.Repeat("x", maxRecvMsgSize)
	if _, err := client.Check(ctx, req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("a message over the limit: %v", err)
	}
	waitFor(t, "the slot to be free", func() bool { return len(a.slots) == 0 })

	// Headers and no message: the deadline on an admitted call frees it.
	a.maxDuration = 100 * time.Millisecond
	admitted, err := a.tap(context.Background(), &tap.Info{FullMethodName: authv3.Authorization_Check_FullMethodName})
	if err != nil || len(a.slots) != 1 {
		t.Fatalf("not admitted: %v", err)
	}
	waitFor(t, "the deadline to free the slot", func() bool { return len(a.slots) == 0 })
	if _, err := a.intercept(admitted, nil, nil, func(context.Context, any) (any, error) {
		t.Error("the handler ran for a call whose slot was freed")
		return nil, nil
	}); status.Code(err) != codes.DeadlineExceeded {
		t.Errorf("a call past its deadline: %v", err)
	}
	if len(a.slots) != 0 {
		t.Error("the slot count changed")
	}
}

func TestAHealthCheckIsNotCounted(t *testing.T) {
	a := newAdmission(1, time.Second, slog.Default())
	a.slots <- struct{}{}
	info := &tap.Info{FullMethodName: healthpb.Health_Check_FullMethodName}
	if _, err := a.tap(context.Background(), info); err != nil {
		t.Errorf("a health check at the bound: %v", err)
	}
}

func TestTheBoundFromTheEnvironment(t *testing.T) {
	env := map[string]string{"CLEARANCE_URL": "http://core"}
	get := func(k string) string { return env[k] }
	if c, err := configFromEnv(get); err != nil || c.maxCalls != 16 || defaultMaxCalls != 16 {
		t.Fatalf("default: %d, %v", c.maxCalls, err)
	}
	env["CLEARANCE_EXTAUTHZ_MAX_CALLS"] = "40"
	if c, err := configFromEnv(get); err != nil || c.maxCalls != 40 {
		t.Fatalf("set: %d, %v", c.maxCalls, err)
	}
	for _, bad := range []string{"0", "-1", "many", "1000000"} {
		env["CLEARANCE_EXTAUTHZ_MAX_CALLS"] = bad
		if _, err := configFromEnv(get); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// holdingTransport is a core that does not answer: it keeps each request, as the HTTP client does, until released.
type holdingTransport struct {
	entered, left atomic.Int64
	release       chan struct{}
}

func (h *holdingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h.entered.Add(1)
	defer h.left.Add(1)
	select {
	case <-h.release:
	case <-r.Context().Done():
	}
	runtime.KeepAlive(r) // the request and its body are held until here
	return nil, errors.New("no core")
}

// settledHeap is the heap in use once it has stopped shrinking: what earlier tests left is freed over several
// collections, and a baseline taken before that makes a held call look smaller than it is.
func settledHeap() int64 {
	var m runtime.MemStats
	last := int64(-1)
	for range 50 {
		runtime.GC()
		runtime.ReadMemStats(&m)
		now := int64(m.HeapAlloc)
		if last >= 0 && last-now < 64<<10 && now-last < 64<<10 {
			return now
		}
		last = now
		time.Sleep(20 * time.Millisecond)
	}
	return last
}

// The measurement behind defaultMaxCalls: the heap a held call keeps, through *Core, for the largest bodies read whole.
func TestAHeldCallStaysInsideItsMemoryFigure(t *testing.T) {
	const head, tail = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"q":"`, `"}}}`
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, fill string }{
		{"plain arguments", "x"},
		{"arguments HTML escaping would grow", "<"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const calls = 8
			// The body is shared by the calls and allocated before the baseline, so it is not counted as theirs.
			body := head + strings.Repeat(tc.fill, maxBody-len(head)-len(tail)) + tail
			held := &holdingTransport{release: make(chan struct{})}
			core := &Core{URL: "http://core", TokenFile: token, Client: &http.Client{Transport: held}}
			_, addr := serveBounded(t, core, newAdmission(calls, 20*time.Second, slog.Default()))
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			clients := make([]authv3.AuthorizationClient, calls)
			for i := range clients {
				clients[i] = dial(t, addr)
			}
			before := settledHeap()
			done := make(chan error, calls)
			for _, client := range clients {
				go func() {
					req := fixture(t, "mcp-tools-call")
					req.Attributes.Request.Http.Body = body
					delete(req.Attributes.Request.Http.Headers, "content-length")
					req.Attributes.Request.Http.Size = int64(len(body))
					_, err := client.Check(ctx, req)
					done <- err
				}()
			}
			waitFor(t, "the calls to be in flight", func() bool { return held.entered.Load() == calls })
			per := (settledHeap() - before) / calls
			if n := held.left.Load(); n != 0 {
				t.Fatalf("%d of the calls ended while the heap was measured", n)
			}
			t.Logf("a held call keeps %.2f MiB of heap (figure: %.0f MiB)", float64(per)/(1<<20), float64(callMemory)/(1<<20))
			if per > callMemory {
				t.Errorf("a held call keeps %d bytes, over callMemory (%d)", per, callMemory)
			}
			// A held call keeps at least the evaluation it sent, which is about maxBody: less is a bad measurement.
			if per < maxBody {
				t.Errorf("measured %d bytes a call, less than the body it must hold: the measurement is wrong", per)
			}
			close(held.release)
			for range calls {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestOnlyAJudgedCallWithABodyThatIsNotUTF8IsRefusedForIt(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s"}}`
	for _, tc := range []struct {
		name, path, body string
		refused          bool
	}{
		{"a tool call", "/mcp", strings.Replace(call, "%s", "\xff", 1), true},
		{"a model call", "/v1/messages", "{\"model\":\"\xff\"}", true},
		{"a tool call in non-ASCII UTF-8", "/mcp", strings.Replace(call, "%s", "caf\u00e9", 1), false},
		{"not JSON-RPC, so not read anyway", "/upload", "\xff\xfe\x00", false},
	} {
		req := fixture(t, "mcp-tools-call")
		h := req.Attributes.Request.Http
		h.Path, h.Body, h.RawBody = tc.path, "", []byte(tc.body)
		delete(h.Headers, "content-length")
		h.Size = int64(len(h.RawBody))
		// A core that allows everything: the refusal is the adapter's own.
		core := allowingCore()
		resp, err := server(core).Check(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(resp.GetDeniedResponse().GetBody(), `"reason":"body-not-utf8"`); got != tc.refused {
			t.Errorf("%s: refused for its bytes %v, want %v", tc.name, got, tc.refused)
		}
		if len(core.got) != 1 {
			t.Errorf("%s: the core was asked %d times, want once, to record it", tc.name, len(core.got))
		}
	}
}

// The limit is the one the server advertises, which a gRPC client holds itself to; grpc-go enforces it on the server's
// side for one that does not.
func TestOversizedMetadataIsRefusedAndAnEnvoyCallPasses(t *testing.T) {
	core := &fakeCore{answer: func(Evaluation) (*Answer, error) { return answer(true, "1", "", "", ""), nil }}
	client, _ := serveBounded(t, core, newAdmission(1, time.Second, slog.Default()))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// What Envoy adds to its ext_authz call, with a large tracestate and a token from initial_metadata.
	envoy := metadata.AppendToOutgoingContext(ctx,
		"x-request-id", "0f8fad5b-d9cb-469f-a165-70867728950e",
		"x-envoy-internal", "true",
		"x-envoy-expected-rq-timeout-ms", "3000",
		"x-forwarded-for", "10.0.0.1, 10.0.0.2",
		"traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"tracestate", strings.Repeat("t", 512),
		"authorization", "Bearer "+strings.Repeat("j", 8<<10))
	if _, err := client.Check(envoy, fixture(t, "mcp-tools-call")); err != nil {
		t.Fatalf("an Envoy call: %v", err)
	}
	over := metadata.AppendToOutgoingContext(ctx, "x-big", strings.Repeat("x", maxHeaderListSize))
	if _, err := client.Check(over, fixture(t, "mcp-tools-call")); err == nil {
		t.Error("metadata over the limit was accepted")
	}
	if len(core.got) != 1 {
		t.Errorf("the core was asked %d times, want once", len(core.got))
	}
}
