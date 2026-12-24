package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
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

// keepingCore is heldCore that also keeps what *Core keeps while the core has not answered: the marshalled evaluation.
type keepingCore struct {
	heldCore
	mu     sync.Mutex
	bodies [][]byte
}

func (k *keepingCore) Evaluate(ctx context.Context, ev Evaluation) (*Answer, error) {
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.bodies = append(k.bodies, b)
	k.mu.Unlock()
	return k.heldCore.Evaluate(ctx, ev)
}

// The measurement behind defaultMaxCalls: the heap a held call keeps, for the largest calls a gateway sends.
func TestAHeldCallStaysInsideItsMemoryFigure(t *testing.T) {
	const head, tail = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"q":"`, `"}}}`
	for _, tc := range []struct{ name, body string }{
		{"the largest body read whole", head + strings.Repeat("x", maxBody-len(head)-len(tail)) + tail},
		{"the largest message", strings.Repeat("x", maxRecvMsgSize-(64<<10))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const calls = 8
			core := &keepingCore{heldCore: heldCore{release: make(chan struct{})}}
			_, addr := serveBounded(t, core, newAdmission(calls, 20*time.Second, slog.Default()))
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			clients := make([]authv3.AuthorizationClient, calls)
			for i := range clients {
				clients[i] = dial(t, addr)
			}
			heap := func() int64 {
				var m runtime.MemStats
				runtime.GC()
				runtime.GC() // the second empties the buffer pools
				runtime.ReadMemStats(&m)
				return int64(m.HeapAlloc)
			}
			before := heap()
			done := make(chan error, calls)
			for _, client := range clients {
				go func() {
					req := fixture(t, "mcp-tools-call")
					req.Attributes.Request.Http.Body = tc.body
					delete(req.Attributes.Request.Http.Headers, "content-length")
					req.Attributes.Request.Http.Size = int64(len(tc.body))
					_, err := client.Check(ctx, req)
					done <- err
				}()
			}
			waitFor(t, "the calls to be in flight", func() bool { return core.count() == calls })
			time.Sleep(100 * time.Millisecond) // let the client drop what it sent
			per := (heap() - before) / calls
			t.Logf("a held call keeps %.2f MiB of heap (figure: %.0f MiB)", float64(per)/(1<<20), float64(callMemory)/(1<<20))
			if per > callMemory {
				t.Errorf("a held call keeps %d bytes, over callMemory (%d)", per, callMemory)
			}
			close(core.release)
			for range calls {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
		})
	}
}
