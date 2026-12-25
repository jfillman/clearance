package gate

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

// flushRunner is a Runner whose breaker opens at the first failed call.
func flushRunner(t *testing.T, url string, cooldown time.Duration) *Runner {
	t.Helper()
	r, err := New(Config{OutboxDir: t.TempDir(), Core: ClientOptions{BaseURL: url, Token: client.StaticToken(coretest.Principal),
		Provider: coretest.Provider, Timeout: 2 * time.Second, Retries: -1, BreakerThreshold: 1, BreakerCooldown: cooldown}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func waitingReports(t *testing.T, r *Runner) int {
	t.Helper()
	names, err := r.box.pending()
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

// queue puts one deploy.degraded report in the outbox.
func queue(t *testing.T, r *Runner) {
	t.Helper()
	g := tree(head('a'), "pass")
	if err := r.degraded(&g.d, g.p, nil, -1, "deny", time.Now()); err != nil {
		t.Fatal(err)
	}
}

// openBreaker makes one call that fails.
func openBreaker(t *testing.T, r *Runner) {
	t.Helper()
	_, _ = r.core.Clearance(context.Background(), "chg-none")
	if s := r.core.BreakerState(); s != client.BreakerOpen {
		t.Fatalf("the breaker is %s", s)
	}
}

// The core fails one call and is back at once, but the breaker lets nothing through until its cooldown ends, which is
// after the gate's context: Run still sends the report of the outage before it returns (#674).
func TestRunSendsTheReportWhenTheCoreIsBackBehindAnOpenBreaker(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	proxy.Drop(func(*http.Request) bool { return proxy.Seen() == 1 })
	r := flushRunner(t, proxy.URL, 2*time.Second)
	res, err := r.Run(ctxFor(t, 300*time.Millisecond), tree(head('a'), "pass"))
	if res != nil || !errors.Is(err, ErrNoDecision) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%+v %v", res, err)
	}
	if n := waitingReports(t, r); n != 0 {
		t.Errorf("%d reports still wait in the outbox", n)
	}
	if recs := devRecords(t, core.URL, "deploy.degraded"); len(recs) != 1 || recs[0]["decision"] != "deny" {
		t.Errorf("records %v", recs)
	}
}

// The core stays away: Run tries once when the cooldown ends and returns, with the result it has without the flush, and
// the report is in OutboxDir from before the wait.
func TestRunKeepsTheReportWhenTheCoreStaysAway(t *testing.T) {
	proxy := coretest.NewProxy(t, "http://127.0.0.1:1")
	proxy.Set(coretest.Down)
	const cooldown = 2 * time.Second
	r := flushRunner(t, proxy.URL, cooldown)
	type out struct {
		res *Result
		err error
	}
	done := make(chan out, 1)
	start := time.Now()
	go func() {
		res, err := r.Run(ctxFor(t, 300*time.Millisecond), tree(head('a'), "pass"))
		done <- out{res, err}
	}()
	for waitingReports(t, r) == 0 {
		select {
		case o := <-done:
			t.Fatalf("Run returned before a report was on disk: %+v", o)
		case <-time.After(10 * time.Millisecond):
		}
	}
	select {
	case o := <-done:
		t.Fatalf("Run did not wait for the breaker: %+v", o)
	default:
	}
	o := <-done
	if took := time.Since(start); took < cooldown || took > finalFlushWait {
		t.Errorf("Run took %s", took)
	}
	if n := proxy.Seen(); n != 2 {
		t.Errorf("the core was called %d times, want 2: the call that failed and one try", n)
	}
	if n := waitingReports(t, r); n != 1 {
		t.Errorf("%d reports in the outbox after Run, want 1", n)
	}
	want, wantErr := flushRunner(t, proxy.URL, cooldown).run(ctxFor(t, 300*time.Millisecond), tree(head('a'), "pass"))
	if o.res != nil || want != nil || o.err == nil || wantErr == nil || o.err.Error() != wantErr.Error() || !errors.Is(o.err, ErrNoDecision) {
		t.Errorf("Run: %+v %v; without the flush: %+v %v", o.res, o.err, want, wantErr)
	}
}

// The last flush waits for nothing but an open breaker that can close in time.
func TestTheLastFlushWaitsOnlyForTheBreaker(t *testing.T) {
	proxy := coretest.NewProxy(t, "http://127.0.0.1:1")
	proxy.Set(coretest.Down)
	for _, c := range []struct {
		name     string
		cooldown time.Duration
		prepare  func(*Runner)
		calls    int64
	}{
		{"an empty outbox", 5 * time.Second, func(r *Runner) { openBreaker(t, r) }, 0},
		{"a closed breaker", 5 * time.Second, func(r *Runner) { queue(t, r) }, 1},
		{"a cooldown as long as the limit", finalFlushWait, func(r *Runner) { queue(t, r); openBreaker(t, r) }, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := flushRunner(t, proxy.URL, c.cooldown)
			c.prepare(r)
			before, start := proxy.Seen(), time.Now()
			r.finalFlush(context.Background())
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("it took %s", took)
			}
			if n := proxy.Seen() - before; n != c.calls {
				t.Errorf("%d calls to the core, want %d", n, c.calls)
			}
		})
	}
}
