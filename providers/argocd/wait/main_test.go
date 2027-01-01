package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
)

// fakeCore speaks the core's wait route: GET /v1/clearances/{id} and GET /v1/clearances/{id}/wait?state=&timeout=.
// A wait returns at once when the state differs from the given one, and otherwise when the change is moved or the
// poll runs out (a short one here).
type fakeCore struct {
	mu     sync.Mutex
	state  string
	by     string
	moved  chan struct{}
	calls  []string
	down   int    // fail this many calls with 503
	status int    // answer every call with this status (a refusal)
	auth   string // the bearer token last seen
	// granted: nil answers no `granted` field (a core that predates the signal); otherwise the field's value (CF-38).
	granted *bool
}

func (f *fakeCore) setGranted(v *bool) {
	f.mu.Lock()
	f.granted = v
	f.mu.Unlock()
}

func newFake(state string) *fakeCore { return &fakeCore{state: state, moved: make(chan struct{}, 1)} }

func (f *fakeCore) set(state, by string) {
	f.mu.Lock()
	f.state, f.by = state, by
	f.mu.Unlock()
	select {
	case f.moved <- struct{}{}:
	default:
	}
}

func (f *fakeCore) answer() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var by any
	if f.by != "" {
		by = f.by
	}
	m := map[string]any{"id": "ch-1", "state": f.state, "app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": "o/r", "pr": 0,
		"head": strings.Repeat("a", 40), "tree_digest": strings.Repeat("b", 64), "tier": 2, "cleared_by": by, "task_id": nil,
		"expires_at": "2030-01-01T00:00:00+00:00", "token": nil}
	if f.granted != nil {
		m["granted"] = *f.granted
	}
	return m
}

func (f *fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.URL.RequestURI())
	f.auth = r.Header.Get("Authorization")
	down, status := f.down, f.status
	if f.down > 0 {
		f.down--
	}
	f.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"neither a registered provider nor the verifier that registered this change"}`))
		return
	}
	if down > 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	a := f.answer()
	if strings.HasSuffix(r.URL.Path, "/wait") {
		known := r.URL.Query().Get("state")
		secs, _ := strconv.Atoi(r.URL.Query().Get("timeout"))
		changed := a["state"] != known
		if !changed {
			select {
			case <-f.moved:
			case <-time.After(time.Duration(secs) * time.Second / 30): // a poll of 30 s is 1 s here
			case <-r.Context().Done():
			}
			a = f.answer()
			changed = a["state"] != known
		}
		a["changed"] = changed
	}
	_ = json.NewEncoder(w).Encode(a)
}

func run(t *testing.T, f *fakeCore, o Options) (int, string, string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := client.New(client.Options{BaseURL: srv.URL, Token: client.StaticToken("test-token"), Timeout: 5 * time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	o.ChangeID, o.Out = "ch-1", &out
	if o.Timeout == 0 {
		o.Timeout = time.Minute
	}
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	if o.Backoff == 0 {
		o.Backoff = time.Millisecond
	}
	code, msg := Wait(context.Background(), c, o)
	return code, msg, out.String()
}

func TestAlreadyClearedExitsZeroAtOnce(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	code, msg, _ := run(t, f, Options{})
	if code != ExitCleared || !strings.Contains(msg, "cleared") || !strings.Contains(msg, "user:erin") || len(f.calls) != 1 {
		t.Fatal(code, msg, f.calls)
	}
	if f.auth != "Bearer test-token" {
		t.Fatal("the call carries the token")
	}
}

func TestHoldingThenClearedExitsZero(t *testing.T) {
	f := newFake("holding")
	go func() { time.Sleep(150 * time.Millisecond); f.set("cleared", "user:erin") }()
	code, msg, out := run(t, f, Options{})
	if code != ExitCleared || !strings.Contains(out, "is holding") || !strings.Contains(out, "is cleared") {
		t.Fatal(code, msg, out)
	}
	if !strings.Contains(f.calls[len(f.calls)-1], "/wait?state=holding") {
		t.Fatalf("it long-polls on the state it saw: %v", f.calls)
	}
}

func TestDeniedExpiredAndSupersededExitNonZero(t *testing.T) {
	for _, state := range []string{"denied", "expired", "superseded", "exception"} {
		f := newFake("holding")
		go func() { time.Sleep(100 * time.Millisecond); f.set(state, "") }()
		code, msg, _ := run(t, f, Options{})
		if code != ExitFailed || !strings.Contains(msg, "clearance "+state) || !strings.Contains(msg, "nothing was applied") {
			t.Errorf("%s: %d %q", state, code, msg)
		}
	}
	f := newFake("denied") // denied before the Job even started
	if code, _, _ := run(t, f, Options{}); code != ExitFailed || len(f.calls) != 1 {
		t.Fatal(code, f.calls)
	}
}

func TestTimeoutExitsNonZeroAndSaysAwaitingApproval(t *testing.T) {
	f := newFake("holding")
	now := time.Now()
	calls := 0
	code, msg, _ := run(t, f, Options{Timeout: 2 * time.Second, Now: func() time.Time {
		calls++
		return now.Add(time.Duration(calls) * 700 * time.Millisecond) // each look at the clock is 0.7 s later
	}})
	if code != ExitTimeout || !strings.HasPrefix(msg, "clearance awaiting approval:") || !strings.Contains(msg, `"holding"`) {
		t.Fatal(code, msg)
	}
}

func TestAnUnreachableCoreIsRetriedNotTreatedAsADecision(t *testing.T) {
	f := newFake("cleared")
	f.down = 4 // two attempts of the client each, two rounds
	code, msg, out := run(t, f, Options{})
	if code != ExitCleared || !strings.Contains(out, "unreachable") {
		t.Fatal(code, msg, out)
	}
}

func TestACoreRefusalExitsNonZeroWithoutRetrying(t *testing.T) {
	f := newFake("holding")
	f.status = http.StatusForbidden
	code, msg, _ := run(t, f, Options{})
	if code != ExitFailed || !strings.Contains(msg, "refused") || len(f.calls) != 1 {
		t.Fatal(code, msg, f.calls)
	}
}

func TestATokenOrResponseFailureIsNotCalledARefusal(t *testing.T) {
	f := newFake("holding")
	srv := httptest.NewServer(f)
	defer srv.Close()
	noToken := client.TokenFunc(func(context.Context) (string, error) { return "", os.ErrNotExist })
	c, _ := client.New(client.Options{BaseURL: srv.URL, Token: noToken, Timeout: time.Second})
	code, msg := Wait(context.Background(), c, Options{ChangeID: "ch-1", Timeout: time.Minute, Poll: time.Second})
	if code != ExitFailed || strings.Contains(msg, "refused") || !strings.Contains(msg, "no token") {
		t.Fatal(code, msg)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) }))
	defer bad.Close()
	c, _ = client.New(client.Options{BaseURL: bad.URL, Token: client.StaticToken("t"), Timeout: time.Second})
	code, msg = Wait(context.Background(), c, Options{ChangeID: "ch-1", Timeout: time.Minute, Poll: time.Second})
	if code != ExitFailed || strings.Contains(msg, "refused") || !strings.Contains(msg, "unreadable") {
		t.Fatal(code, msg)
	}
}

// readyzStub serves the core's /readyz (status and body per call) in front of a fake core.
type readyzStub struct {
	f      *fakeCore
	mu     sync.Mutex
	reads  int
	status func(n int) (int, string)
}

func (s *readyzStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/readyz" {
		s.f.ServeHTTP(w, r)
		return
	}
	s.mu.Lock()
	s.reads++
	n := s.reads
	s.mu.Unlock()
	code, body := s.status(n)
	if code == 0 {
		// a connection-level failure: close the connection without any response.
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	}
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

const suspectBody = `{"state":"chain-suspect","seq":42,"reason":"record 42 hash mismatch"}`

// stepClock is a clock that moves step on every look.
func stepClock(step time.Duration) func() time.Time {
	t := time.Now()
	var mu sync.Mutex
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t = t.Add(step)
		return t
	}
}

func runWithReadyz(t *testing.T, s *readyzStub, o Options) (int, string, string) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	c, err := client.New(client.Options{BaseURL: srv.URL, Token: client.StaticToken("test-token"), Timeout: 5 * time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	o.ChangeID, o.Err, o.Readyz = "ch-1", &errOut, readyzReader(srv.URL, "")
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	if o.Backoff == 0 {
		o.Backoff = time.Millisecond
	}
	code, msg := Wait(context.Background(), c, o)
	return code, msg, errOut.String()
}

func TestChainSuspectStopsTheWaitAtOnceWithExitTimeout(t *testing.T) {
	s := &readyzStub{f: newFake("holding"), status: func(int) (int, string) { return http.StatusServiceUnavailable, suspectBody }}
	start := time.Now()
	code, msg, stderr := runWithReadyz(t, s, Options{Timeout: time.Hour})
	if code != ExitTimeout || time.Since(start) > 10*time.Second {
		t.Fatal(code, msg, time.Since(start))
	}
	want := "clearance-wait: the core is in chain-suspect (first bad record seq 42: record 42 hash mismatch); no decision can be recorded until an operator clears it. See docs/upgrade.md, chain-suspect recovery.\n"
	if stderr != want {
		t.Fatalf("stderr %q", stderr)
	}
}

func TestChainSuspectIsFoundOnALaterPollToo(t *testing.T) {
	s := &readyzStub{f: newFake("holding"), status: func(n int) (int, string) {
		if n < 3 {
			return http.StatusOK, `{"ok":true}`
		}
		return http.StatusServiceUnavailable, suspectBody
	}}
	code, msg, stderr := runWithReadyz(t, s, Options{Timeout: time.Hour, Now: stepClock(10 * time.Second)})
	if code != ExitTimeout || !strings.Contains(stderr, "seq 42") || s.reads != 3 {
		t.Fatal(code, msg, stderr, s.reads)
	}
}

func TestReadyzFailureOrAnyOtherAnswerChangesNothing(t *testing.T) {
	for name, st := range map[string]func(int) (int, string){
		"200":                                  func(int) (int, string) { return 200, `{"ok":true}` },
		"500":                                  func(int) (int, string) { return 500, suspectBody },
		"503 verifying":                        func(int) (int, string) { return 503, `{"state":"verifying","verified":1,"of":2}` },
		"503 not json":                         func(int) (int, string) { return 503, `chain-suspect` },
		"200 suspect body":                     func(int) (int, string) { return 200, suspectBody },
		"connection closed without a response": func(int) (int, string) { return 0, "" },
	} {
		s := &readyzStub{f: newFake("holding"), status: st}
		now := time.Now()
		calls := 0
		code, msg, stderr := runWithReadyz(t, s, Options{Timeout: 2 * time.Second, Now: func() time.Time {
			calls++
			return now.Add(time.Duration(calls) * 700 * time.Millisecond)
		}})
		if code != ExitTimeout || !strings.HasPrefix(msg, "clearance awaiting approval:") || strings.Contains(msg, "chain-suspect") || stderr != "" {
			t.Errorf("%s: %d %q %q", name, code, msg, stderr)
		}
		s.mu.Lock()
		if s.reads == 0 {
			t.Errorf("%s: /readyz was never read", name)
		}
		s.mu.Unlock()
	}
	// the stub closes the /readyz connection without a response: the wait carries on and clears.
	s := &readyzStub{f: newFake("cleared"), status: func(int) (int, string) { return 0, "" }}
	if code, msg, stderr := runWithReadyz(t, s, Options{Timeout: time.Minute}); code != ExitCleared || stderr != "" {
		t.Fatal(code, msg, stderr)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reads == 0 {
		t.Fatal("/readyz was never read, so the connection failure was not exercised")
	}
}

func TestReadyzIsReadAtMostOncePer30sOfPolling(t *testing.T) {
	s := &readyzStub{f: newFake("holding"), status: func(int) (int, string) { return 200, `{"ok":true}` }}
	// the clock moves 5 s a look; the wait runs 20 min of clock time.
	code, _, _ := runWithReadyz(t, s, Options{Timeout: 20 * time.Minute, Now: stepClock(5 * time.Second)})
	if code != ExitTimeout {
		t.Fatal(code)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reads < 2 || s.reads > 20*2+1 {
		t.Fatalf("/readyz was read %d times in 20 minutes (at most 41)", s.reads)
	}
}

// CF-13: a suspect core answers /readyz 503, so its own Service drops it and --url refuses connections. With --status-url
// (the core's readiness-only Service) the /readyz read still gets through and the wait stops at once with the chain-suspect message.
func TestStatusURLReadsReadyzWhenTheCoreURLRefusesConnections(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // nothing listens there any more
	s := &readyzStub{f: newFake("holding"), status: func(int) (int, string) { return http.StatusServiceUnavailable, suspectBody }}
	status := httptest.NewServer(s)
	t.Cleanup(status.Close)

	c, err := client.New(client.Options{BaseURL: deadURL, Token: client.StaticToken("test-token"), Timeout: time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	base, err := readyzBase(deadURL, status.URL)
	if err != nil || base != status.URL {
		t.Fatal(base, err)
	}
	var errOut bytes.Buffer
	start := time.Now()
	code, msg := Wait(context.Background(), c, Options{ChangeID: "ch-1", Timeout: time.Hour, Poll: time.Second, Backoff: time.Millisecond,
		Err: &errOut, Readyz: readyzReader(base, "")})
	if code != ExitTimeout || time.Since(start) > 10*time.Second || !strings.Contains(msg, "the core is in chain-suspect (first bad record seq 42)") {
		t.Fatal(code, msg, time.Since(start))
	}
	want := "clearance-wait: the core is in chain-suspect (first bad record seq 42: record 42 hash mismatch); no decision can be recorded until an operator clears it. See docs/upgrade.md, chain-suspect recovery.\n"
	if errOut.String() != want {
		t.Fatalf("stderr %q", errOut.String())
	}
	if s.reads == 0 {
		t.Fatal("the status URL was never read")
	}
}

// Without --status-url the /readyz read goes to --url, exactly as in 0.66.0 (the CF-12 tests above run on that path).
func TestWithoutStatusURLReadyzGoesToTheCoreURL(t *testing.T) {
	if base, err := readyzBase("http://core.example.test:8080", ""); err != nil || base != "http://core.example.test:8080" {
		t.Fatal(base, err)
	}
}

// --status-url is validated as --url is: an http(s) URL with a host and no credentials, query or fragment.
func TestStatusURLIsValidated(t *testing.T) {
	for _, bad := range []string{"core.example.test", "ftp://core.example.test", "http://", "http://u:p@core.example.test", "http://core.example.test?x=1", "http://core.example.test#f", "http://core.example.test?", "http://core.example.test#", "://x"} {
		if _, err := readyzBase("http://core.example.test", bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := readyzBase("http://core.example.test", "https://core-status.ns.svc:8443"); err != nil {
		t.Fatal(err)
	}
}

func ptr(b bool) *bool { return &b }

// CF-38: a change cleared but not granted keeps the wait polling; it exits 0 once the core says granted.
func TestClearedButNotGrantedKeepsPollingUntilGranted(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	f.setGranted(ptr(false))
	// The third wait between reads is when the agent's report arrives: the transition follows the polling, not a clock.
	n := 0
	code, msg, out := run(t, f, Options{GrantedPoll: time.Millisecond, Sleep: func(context.Context, time.Duration) {
		if n++; n == 3 {
			f.setGranted(ptr(true))
		}
	}})
	if code != ExitCleared || !strings.Contains(msg, "clearance cleared") || strings.Contains(msg, "WARNING") {
		t.Fatal(code, msg, out)
	}
	if len(f.calls) != 4 || !strings.Contains(out, "waiting for the agent's grant") {
		t.Fatalf("it kept polling while not granted: %v\n%s", f.calls, out)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/wait") {
			t.Errorf("a cleared change is read, not long-polled: %v", f.calls)
		}
	}
}

func TestClearedAndGrantedExitsAtOnce(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	f.setGranted(ptr(true))
	code, msg, _ := run(t, f, Options{})
	if code != ExitCleared || len(f.calls) != 1 {
		t.Fatal(code, msg, f.calls)
	}
}

// A core that predates the signal answers no `granted`: the wait does not wait for it.
func TestACoreWithoutGrantedIsNotWaitedOn(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "")
	code, msg, _ := run(t, f, Options{})
	if code != ExitCleared || len(f.calls) != 1 {
		t.Fatal(code, msg, f.calls)
	}
}

// The bound: never granted, the wait exits 0 with a warning (the admission policy is still the control).
func TestNeverGrantedExitsZeroWithAWarningAtTheBound(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	f.setGranted(ptr(false))
	start := time.Now()
	code, msg, _ := run(t, f, Options{GrantedTimeout: 200 * time.Millisecond, GrantedPoll: 20 * time.Millisecond})
	if code != ExitCleared || !strings.Contains(msg, "WARNING") || !strings.Contains(msg, "admission policy") {
		t.Fatal(code, msg)
	}
	if d := time.Since(start); d < 200*time.Millisecond || d > 5*time.Second {
		t.Errorf("waited %v", d)
	}
}

// Without an agent nothing reports a grant. The hook waits for its whole bound; the second Job, which finds the change cleared, must not
// wait for that long again. Where it saw the change held there was no hook, and it waits as the hook does.
func TestTheSecondJobDoesNotWaitForTheGrantAllOverAgain(t *testing.T) {
	for name, c := range map[string]struct {
		afterHook, held bool
		bound           time.Duration // --granted-timeout
		want            time.Duration
	}{
		"the hook":                                    {bound: 2 * time.Minute, want: 2 * time.Minute},
		"the second Job after the hook":               {afterHook: true, bound: 2 * time.Minute, want: 40 * time.Second},
		"the second Job, held first":                  {afterHook: true, held: true, bound: 2 * time.Minute, want: 2 * time.Minute},
		"the second Job, a shorter --granted-timeout": {afterHook: true, bound: 6 * time.Second, want: 6 * time.Second},
		"the second Job, not to wait for the grant":   {afterHook: true, bound: -1, want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake("cleared")
			if c.held {
				f = newFake("holding")
				time.AfterFunc(50*time.Millisecond, func() { f.set("cleared", "user:erin") })
			}
			f.setGranted(ptr(false))
			start := time.Unix(1000, 0)
			now := start
			code, msg, _ := run(t, f, Options{Timeout: time.Hour, AfterHook: c.afterHook, GrantedTimeout: c.bound,
				Now: func() time.Time { return now }, Sleep: func(_ context.Context, d time.Duration) { now = now.Add(d) }})
			if code != ExitCleared || strings.Contains(msg, "WARNING") != (c.want > 0) {
				t.Fatal(code, msg)
			}
			if got := now.Sub(start); got < c.want || got > c.want+2*time.Second {
				t.Errorf("waited %v for the grant, want %v", got, c.want)
			}
		})
	}
}

// In a sync without hooks the second Job can start just after the clear. The agent's next pass is then up to 30 s away (its default
// --grant-interval): it goes faster only after a pass in which the core told it that a change waits.
func TestTheSecondJobTakesAGrantOfTheAgentsNextPass(t *testing.T) {
	f := newFake("cleared")
	f.setGranted(ptr(false))
	now := time.Unix(1000, 0)
	code, msg, _ := run(t, f, Options{AfterHook: true, Now: func() time.Time { return now }, Sleep: func(_ context.Context, d time.Duration) {
		if now = now.Add(d); now.Unix() >= 1030 {
			f.setGranted(ptr(true))
		}
	}})
	if code != ExitCleared || strings.Contains(msg, "WARNING") {
		t.Fatal(code, msg)
	}
}

// A change that leaves cleared while waiting for the grant (revoked, expired) is not applied.
func TestAChangeThatLeavesClearedWhileAwaitingTheGrantExitsNonZero(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	f.setGranted(ptr(false))
	n := 0
	code, msg, out := run(t, f, Options{GrantedPoll: time.Millisecond, Sleep: func(context.Context, time.Duration) {
		if n++; n == 2 {
			f.set("expired", "")
		}
	}})
	if code != ExitFailed || !strings.Contains(msg, "expired") || !strings.Contains(out, "waiting for the agent's grant") {
		t.Fatal(code, msg, out)
	}
}

// The overall --timeout ending while only the grant is awaited is the grant's bound too: exit 0 with a warning, not 2.
func TestTheOverallTimeoutWhileAwaitingTheGrantExitsZeroWithAWarning(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	f.setGranted(ptr(false))
	now := time.Unix(1000, 0)
	code, msg, _ := run(t, f, Options{Timeout: 10 * time.Second, GrantedTimeout: time.Hour, GrantedPoll: time.Second,
		Now: func() time.Time { return now }, Sleep: func(_ context.Context, d time.Duration) { now = now.Add(d * 6) }})
	if code != ExitCleared || !strings.Contains(msg, "WARNING") {
		t.Fatal(code, msg)
	}
}

// The overall --timeout ends while the grant is awaited, and the change was revoked in the last poll interval: the wait
// reads it once more and does not let it through as cleared.
func TestARevocationJustBeforeTheOverallTimeoutIsNotLetThrough(t *testing.T) {
	f := newFake("cleared")
	f.set("cleared", "user:erin")
	f.setGranted(ptr(false))
	now := time.Unix(1000, 0)
	code, msg, _ := run(t, f, Options{Timeout: 10 * time.Second, GrantedTimeout: time.Hour, GrantedPoll: time.Second,
		Now: func() time.Time { return now }, Sleep: func(_ context.Context, d time.Duration) {
			now = now.Add(d * 6)
			if now.Sub(time.Unix(1000, 0)) >= 10*time.Second {
				f.set("revoked", "")
			}
		}})
	if code != ExitFailed || !strings.Contains(msg, "revoked") {
		t.Fatal(code, msg)
	}
}
