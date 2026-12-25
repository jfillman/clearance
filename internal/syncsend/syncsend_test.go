package syncsend_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncsend"
	"github.com/jfillman/clearance/pkg/syncverify"
)

func newSender(t testing.TB, c *chain, rc *receiver, mut func(*syncsend.Config)) *syncsend.Sender {
	t.Helper()
	cfg := syncsend.Config{URL: rc.srv.URL, Stream: stream, Binding: rc.binding, TokenFile: tokenFile(t, secret)}
	if mut != nil {
		mut(&cfg)
	}
	s, err := syncsend.New(cfg, syncsend.Options{Chain: c.st, Ledger: c.log(), Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// drain calls Step until the sender is idle or says done, and returns the last delay.
func drain(t testing.TB, s *syncsend.Sender) (time.Duration, bool) {
	t.Helper()
	d, done := s.Step(bg)
	return d, done
}

func wantHead(t testing.TB, rc *receiver, c *chain) {
	t.Helper()
	_, head, _ := rc.snapshot()
	if want := localHead(t, c.st); head != want {
		t.Fatalf("the receiver holds %+v, the chain %+v", head, want)
	}
}

// A backlog far past the batch limit drains in bounded batches, each ending below the signed checkpoint with a consistency
// proof that the receiver's own verifier accepts, and attested_count follows each batch end.
func TestBacklogPastTheBatchLimitDrainsWithConsistencyProofs(t *testing.T) {
	c := newChain(t, true)
	c.add(120, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxRecords = 25 })

	delay, done := drain(t, s)
	if done || delay != syncsend.DefaultInterval {
		t.Fatalf("delay %v, done %v", delay, done)
	}
	posts, head, attested := rc.snapshot()
	if head.Count != 120 || attested != 120 {
		t.Fatalf("head %+v attested %d", head, attested)
	}
	wantHead(t, rc, c)
	var ends []int64
	for i, p := range posts {
		if p.Status != 200 || !p.HadCP || p.CPSize != 120 {
			t.Fatalf("post %d: %+v", i, p)
		}
		if p.N-p.From > 25 {
			t.Fatalf("post %d holds %d records, the limit is 25", i, p.N-p.From)
		}
		if (p.N < 120) != (p.ProofLen > 0) {
			t.Fatalf("post %d ends at %d with %d proof hashes", i, p.N, p.ProofLen)
		}
		ends = append(ends, p.N)
	}
	if want := []int64{25, 50, 75, 100, 120}; len(ends) != len(want) {
		t.Fatalf("batch ends %v, want %v", ends, want)
	}
	st := s.Status()
	if st.State != syncsend.StateCurrent || st.Sent != 120 || st.Chain != 120 || st.LagRecords != 0 || st.Batches != 5 || st.Records != 120 || st.Attested != 120 || st.LastSuccess == "" {
		t.Fatalf("status %+v", st)
	}
}

// The chain grows past the latest checkpoint: the sender sends up to it, says it is waiting, and sends the rest once the
// ledger has signed a checkpoint over it.
func TestAStreamBoundByCheckpointWaitsForTheNextCheckpoint(t *testing.T) {
	c := newChain(t, true)
	rc := newReceiver(t, "checkpoint", c.vkey)
	s := newSender(t, c, rc, nil)
	if _, done := drain(t, s); done {
		t.Fatal("stopped on an empty chain")
	}
	if st := s.Status(); st.State != syncsend.StateCurrent || st.Chain != 0 {
		t.Fatalf("empty chain: %+v", st)
	}
	c.add(10, 0)
	// Records the ledger has not checkpointed: nothing can be bound yet.
	if _, done := drain(t, s); done {
		t.Fatal("stopped")
	}
	if posts, _, _ := rc.snapshot(); len(posts) != 0 {
		t.Fatalf("%d batches were sent with no checkpoint to bind them", len(posts))
	}
	if st := s.Status(); st.State != syncsend.StateWaitingCheckpoint || st.LagRecords != 10 {
		t.Fatalf("status %+v", st)
	}
	c.witnessed()
	if _, done := drain(t, s); done {
		t.Fatal("stopped")
	}
	wantHead(t, rc, c)
	c.add(5, 0)
	if _, done := drain(t, s); done {
		t.Fatal("stopped")
	}
	if st := s.Status(); st.State != syncsend.StateWaitingCheckpoint || st.Sent != 10 || st.LagRecords != 5 {
		t.Fatalf("after 5 more records: %+v", st)
	}
	c.witnessed()
	drain(t, s)
	wantHead(t, rc, c)
}

// A new sender (the core restarted) asks the receiver where it is and sends only what it lacks.
func TestResumeAfterRestartFromTheReceiversHead(t *testing.T) {
	c := newChain(t, true)
	c.add(60, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	drain(t, newSender(t, c, rc, nil))
	wantHead(t, rc, c)
	first, gets := len(rc.posts), rc.gets

	c.add(40, 0)
	c.witnessed()
	restarted := newSender(t, c, rc, nil)
	drain(t, restarted)
	wantHead(t, rc, c)
	if rc.gets != gets+1 {
		t.Fatalf("the restarted sender asked the receiver %d times", rc.gets-gets)
	}
	if got := rc.posts[first]; got.From != 60 || got.N != 100 || len(rc.posts) != first+1 {
		t.Fatalf("the restarted sender sent %+v (%d posts), want one batch from 60", got, len(rc.posts)-first)
	}
}

// With the receiver unable to answer, a persisted cursor is where the sender resumes; the receiver's answer wins when it
// can give one.
func TestResumeFromTheCursorWhenTheReceiverCannotBeAsked(t *testing.T) {
	c := newChain(t, true)
	c.add(60, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	cursor := filepath.Join(t.TempDir(), "cursor.json")
	withCursor := func(cfg *syncsend.Config) { cfg.CursorFile = cursor }
	drain(t, newSender(t, c, rc, withCursor))
	wantHead(t, rc, c)
	if raw, err := os.ReadFile(cursor); err != nil || !strings.Contains(string(raw), `"count":60`) {
		t.Fatalf("cursor %q, %v", raw, err)
	}

	c.add(20, 0)
	c.witnessed()
	rc.getStatus = http.StatusServiceUnavailable
	first := len(rc.posts)
	restarted := newSender(t, c, rc, withCursor)
	// A checkpoint stream does not send from a cursor: the receiver's head must be confirmed first.
	if d, done := drain(t, restarted); done || d <= 0 || len(rc.posts) != first {
		t.Fatalf("a checkpoint stream sent from a cursor: delay %v, %d batches", d, len(rc.posts)-first)
	}
	rc.getStatus = 0
	drain(t, restarted)
	wantHead(t, rc, c)
	if got := rc.posts[first]; got.From != 60 || len(rc.posts) != first+1 {
		t.Fatalf("resumed with %+v", got)
	}

	// No cursor and no answer: nothing is sent, and it is reported.
	c.add(5, 0)
	c.witnessed()
	n := len(rc.posts)
	rc.getStatus = http.StatusServiceUnavailable
	blind := newSender(t, c, rc, nil)
	if d, done := drain(t, blind); done || d <= 0 {
		t.Fatalf("delay %v done %v", d, done)
	}
	if len(rc.posts) != n || blind.Status().State != syncsend.StateBackoff || blind.Status().LastError == "" {
		t.Fatalf("a sender that does not know where the receiver is sent %d batches: %+v", len(rc.posts)-n, blind.Status())
	}
}

// 429 with Retry-After: the sender waits as told, stores nothing in between, and goes on.
func TestRetryAfterIsHonoured(t *testing.T) {
	c := newChain(t, true)
	c.add(30, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	rc.script = []func(http.ResponseWriter, *http.Request) bool{func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "7")
		rc.refuse(w, http.StatusTooManyRequests, "", "slow down", map[string]any{"retry_after": 7})
		return true
	}}
	s := newSender(t, c, rc, nil)
	d, done := drain(t, s)
	if done || d != 7*time.Second {
		t.Fatalf("delay %v, done %v", d, done)
	}
	if st := s.Status(); st.State != syncsend.StateBackoff || st.Throttled != 1 || st.Retries != 1 {
		t.Fatalf("status %+v", st)
	}
	if posts, head, _ := rc.snapshot(); len(posts) != 0 || head.Count != 0 {
		t.Fatalf("a 429 stored something: %+v %+v", posts, head)
	}
	d, done = drain(t, s)
	if done || d != syncsend.DefaultInterval {
		t.Fatalf("delay %v, done %v", d, done)
	}
	wantHead(t, rc, c)
	if st := s.Status(); st.State != syncsend.StateCurrent || st.LastError != "" {
		t.Fatalf("status %+v", st)
	}
}

// Without a Retry-After the wait is exponential from one second, capped.
func TestBackoffWithoutRetryAfterIsExponentialAndCapped(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 0)
	rc := newReceiver(t, "none")
	rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
		rc.refuse(w, http.StatusServiceUnavailable, "store-unavailable", "no", nil)
		return true
	}
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxBackoff = 5 * time.Second })
	var got []time.Duration
	for i := 0; i < 5; i++ {
		d, done := drain(t, s)
		if done {
			t.Fatal("stopped on a 503")
		}
		got = append(got, d)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("delays %v, want %v", got, want)
		}
	}
}

// 413 halves the batch and resends it; the receiver's own limit is then the sender's.
func TestA413HalvesTheBatch(t *testing.T) {
	c := newChain(t, true)
	c.add(60, 3000) // about 180 KiB in all
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	rc.maxBody = 70 << 10
	s := newSender(t, c, rc, nil)
	if d, done := drain(t, s); done || d != syncsend.DefaultInterval {
		t.Fatalf("delay %v done %v: %+v", d, done, s.Status())
	}
	wantHead(t, rc, c)
	st := s.Status()
	if st.Halvings < 1 || st.State != syncsend.StateCurrent {
		t.Fatalf("status %+v", st)
	}
	var refused int
	for _, p := range rc.posts {
		if p.Status == 413 {
			refused++
		} else if p.BodyBytes > 70<<10 {
			t.Fatalf("a batch of %d bytes was sent after the receiver said its limit", p.BodyBytes)
		}
	}
	if refused != int(st.Halvings) || refused == 0 {
		t.Fatalf("%d refused, %d halvings", refused, st.Halvings)
	}
}

// A 413 on one record cannot be mended by halving: the sender stops and says so.
func TestA413OnOneRecordStops(t *testing.T) {
	c := newChain(t, false)
	c.add(8, 100)
	rc := newReceiver(t, "none")
	rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
		rc.refuse(w, http.StatusRequestEntityTooLarge, "too-large", "no", nil)
		return true
	}
	s := newSender(t, c, rc, nil)
	if _, done := drain(t, s); !done {
		t.Fatal("the sender did not stop")
	}
	st := s.Status()
	if st.State != syncsend.StateStopped || st.StoppedCode != syncverify.CodeTooLarge || st.Halvings != 3 {
		t.Fatalf("status %+v", st)
	}
}

// A refusal code that a retry cannot mend stops the sender, which reports it and sends nothing more.
func TestARefusalStopsTheSender(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{{"fork", 409, syncverify.CodeFork}, {"bad proof", 409, syncverify.CodeBadProof}, {"unknown stream", 404, syncverify.CodeUnknownStream},
		{"forbidden", 403, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			c := newChain(t, true)
			c.add(30, 0)
			c.witnessed()
			rc := newReceiver(t, "checkpoint", c.vkey)
			rc.always = func(w http.ResponseWriter, _ *http.Request) bool {
				rc.refuse(w, tc.status, tc.code, "refused", nil)
				return true
			}
			s := newSender(t, c, rc, nil)
			if d, done := drain(t, s); !done || d != 0 {
				t.Fatalf("delay %v done %v", d, done)
			}
			st := s.Status()
			want := tc.code
			if want == "" {
				want = "refused-403"
			}
			if st.State != syncsend.StateStopped || st.StoppedCode != want || st.Refusals != 1 || !strings.Contains(st.LastError, want) {
				t.Fatalf("status %+v", st)
			}
		})
	}
	t.Run("a refusal of the stream read", func(t *testing.T) {
		c := newChain(t, false)
		c.add(3, 0)
		rc := newReceiver(t, "none")
		rc.getStatus = http.StatusNotFound
		s := newSender(t, c, rc, nil)
		if _, done := drain(t, s); !done || s.Status().State != syncsend.StateStopped {
			t.Fatalf("status %+v", s.Status())
		}
		if len(rc.posts) != 0 {
			t.Fatal("records were sent to a stream the receiver does not know")
		}
	})
}

// The receiver holds a head this chain does not have: the continuation of another chain is never sent.
func TestAHeadNotOnThisChainStopsTheSender(t *testing.T) {
	c, other := newChain(t, false), newChain(t, false)
	c.add(30, 0)
	other.add(30, 1) // the same length, other records
	rc := newReceiver(t, "none")
	rc.head = localHead(t, other.st)
	s := newSender(t, c, rc, nil)
	if _, done := drain(t, s); !done || s.Status().StoppedCode != syncverify.CodeFork {
		t.Fatalf("status %+v", s.Status())
	}
	if len(rc.posts) != 0 {
		t.Fatal("a batch was sent")
	}
	// A receiver that holds more than the chain does is the same.
	more := newReceiver(t, "none")
	more.head = syncverify.Head{Count: 31, Hash: rc.head.Hash}
	s2 := newSender(t, c, more, nil)
	if _, done := drain(t, s2); !done || s2.Status().StoppedCode != syncverify.CodeFork {
		t.Fatalf("status %+v", s2.Status())
	}
}

// A 409 gap: the receiver holds less than the sender thought, and the sender goes back to it.
func TestAGapRewinds(t *testing.T) {
	c := newChain(t, true)
	c.add(50, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	s := newSender(t, c, rc, nil)
	drain(t, s)
	wantHead(t, rc, c)

	// The receiver loses its tail (restored from an older copy).
	rc.mu.Lock()
	rc.hashes = rc.hashes[:20]
	rc.acc, _ = syncverify.NewAccumulator(syncverify.Frontier{})
	for _, h := range rc.hashes {
		_ = rc.acc.Add(h)
	}
	seq := int64(19)
	recs, _ := c.st.Records(bg, seq, 1)
	rc.head = syncverify.Head{Count: 20, Hash: recs[0]["hash"].(string)}
	rc.mu.Unlock()
	c.add(5, 0)
	c.witnessed()

	drain(t, s)
	wantHead(t, rc, c)
	var gap bool
	for _, p := range rc.posts {
		if p.Status == 409 {
			gap = true
		}
	}
	if !gap {
		t.Fatal("the receiver never answered gap")
	}
}

// The sender checks what it is about to send with the receiver's own verifier; a record that does not hash to its hash is
// never sent.
type tampered struct{ *chain }

func (c tampered) Head(ctx context.Context) (int64, string, error) { return c.st.Head(ctx) }
func (c tampered) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	recs, err := c.st.Records(ctx, from, limit)
	if err == nil && len(recs) > 3 && from == 0 {
		recs[3]["pad"] = "changed after sealing"
	}
	return recs, err
}

func TestARecordTheChainDoesNotHoldIsNeverSent(t *testing.T) {
	c := newChain(t, false)
	c.add(10, 0)
	rc := newReceiver(t, "none")
	s, err := syncsend.New(syncsend.Config{URL: rc.srv.URL, Stream: stream, Binding: "none", TokenFile: tokenFile(t, secret)},
		syncsend.Options{Chain: tampered{c}, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	if _, done := drain(t, s); !done {
		t.Fatalf("status %+v", s.Status())
	}
	st := s.Status()
	if st.State != syncsend.StateStopped || st.StoppedCode != syncverify.CodeChainBroken || len(rc.posts) != 0 {
		t.Fatalf("status %+v, %d posts", st, len(rc.posts))
	}
}

// A stream with no binding is sent its records, then the ledger's checkpoint alone.
func TestBindingNoneSendsRecordsThenTheCheckpoint(t *testing.T) {
	c := newChain(t, true)
	c.add(40, 0)
	c.witnessed()
	rc := newReceiver(t, "none", c.vkey)
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.MaxRecords = 30 })
	drain(t, s)
	wantHead(t, rc, c)
	posts, _, attested := rc.snapshot()
	if len(posts) != 2 || posts[0].HadCP || posts[1].HadCP {
		t.Fatalf("posts %+v", posts)
	}
	if rc.cpPosts != 1 || attested != 40 || len(rc.cpSizes) != 1 {
		t.Fatalf("checkpoints posted %d, attested %d", rc.cpPosts, attested)
	}
	drain(t, s)
	if rc.cpPosts != 1 {
		t.Fatalf("the same checkpoint was sent again (%d)", rc.cpPosts)
	}
}

// A token file that is not there: nothing is sent, and the failure is reported without the token or a path to it.
func TestAWrongTokenPathSendsNothing(t *testing.T) {
	c := newChain(t, false)
	c.add(5, 0)
	rc := newReceiver(t, "none")
	s := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.TokenFile = filepath.Join(t.TempDir(), "absent") })
	d, done := drain(t, s)
	if done || d != time.Second {
		t.Fatalf("delay %v done %v", d, done)
	}
	st := s.Status()
	if st.State != syncsend.StateBackoff || !strings.Contains(st.LastError, "token file") || st.Retries != 1 {
		t.Fatalf("status %+v", st)
	}
	if rc.arrivals != 0 {
		t.Fatalf("the receiver heard from a sender with no token: %d requests", rc.arrivals)
	}
	// A token the receiver does not accept is a 401: reported and retried (the token is read again), never a stop.
	path := tokenFile(t, "not-the-token")
	bad := newSender(t, c, rc, func(cfg *syncsend.Config) { cfg.TokenFile = path })
	if d, done := drain(t, bad); done || d <= 0 {
		t.Fatalf("delay %v done %v", d, done)
	}
	if st := bad.Status(); st.State != syncsend.StateBackoff || strings.Contains(st.LastError, "not-the-token") {
		t.Fatalf("status %+v", st)
	}
	if rc.arrivals != 1 {
		t.Fatalf("the rejected token made %d requests, want 1", rc.arrivals)
	}
	// The same sender sends once the token file holds the right token: it is read on every request.
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, done := drain(t, bad); done {
		t.Fatal("stopped")
	}
	wantHead(t, rc, c)
}

func TestNewRefusesWhatWouldBeUnsafeOrSilent(t *testing.T) {
	c := newChain(t, false)
	for name, cfg := range map[string]syncsend.Config{
		"http to a host":         {URL: "http://receiver.example.invalid", Stream: stream},
		"a URL with credentials": {URL: "https://u:p@receiver.example.invalid", Stream: stream},
		"no stream":              {URL: "https://receiver.example.invalid"},
		"a bad stream":           {URL: "https://receiver.example.invalid", Stream: "a b"},
		"a trailing query mark":  {URL: "https://receiver.example.invalid?", Stream: stream},
		"an empty fragment":      {URL: "https://receiver.example.invalid#", Stream: stream},
		"a bad binding":          {URL: "https://receiver.example.invalid", Stream: stream, Binding: "x"},
		"too many records":       {URL: "https://receiver.example.invalid", Stream: stream, Binding: "none", MaxRecords: 2001},
		"checkpoint, no ledger":  {URL: "https://receiver.example.invalid", Stream: stream},
	} {
		if _, err := syncsend.New(cfg, syncsend.Options{Chain: c.st}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := syncsend.New(syncsend.Config{URL: "https://receiver.example.invalid", Stream: stream, Binding: "none"}, syncsend.Options{Chain: c.st}); err != nil {
		t.Fatal(err)
	}
}

// Run stops when its context ends, and when the sender stops.
func TestRunReturns(t *testing.T) {
	c := newChain(t, false)
	c.add(3, 0)
	rc := newReceiver(t, "none")
	rc.getStatus = http.StatusNotFound
	s := newSender(t, c, rc, nil)
	done := make(chan struct{})
	go func() { s.Run(bg); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after a refusal")
	}
	ctx, cancel := context.WithCancel(bg)
	rc2 := newReceiver(t, "none")
	s2 := newSender(t, c, rc2, func(cfg *syncsend.Config) { cfg.Interval = time.Hour })
	done2 := make(chan struct{})
	go func() { s2.Run(ctx); close(done2) }()
	cancel()
	select {
	case <-done2:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return when its context ended")
	}
}

// halting is a chain on which a witness makes its finding while a batch is read, or never.
type halting struct {
	*chain
	at     int64 // the finding comes with the read of this record
	halted *atomic.Bool
}

func (c halting) Head(ctx context.Context) (int64, string, error) { return c.st.Head(ctx) }
func (c halting) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	if from >= c.at {
		c.halted.Store(true)
	}
	return c.st.Records(ctx, from, limit)
}

// A finding that comes while a backlog drains, after the batch was read and before it leaves: that batch is not sent, and the
// sender stops for good.
func TestAFindingStopsTheSenderBeforeTheNextRequest(t *testing.T) {
	c := newChain(t, true)
	c.add(30, 0)
	c.witnessed()
	rc := newReceiver(t, "checkpoint", c.vkey)
	var halted atomic.Bool
	s, err := syncsend.New(syncsend.Config{URL: rc.srv.URL, Stream: stream, Binding: rc.binding, TokenFile: tokenFile(t, secret), MaxRecords: 10},
		syncsend.Options{Chain: halting{c, 10, &halted}, Ledger: c.log(), Log: quiet(), Halted: halted.Load})
	if err != nil {
		t.Fatal(err)
	}
	if _, done := s.Step(bg); !done {
		t.Fatal("the sender goes on after the finding")
	}
	posts, head, _ := rc.snapshot()
	if len(posts) != 1 || head.Count != 10 {
		t.Fatalf("%d batches, the receiver holds %d records, want the first batch only", len(posts), head.Count)
	}
	gets := rc.gets
	if _, done := s.Step(bg); !done || rc.gets != gets {
		t.Fatal("a stopped sender asked the receiver again")
	}
	if st := s.Status(); st.State != syncsend.StateStopped || st.StoppedCode != syncsend.CodeChainSuspect {
		t.Fatalf("%+v", st)
	}
}
