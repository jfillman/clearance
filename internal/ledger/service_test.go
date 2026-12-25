package ledger_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// svcLogBuf is a log sink the service goroutines and the test may both touch.
type svcLogBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *svcLogBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *svcLogBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func svcLogger(b *svcLogBuf) *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

// svcFlaky is a chain and checkpoint store whose Head and PutLedgerCheckpoint can be made to fail.
type svcFlaky struct {
	*memory.Store
	headErr atomic.Pointer[error]
	putErr  atomic.Pointer[error]
	puts    atomic.Int64
}

func (f *svcFlaky) Head(ctx context.Context) (int64, string, error) {
	if e := f.headErr.Load(); e != nil {
		return 0, "", *e
	}
	return f.Store.Head(ctx)
}

func (f *svcFlaky) PutLedgerCheckpoint(ctx context.Context, cp store.LedgerCheckpoint) error {
	if e := f.putErr.Load(); e != nil {
		return *e
	}
	f.puts.Add(1)
	return f.Store.PutLedgerCheckpoint(ctx, cp)
}

func newSvcFlaky(t testing.TB) *svcFlaky {
	return &svcFlaky{Store: newChain(t)}
}

// svcWaitFor polls cond without stepping (something else drives the service), for at most 20s.
func svcWaitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A Step that finds a valid, growing log gets it cosigned and records each checkpoint, root and all, in the store; a
// restart on the same volume and store picks up from the last recorded one.
func TestSvcStepCosignsGrowingLogAndPersistsEachCheckpoint(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 3)
	s, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "3 witnessed", witnessedAll(s, st))
	cp, err := st.LedgerCheckpoint(bg)
	if err != nil || cp.Size != 3 || cp.Origin != origin || cp.Root == "" || len(cp.Note) == 0 {
		t.Fatalf("stored checkpoint %+v, %v", cp, err)
	}
	if got := lab.witness.Size(origin); got != 3 {
		t.Fatalf("the witness cosigned %d records, want 3", got)
	}
	if status := s.Status(bg); status.State != ledger.StateCurrent || status.Ledger != 3 || status.Holding {
		t.Fatalf("status after the first checkpoint: %+v", status)
	}

	appendN(t, st, "b", 4)
	run(t, s, "7 witnessed", witnessedAll(s, st))
	cp2, err := st.LedgerCheckpoint(bg)
	if err != nil || cp2.Size != 7 || cp2.Root == cp.Root {
		t.Fatalf("the grown checkpoint %+v (first %+v), %v", cp2, cp, err)
	}
	if got := lab.witness.Size(origin); got != 7 {
		t.Fatalf("the witness cosigned %d records, want 7", got)
	}

	// Restart: the new service starts from the recorded checkpoint, not from zero.
	closeSvc(t, s)
	s2, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s2)
	if w := s2.Status(bg).Witnessed; w != 7 {
		t.Fatalf("after a restart witnessed = %d, want 7", w)
	}
}

// A Step that cannot read the chain logs the failure once (not on every poll), says so in a stalled status, and recovers
// when the chain does. A Step whose checkpoint cannot be stored logs that, and leaves the witnessed count where it was.
func TestSvcStepReportsChainAndStoreFailuresAndRecovers(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newSvcFlaky(t)
	appendN(t, st.Store, "a", 2)
	var logs svcLogBuf
	var now atomic.Int64
	base := time.Now()
	clock := func() time.Time { return base.Add(time.Duration(now.Load())) }
	cfg := lab.config(logDir(t), logKey(k))
	cfg.StallAfter = 10 * time.Second
	s, err := ledger.Open(bg, cfg, st, st, clock, svcLogger(&logs))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)

	boomHead, boomPut := errors.New("head boom"), errors.New("put boom")
	st.headErr.Store(&boomHead)
	st.putErr.Store(&boomPut)
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(logs.String(), "recording a checkpoint failed") {
		if time.Now().After(deadline) {
			t.Fatalf("no checkpoint failure was logged:\n%s", logs.String())
		}
		s.Step(bg)
		time.Sleep(60 * time.Millisecond)
	}
	for i := 0; i < 3; i++ {
		s.Step(bg)
	}
	if n := strings.Count(logs.String(), "adding records failed"); n != 1 {
		t.Fatalf("the same chain failure was logged %d times, want once:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "head boom") || !strings.Contains(logs.String(), "put boom") {
		t.Fatalf("the causes are not in the log:\n%s", logs.String())
	}
	if w := s.Status(bg).Witnessed; w != 0 || st.puts.Load() != 0 {
		t.Fatalf("witnessed %d with %d stored; a checkpoint that could not be stored must not count", w, st.puts.Load())
	}
	now.Store(int64(time.Minute))
	status := s.Status(bg)
	if status.State != ledger.StateStalled || !strings.Contains(status.Detail, "head boom") || !strings.Contains(status.Detail, "put boom") || !status.Holding {
		t.Fatalf("status %+v, want stalled naming the chain and checkpoint errors and holding", status)
	}

	// A different failure text is a new event and is logged again.
	other := errors.New("other boom")
	st.headErr.Store(&other)
	s.Step(bg)
	if !strings.Contains(logs.String(), "other boom") {
		t.Fatalf("a changed failure was not logged:\n%s", logs.String())
	}

	// Recovery: both back, the next Steps witness the log and the stall clears.
	st.headErr.Store(nil)
	st.putErr.Store(nil)
	run(t, s, "recovery", witnessedAll(s, st.Store))
	if status := s.Status(bg); status.State == ledger.StateStalled || strings.Contains(status.Detail, "boom") {
		t.Fatalf("still stalled after recovery: %+v", status)
	}
	if _, err := st.LedgerCheckpoint(bg); err != nil {
		t.Fatalf("no checkpoint stored after recovery: %v", err)
	}
}

// A Step against a context that has ended is not an error to report: it logs nothing and changes nothing.
func TestSvcStepWithEndedContextIsQuiet(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newSvcFlaky(t)
	appendN(t, st.Store, "a", 2)
	var logs svcLogBuf
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), st, st, nil, svcLogger(&logs))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	boom := errors.New("ctx boom")
	st.headErr.Store(&boom)
	s.Step(ctx)
	if strings.Contains(logs.String(), "failed") {
		t.Fatalf("a cancelled Step logged a failure:\n%s", logs.String())
	}
}

// Run steps on its own, witnesses what the chain gains while it runs, and when its context ends it returns and closes the log.
func TestSvcRunWitnessesGrowthAndStopsOnCancel(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 2)
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	}()
	svcWaitFor(t, "2 witnessed by Run", witnessedAll(s, st))
	appendN(t, st, "b", 3)
	svcWaitFor(t, "5 witnessed by Run", witnessedAll(s, st))
	if cp, err := st.LedgerCheckpoint(bg); err != nil || cp.Size != 5 {
		t.Fatalf("stored %+v, %v", cp, err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	// Run closed the log itself; closing again is harmless.
	if err := s.Close(bg); err != nil {
		t.Fatalf("a second Close after Run closed the log: %v", err)
	}
}

// Run with a context that is already over still takes its one Step (the chain's records are added) and returns at once.
func TestSvcRunWithEndedContextReturnsPromptly(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 2)
	cfg := lab.config(logDir(t), logKey(k))
	cfg.PollEvery = time.Hour // a Run that waited for the ticker would hang the test
	s, err := ledger.Open(bg, cfg, st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return for an ended context")
	}
}

// svcWitness is a witness that answers however the test says, to see what the service does with a witness that is down,
// refuses, or talks nonsense.
type svcWitness struct {
	srv    *httptest.Server
	policy []byte
	hits   atomic.Int64
}

func newSvcWitness(t testing.TB, handler func(w http.ResponseWriter, r *http.Request)) *svcWitness {
	t.Helper()
	wk := newKey(t, "svc-witness")
	sw := &svcWitness{}
	sw.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw.hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(sw.srv.Close)
	sw.policy = []byte(fmt.Sprintf("witness w %s %s\nquorum w\n", wk.cosig, sw.srv.URL))
	return sw
}

// A witness that is down, refuses with a reason, or answers nonsense never gets a checkpoint counted as witnessed, and the
// status says which of the three it is.
func TestSvcWitnessAnswersAreTurnedIntoStatus(t *testing.T) {
	for _, tc := range []struct {
		name       string
		handler    func(http.ResponseWriter, *http.Request)
		wantState  string // the ledger's state, "" to leave it unchecked
		wantWitnes string // the witness's state, "" for none recorded
		wantDetail string
	}{
		{"5xx", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", 503) },
			ledger.StateWitnessUnavailable, "unavailable", "HTTP 503"},
		{"429", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "slow down", 429) },
			ledger.StateWitnessUnavailable, "unavailable", "HTTP 429"},
		{"408", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "slow", 408) },
			ledger.StateWitnessUnavailable, "unavailable", "HTTP 408"},
		{"bad proof 422", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 422) },
			ledger.StateWitnessRejected, "rejected", "consistency proof does not verify"},
		{"unknown key 403", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 403) },
			ledger.StateWitnessRejected, "rejected", "no log signature verifies"},
		{"unknown log 404", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 404) },
			ledger.StateWitnessRejected, "rejected", "does not know this log"},
		{"older checkpoint 400", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 400) },
			ledger.StateWitnessRejected, "rejected", "older than the witness"},
		{"different tree 409", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 409) },
			ledger.StateWitnessRejected, "rejected", "not the one the witness cosigned"},
		{"other refusal 418", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 418) },
			ledger.StateWitnessRejected, "rejected", "HTTP 418: refused"},
		{"witness holds a bigger tree", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/x.tlog.size")
			w.WriteHeader(409)
			_, _ = w.Write([]byte("999\n"))
		}, ledger.StateWitnessRejected, "rejected", "cosigned a tree of 999 records"},
		{"nonsense with 200", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("\x00\xffnot a cosignature")) },
			"", "ok", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKey(t, origin)
			sw := newSvcWitness(t, tc.handler)
			st := newSvcFlaky(t)
			appendN(t, st.Store, "a", 3)
			cfg := ledger.Config{Log: ledger.LogConfig{Dir: logDir(t), Key: logKey(k), Policy: sw.policy,
				CheckpointInterval: 200 * time.Millisecond, WitnessTimeout: 2 * time.Second, BatchAge: 20 * time.Millisecond},
				Tier3Wait: true, StallAfter: time.Hour, PollEvery: 50 * time.Millisecond}
			s, err := ledger.Open(bg, cfg, st, st, nil, quiet())
			if err != nil {
				t.Fatal(err)
			}
			defer closeSvc(t, s)
			run(t, s, "the witness to be asked", func() bool { return len(s.Status(bg).Witnesses) > 0 })
			status := s.Status(bg)
			w := status.Witnesses[0]
			if w.State != tc.wantWitnes || !strings.Contains(w.Detail, tc.wantDetail) || !strings.HasPrefix(w.URL, sw.srv.URL) {
				t.Fatalf("witness status %+v, want state %q detail %q", w, tc.wantWitnes, tc.wantDetail)
			}
			if tc.wantState != "" {
				if status.State != tc.wantState || !status.Holding {
					t.Fatalf("ledger status %+v, want %s and holding", status, tc.wantState)
				}
				if tc.wantState == ledger.StateWitnessRejected && !strings.Contains(status.Detail, w.Detail) {
					t.Fatalf("the ledger's detail %q does not carry the witness's %q", status.Detail, w.Detail)
				}
			}
			// Whatever it said, nothing was cosigned: nothing is witnessed or stored.
			for i := 0; i < 5; i++ {
				s.Step(bg)
				time.Sleep(60 * time.Millisecond)
			}
			if w := s.Status(bg).Witnessed; w != 0 || st.puts.Load() != 0 {
				t.Fatalf("witnessed %d, stored %d: a refused or unintelligible answer must not count", w, st.puts.Load())
			}
			if _, err := st.LedgerCheckpoint(bg); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a checkpoint was stored: %v", err)
			}
		})
	}
}

// A witness that already cosigned a bigger tree refuses a log that has fewer records, and a log with the same number of
// different records (a fork); neither is ever counted as witnessed, and the witness keeps its larger, older tree.
func TestSvcWitnessRefusesRollbackAndFork(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 5)
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "5 witnessed", witnessedAll(s, st))
	closeSvc(t, s)

	for name, tc := range map[string]struct {
		tag string
		n   int
	}{"rollback": {"a", 3}, "fork": {"forked", 5}} {
		t.Run(name, func(t *testing.T) {
			evil := newChain(t)
			appendN(t, evil, tc.tag, tc.n)
			es, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), evil, evil, nil, quiet())
			if err != nil {
				t.Fatal(err)
			}
			defer closeSvc(t, es)
			// The witness must actually be asked and refuse: wait for the recorded rejection, bounded by run.
			run(t, es, "the witness to refuse the "+name, func() bool {
				ws := es.Status(bg).Witnesses
				return len(ws) > 0 && ws[0].State == "rejected"
			})
			if w := es.Status(bg).Witnessed; w != 0 {
				t.Fatalf("a %s was witnessed (%d)", name, w)
			}
			if _, err := evil.LedgerCheckpoint(bg); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a %s checkpoint was stored: %v", name, err)
			}
			if got := lab.witness.Size(origin); got != 5 {
				t.Fatalf("the witness holds %d after a %s, want its 5", got, name)
			}
		})
	}
}

// Open refuses a store whose last witnessed checkpoint is larger than the chain (the chain was cut back).
func TestSvcOpenRefusesAChainShorterThanItsWitnessedCheckpoint(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 2)
	held := &fixedLedger{cp: store.LedgerCheckpoint{Origin: origin, Size: 9, Root: strings.Repeat("00", 32)}}
	if _, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), st, held, nil, quiet()); !errors.Is(err, ledger.ErrChainBehind) {
		t.Fatalf("got %v, want ErrChainBehind", err)
	}
}

// svcEnv is a getenv over a map.
func svcEnv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// FromEnv: the ledger is off with nothing set, a setting without its volume is an error that names it, and a required
// or malformed setting is refused with a message naming the variable.
func TestSvcFromEnv(t *testing.T) {
	dir := t.TempDir()
	skey, _, _, err := ledger.GenerateKey("env-log")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "log.key")
	if err := ledger.WriteKeyFile(keyFile, skey); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy")
	if err := os.WriteFile(policy, []byte("quorum none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vol := filepath.Join(dir, "vol")
	file := func(extra map[string]string) map[string]string {
		m := map[string]string{"CLEARANCE_LEDGER_DIR": vol, "CLEARANCE_LEDGER_KEY_FILE": keyFile, "CLEARANCE_LEDGER_WITNESS_POLICY_FILE": policy}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	minted := func(extra map[string]string) map[string]string {
		m := map[string]string{"CLEARANCE_LEDGER_DIR": vol, "CLEARANCE_LEDGER_WITNESS_POLICY_FILE": policy,
			"CLEARANCE_LEDGER_KEY_SOURCE": "minted", "CLEARANCE_LEDGER_KEY_SECRET_PREFIX": "led-key"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	t.Run("off", func(t *testing.T) {
		cfg, err := ledger.FromEnv(svcEnv(nil))
		if cfg != nil || err != nil {
			t.Fatalf("%+v %v", cfg, err)
		}
	})
	t.Run("file source defaults", func(t *testing.T) {
		cfg, err := ledger.FromEnv(svcEnv(file(nil)))
		if err != nil || cfg == nil {
			t.Fatal(err)
		}
		if cfg.Log.Dir != vol || cfg.Log.Key.Signer == nil || cfg.Log.Key.Origin() != "env-log" || string(cfg.Log.Policy) != "quorum none\n" ||
			!cfg.Tier3Wait || cfg.Minted != nil || cfg.Log.CheckpointInterval != 0 || cfg.StallAfter != 0 || cfg.RequireWitnessAtStart {
			t.Fatalf("%+v", cfg)
		}
	})
	t.Run("file source with the knobs", func(t *testing.T) {
		cfg, err := ledger.FromEnv(svcEnv(file(map[string]string{"CLEARANCE_LEDGER_CHECKPOINT_INTERVAL": "30s",
			"CLEARANCE_LEDGER_STALL_AFTER": "5m", "CLEARANCE_LEDGER_TIER3_WAIT": "FALSE", "CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START": "true"})))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Log.CheckpointInterval != 30*time.Second || cfg.StallAfter != 5*time.Minute || cfg.Tier3Wait || !cfg.RequireWitnessAtStart {
			t.Fatalf("%+v", cfg)
		}
	})
	t.Run("minted defaults", func(t *testing.T) {
		cfg, err := ledger.FromEnv(svcEnv(minted(nil)))
		if err != nil || cfg == nil || cfg.Minted == nil {
			t.Fatalf("%+v %v", cfg, err)
		}
		m := cfg.Minted
		if m.Origin != ledger.DefaultOrigin || m.Store != ledger.StoreSecret || m.SecretPrefix != "led-key" ||
			m.RotationLead != ledger.DefaultRotationLead || m.MaxAge != 0 || m.Generations != 0 || cfg.Log.Key.Signer != nil {
			t.Fatalf("%+v", m)
		}
	})
	t.Run("minted with the knobs", func(t *testing.T) {
		cfg, err := ledger.FromEnv(svcEnv(minted(map[string]string{"CLEARANCE_LEDGER_ORIGIN": "my-log", "CLEARANCE_LEDGER_KEY_ROTATION_LEAD": "1h",
			"CLEARANCE_LEDGER_KEY_GENERATIONS": "12", "CLEARANCE_LEDGER_KEY_MAX_AGE": "720h", "CLEARANCE_LEDGER_KEY_STORE": "secret"})))
		if err != nil {
			t.Fatal(err)
		}
		m := cfg.Minted
		if m.Origin != "my-log" || m.RotationLead != time.Hour || m.Generations != 12 || m.MaxAge != 720*time.Hour {
			t.Fatalf("%+v", m)
		}
	})

	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"setting without volume", map[string]string{"CLEARANCE_LEDGER_ORIGIN": "x"}, "CLEARANCE_LEDGER_ORIGIN is set but CLEARANCE_LEDGER_DIR is not"},
		{"stall without volume", map[string]string{"CLEARANCE_LEDGER_STALL_AFTER": "5m"}, "CLEARANCE_LEDGER_STALL_AFTER is set but CLEARANCE_LEDGER_DIR is not"},
		{"wait for the witnesses without volume", map[string]string{"CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START": "true"}, "CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START is set but CLEARANCE_LEDGER_DIR is not"},
		{"no policy", map[string]string{"CLEARANCE_LEDGER_DIR": vol, "CLEARANCE_LEDGER_KEY_FILE": keyFile}, "needs CLEARANCE_LEDGER_WITNESS_POLICY_FILE"},
		{"no key file", map[string]string{"CLEARANCE_LEDGER_DIR": vol, "CLEARANCE_LEDGER_WITNESS_POLICY_FILE": policy}, "needs CLEARANCE_LEDGER_KEY_FILE"},
		{"missing key file", file(map[string]string{"CLEARANCE_LEDGER_KEY_FILE": filepath.Join(dir, "nope")}), "reading the log key"},
		{"garbage key file", file(map[string]string{"CLEARANCE_LEDGER_KEY_FILE": policy}), "not an Ed25519 signed-note secret key"},
		{"missing retired file", file(map[string]string{"CLEARANCE_LEDGER_RETIRED_KEYS_FILE": filepath.Join(dir, "nope")}), "retired log keys"},
		{"missing policy file", file(map[string]string{"CLEARANCE_LEDGER_WITNESS_POLICY_FILE": filepath.Join(dir, "nope")}), "CLEARANCE_LEDGER_WITNESS_POLICY_FILE:"},
		{"unknown source", file(map[string]string{"CLEARANCE_LEDGER_KEY_SOURCE": "vault"}), `CLEARANCE_LEDGER_KEY_SOURCE: "vault"`},
		{"minted setting on file source", file(map[string]string{"CLEARANCE_LEDGER_ORIGIN": "x"}), "CLEARANCE_LEDGER_ORIGIN is set but CLEARANCE_LEDGER_KEY_SOURCE is not minted"},
		{"key file on minted source", minted(map[string]string{"CLEARANCE_LEDGER_KEY_FILE": keyFile}), "CLEARANCE_LEDGER_KEY_FILE is set with CLEARANCE_LEDGER_KEY_SOURCE=minted"},
		{"minted needs prefix", minted(map[string]string{"CLEARANCE_LEDGER_KEY_SECRET_PREFIX": ""}), "needs CLEARANCE_LEDGER_KEY_SECRET_PREFIX"},
		{"minted unknown store", minted(map[string]string{"CLEARANCE_LEDGER_KEY_STORE": "vault"}), "CLEARANCE_LEDGER_KEY_STORE"},
		{"origin with space", minted(map[string]string{"CLEARANCE_LEDGER_ORIGIN": "a b"}), "CLEARANCE_LEDGER_ORIGIN is a log name"},
		{"origin with plus", minted(map[string]string{"CLEARANCE_LEDGER_ORIGIN": "a+b"}), "CLEARANCE_LEDGER_ORIGIN is a log name"},
		{"origin too long", minted(map[string]string{"CLEARANCE_LEDGER_ORIGIN": strings.Repeat("a", 200)}), "CLEARANCE_LEDGER_ORIGIN is a log name"},
		{"lead not a duration", minted(map[string]string{"CLEARANCE_LEDGER_KEY_ROTATION_LEAD": "soon"}), "CLEARANCE_LEDGER_KEY_ROTATION_LEAD"},
		{"lead too short", minted(map[string]string{"CLEARANCE_LEDGER_KEY_ROTATION_LEAD": "100ms"}), "CLEARANCE_LEDGER_KEY_ROTATION_LEAD"},
		{"lead too long", minted(map[string]string{"CLEARANCE_LEDGER_KEY_ROTATION_LEAD": "169h"}), "CLEARANCE_LEDGER_KEY_ROTATION_LEAD"},
		{"generations zero", minted(map[string]string{"CLEARANCE_LEDGER_KEY_GENERATIONS": "0"}), "CLEARANCE_LEDGER_KEY_GENERATIONS"},
		{"generations word", minted(map[string]string{"CLEARANCE_LEDGER_KEY_GENERATIONS": "many"}), "CLEARANCE_LEDGER_KEY_GENERATIONS"},
		{"generations huge", minted(map[string]string{"CLEARANCE_LEDGER_KEY_GENERATIONS": "1000000"}), "CLEARANCE_LEDGER_KEY_GENERATIONS"},
		{"max age short", minted(map[string]string{"CLEARANCE_LEDGER_KEY_MAX_AGE": "1h"}), "CLEARANCE_LEDGER_KEY_MAX_AGE"},
		{"max age long", minted(map[string]string{"CLEARANCE_LEDGER_KEY_MAX_AGE": "9000h"}), "CLEARANCE_LEDGER_KEY_MAX_AGE"},
		{"max age word", minted(map[string]string{"CLEARANCE_LEDGER_KEY_MAX_AGE": "old"}), "CLEARANCE_LEDGER_KEY_MAX_AGE"},
		{"interval short", file(map[string]string{"CLEARANCE_LEDGER_CHECKPOINT_INTERVAL": "10ms"}), "CLEARANCE_LEDGER_CHECKPOINT_INTERVAL"},
		{"interval long", file(map[string]string{"CLEARANCE_LEDGER_CHECKPOINT_INTERVAL": "2h"}), "CLEARANCE_LEDGER_CHECKPOINT_INTERVAL"},
		{"interval word", file(map[string]string{"CLEARANCE_LEDGER_CHECKPOINT_INTERVAL": "often"}), "CLEARANCE_LEDGER_CHECKPOINT_INTERVAL"},
		{"stall short", file(map[string]string{"CLEARANCE_LEDGER_STALL_AFTER": "10ms"}), "CLEARANCE_LEDGER_STALL_AFTER"},
		{"stall word", file(map[string]string{"CLEARANCE_LEDGER_STALL_AFTER": "never"}), "CLEARANCE_LEDGER_STALL_AFTER"},
		{"tier3 maybe", file(map[string]string{"CLEARANCE_LEDGER_TIER3_WAIT": "maybe"}), "CLEARANCE_LEDGER_TIER3_WAIT is true or false"},
		{"wait for the witnesses maybe", file(map[string]string{"CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START": "maybe"}), "CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START is true or false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ledger.FromEnv(svcEnv(tc.env))
			if err == nil || cfg != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("cfg %+v err %v, want an error containing %q", cfg, err, tc.want)
			}
			if strings.Contains(err.Error(), "PRIVATE+KEY") {
				t.Fatal("the error carries key material")
			}
		})
	}
}

// NewSecretStore needs the pod's namespace file. Outside a cluster it is absent and the error says what is missing.
func TestSvcNewSecretStoreWithoutAPodNamespace(t *testing.T) {
	const ns = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	if _, err := os.Stat(ns); err == nil {
		t.Skip("running inside a pod: the namespace file exists")
	}
	s, err := ledger.NewSecretStore("rel-key")
	if err == nil || s != nil || !strings.Contains(err.Error(), "namespace") {
		t.Fatalf("%v %v", s, err)
	}
}

// After a restart with records waiting since a checkpoint stored 48 hours ago, the ledger reports a 48-hour wait, not
// one counted from the restart.
func TestSvcStallAgeSurvivesARestart(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 3)
	now := time.Now()
	then := func() time.Time { return now.Add(-48 * time.Hour) }
	s, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, then, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "3 witnessed", witnessedAll(s, st))
	closeSvc(t, s)
	appendN(t, st, "b", 2) // these wait, and no checkpoint follows

	s2, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, func() time.Time { return now }, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s2)
	status := s2.Status(bg)
	if status.State != ledger.StateStalled || !strings.Contains(status.Detail, "2 records have waited 48h0m0s") {
		t.Fatalf("status after the restart %+v, want stalled for 48h", status)
	}

	// Without records waiting, a restart starts no clock.
	lab2, dir2 := newLab(t, k), logDir(t)
	st2 := newChain(t)
	appendN(t, st2, "a", 2)
	s3, err := ledger.Open(bg, lab2.config(dir2, logKey(k)), st2, st2, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s3, "2 witnessed", witnessedAll(s3, st2))
	closeSvc(t, s3)
	s4, err := ledger.Open(bg, lab2.config(dir2, logKey(k)), st2, st2, func() time.Time { return now.Add(48 * time.Hour) }, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s4)
	if status := s4.Status(bg); status.State != ledger.StateCurrent {
		t.Fatalf("a restart with nothing waiting: %+v", status)
	}
}

// svcMarking is a checkpoint store that marks records in batches the way Postgres does, counting the calls.
type svcMarking struct {
	*memory.Store
	mu     sync.Mutex
	marked int64
	calls  int
	fail   error
}

func (m *svcMarking) MarkCheckpointed(_ context.Context, below int64, batch int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.fail != nil {
		return 0, m.fail
	}
	n := max(0, min(int64(batch), below-m.marked))
	m.marked += n
	return int(n), nil
}

func (m *svcMarking) state() (marked int64, calls int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.marked, m.calls
}

// The records under a stored checkpoint are marked over several rounds, at most the budget of batches each, while the
// checkpoint counts as witnessed from the moment it is stored; a marking failure is logged once and retried.
func TestSvcMarksABacklogInBatchesOverSeveralRounds(t *testing.T) {
	defer ledger.SetMarkPace(1, 2)()
	k := newKey(t, origin)
	lab := newLab(t, k)
	chain := newChain(t)
	appendN(t, chain, "a", 7)
	st := &svcMarking{Store: chain, fail: errors.New("mark boom")}
	var logs svcLogBuf
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), chain, st, nil, svcLogger(&logs))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)
	run(t, s, "7 witnessed", witnessedAll(s, chain))
	if status := s.Status(bg); status.State != ledger.StateCurrent || status.Holding {
		t.Fatalf("a stored checkpoint whose records are not marked yet: %+v", status)
	}
	for i := 0; i < 3; i++ {
		s.Step(bg)
	}
	if n := strings.Count(logs.String(), "marking records checkpointed failed"); n != 1 {
		t.Fatalf("the marking failure was logged %d times, want once:\n%s", n, logs.String())
	}

	st.mu.Lock()
	st.fail, st.calls = nil, 0
	st.mu.Unlock()
	rounds := 0
	for {
		_, before := st.state()
		s.Step(bg)
		rounds++
		marked, after := st.state()
		if after-before > 2 {
			t.Fatalf("round %d made %d marking calls, the budget is 2", rounds, after-before)
		}
		if marked == 7 {
			break
		}
		if rounds > 10 {
			t.Fatalf("the backlog does not drain: %d marked", marked)
		}
	}
	if rounds != 4 { // 7 records, 1 a batch, 2 batches a round
		t.Fatalf("drained in %d rounds, want 4", rounds)
	}
	_, before := st.state()
	s.Step(bg)
	s.Step(bg)
	if _, after := st.state(); after != before {
		t.Fatalf("a drained ledger made %d more marking calls", after-before)
	}
}
