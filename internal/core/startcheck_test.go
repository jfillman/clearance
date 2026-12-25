package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/syncsend"
	"github.com/jfillman/clearance/internal/token"
)

const startLogName = "core-start-ledger"

// startWitness is a real witness behind a switch, which keeps every request it gets.
type startWitness struct {
	name string
	cos  string // its cosignature verifier key
	sk   string
	srv  *httptest.Server
	down atomic.Bool

	mu    sync.Mutex
	w     *ledger.Witness
	got   []string
	above uint64        // hold's
	freed chan struct{} // hold's (nil: nothing is held)
}

func (s *startWitness) set(w *ledger.Witness) { s.mu.Lock(); s.w = w; s.mu.Unlock() }
func (s *startWitness) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}
func (s *startWitness) forget() { s.mu.Lock(); s.got = nil; s.mu.Unlock() }

// hold keeps every checkpoint of more than above records unanswered until the returned function is called. The question at a
// start, a stored checkpoint, passes.
func (s *startWitness) hold(above uint64) (free func()) {
	c := make(chan struct{})
	s.mu.Lock()
	s.above, s.freed = above, c
	s.mu.Unlock()
	return sync.OnceFunc(func() { close(c) })
}

// waits says whether hold keeps this request, and until when.
func (s *startWitness) waits(body string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, signed, _ := strings.Cut(body, "\n\n") // the old size and the proof, then the checkpoint: origin, size, root
	lines := strings.SplitN(signed, "\n", 3)
	if s.freed == nil || len(lines) < 3 {
		return nil
	}
	if n, err := strconv.ParseUint(lines[1], 10, 64); err != nil || n <= s.above {
		return nil
	}
	return s.freed
}
func (s *startWitness) size() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Size(startLogName)
}

// startRig is a log key, its witnesses and a database a core has written a witnessed chain to.
type startRig struct {
	t      *testing.T
	skey   string
	logKey note.Verifier
	ws     []*startWitness
	dsn    string
}

func (r *startRig) fresh(w *startWitness) *ledger.Witness {
	r.t.Helper()
	ws, err := f_note.NewSignerForCosignatureV1(w.sk)
	if err != nil {
		r.t.Fatal(err)
	}
	out, err := ledger.NewWitness(ws, []note.Verifier{r.logKey}, "")
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}

func newStartRig(t *testing.T, witnesses ...string) *startRig {
	t.Helper()
	dsn := earlyDSN(t)
	skey, vkey, _, err := ledger.GenerateKey(startLogName)
	if err != nil {
		t.Fatal(err)
	}
	v, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	r := &startRig{t: t, skey: skey, logKey: v, dsn: dsn}
	for _, name := range witnesses {
		sk, _, cos, err := ledger.GenerateKey(name)
		if err != nil {
			t.Fatal(err)
		}
		w := &startWitness{name: name, cos: cos, sk: sk}
		w.w = r.fresh(w)
		w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, q *http.Request) {
			if w.down.Load() {
				http.Error(rw, "down", http.StatusServiceUnavailable)
				return
			}
			body, _ := io.ReadAll(q.Body)
			w.mu.Lock()
			w.got = append(w.got, string(body))
			in := w.w
			w.mu.Unlock()
			if freed := w.waits(string(body)); freed != nil {
				select {
				case <-freed:
				case <-q.Context().Done():
					return
				}
			}
			q.Body = io.NopCloser(strings.NewReader(string(body)))
			in.ServeHTTP(rw, q)
		}))
		t.Cleanup(w.srv.Close)
		r.ws = append(r.ws, w)
	}
	return r
}

// startOpt is how one start differs from the default.
type startOpt struct {
	require bool
	minted  *ledger.MemoryKeyStore
	signer  *token.KeySigner
	dir     string // the ledger volume ("": an empty one)
	dirFile string
	logs    io.Writer
	off     bool
	sync    *syncsend.Config
	stall   time.Duration // the ledger's StallAfter (0: longer than any test, so a slow machine writes no ledger.state record)
}

func (r *startRig) config(dsn string, o startOpt) Config {
	r.t.Helper()
	dir := r.t.TempDir()
	keyFile := filepath.Join(dir, "log.key")
	if err := ledger.WriteKeyFile(keyFile, r.skey); err != nil {
		r.t.Fatal(err)
	}
	var policy strings.Builder
	var names []string
	for _, w := range r.ws {
		fmt.Fprintf(&policy, "witness %s %s %s\n", w.name, w.cos, w.srv.URL)
		names = append(names, w.name)
	}
	fmt.Fprintf(&policy, "group g 1 %s\nquorum g\n", strings.Join(names, " "))
	pf := filepath.Join(dir, "policy")
	if err := os.WriteFile(pf, []byte(policy.String()), 0o600); err != nil {
		r.t.Fatal(err)
	}
	vol := o.dir
	if vol == "" {
		vol = filepath.Join(dir, "ledger")
	}
	e := map[string]string{"CLEARANCE_LEDGER_DIR": vol, "CLEARANCE_LEDGER_KEY_FILE": keyFile, "CLEARANCE_LEDGER_WITNESS_POLICY_FILE": pf}
	if o.minted != nil {
		delete(e, "CLEARANCE_LEDGER_KEY_FILE")
		e["CLEARANCE_LEDGER_KEY_SOURCE"], e["CLEARANCE_LEDGER_KEY_SECRET_PREFIX"], e["CLEARANCE_LEDGER_ORIGIN"] = "minted", "rel-ledger-key", startLogName
	}
	if o.require {
		e["CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START"] = "true"
	}
	cfg := Config{DSN: dsn, Listen: "127.0.0.1:0", Auth: DevAuthenticator(), Version: "test", ExpireEvery: 100 * time.Millisecond, MaxClockSkew: -1,
		DirectoryFile: o.dirFile, Providers: []server.Provider{{Name: "gw", Version: "1", Principals: []string{"site/gw"}}}}
	cfg.SyncSend = o.sync
	if o.signer != nil {
		cfg.Signer = o.signer
	}
	if o.minted != nil {
		cfg.LedgerKeys = o.minted
	}
	if o.off {
		return cfg
	}
	lcfg, err := ledger.FromEnv(env(e))
	if err != nil {
		r.t.Fatal(err)
	}
	lcfg.Log.CheckpointInterval, lcfg.Log.WitnessTimeout, lcfg.Log.BatchAge, lcfg.PollEvery = 200*time.Millisecond, 20*time.Second, 20*time.Millisecond, 50*time.Millisecond
	if lcfg.StallAfter = o.stall; o.stall == 0 {
		lcfg.StallAfter = time.Hour
	}
	cfg.Ledger = lcfg
	return cfg
}

// runningCore is a core served by Run, the way the binary serves it.
type runningCore struct {
	t    *testing.T
	addr string
	stop func()
}

func (r *startRig) run(dsn string, o startOpt) *runningCore {
	r.t.Helper()
	logs := o.logs
	if logs == nil {
		logs = io.Discard
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	cfg := r.config(dsn, o)
	go func() {
		done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil)), func(a string) { ready <- a })
	}()
	c := &runningCore{t: r.t}
	select {
	case c.addr = <-ready:
	case err := <-done:
		cancel()
		r.t.Fatalf("the core did not start: %v", err)
	case <-time.After(60 * time.Second):
		cancel()
		r.t.Fatal("the core did not start in time")
	}
	c.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				r.t.Errorf("Run: %v", err)
			}
		case <-time.After(60 * time.Second):
			r.t.Error("the core did not stop")
		}
	})
	r.t.Cleanup(c.stop)
	return c
}

func (c *runningCore) post() int {
	c.t.Helper()
	req, _ := http.NewRequest("POST", "http://"+c.addr+"/v1/records", strings.NewReader(`{"provider":"gw","kind":"run.launch","record":{"session":"s","principal":"p","agent":"a","result":"r"}}`))
	req.Header.Set("Authorization", "Bearer site/gw")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

type startReady struct {
	OK     bool   `json:"ok"`
	State  string `json:"state"`
	Seq    int64  `json:"seq"`
	Reason string `json:"reason"`
	Error  string `json:"error"`
	Head   int64  `json:"head"`
	Ledger struct {
		State      string            `json:"state"`
		Witnessed  int64             `json:"witnessed"`
		Comparison ledger.Comparison `json:"comparison"`
	} `json:"ledger"`
}

func (c *runningCore) readyz() (int, startReady) {
	c.t.Helper()
	code, body, err := get(c.addr, "/readyz")
	if err != nil {
		c.t.Fatal(err)
	}
	var out startReady
	if err := json.Unmarshal(body, &out); err != nil {
		c.t.Fatalf("%s: %v", body, err)
	}
	return code, out
}

func (c *runningCore) until(what string, ok func(code int, r startReady) bool) startReady {
	c.t.Helper()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		code, r := c.readyz()
		if ok(code, r) {
			return r
		}
		if time.Now().After(end) {
			c.t.Fatalf("timed out waiting for %s: %d %+v", what, code, r)
		}
	}
}

func witnessedTo(n int64) func(int, startReady) bool {
	return func(_ int, r startReady) bool { return r.Ledger.Witnessed == n }
}

// grow starts a core on dsn, writes n records, waits until every witness has cosigned the whole chain and stops the core. It
// returns the chain's length.
func (r *startRig) grow(dsn string, n int, o startOpt) int64 {
	r.t.Helper()
	c := r.run(dsn, o)
	for i := 0; i < n; i++ {
		if code := c.post(); code != 200 {
			r.t.Fatalf("a write: %d", code)
		}
	}
	end := c.until("the chain to be witnessed", func(_ int, s startReady) bool { return s.Head >= 0 && s.Ledger.Witnessed == s.Head+1 })
	for _, w := range r.ws { // the policy asks for one of them; the others are asked again every interval
		for stop := time.Now().Add(20 * time.Second); w.size() != uint64(end.Head+1); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(stop) {
				r.t.Fatalf("witness %s holds %d, the chain %d", w.name, w.size(), end.Head+1)
			}
		}
	}
	c.stop()
	return end.Head + 1
}

// snapshot is a copy of the database as it is now: a backup, restored under another name.
func (r *startRig) snapshot() string {
	r.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("CLEARANCE_TEST_DSN"))
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { conn.Close(ctx) })
	u, err := url.Parse(r.dsn)
	if err != nil {
		r.t.Fatal(err)
	}
	name := fmt.Sprintf("clr_core_snap_%d_%d", os.Getpid(), earlyDBN.Add(1))
	// The connections of the core that just stopped may take a moment to go.
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err = conn.Exec(ctx, "CREATE DATABASE "+name+" TEMPLATE "+strings.TrimPrefix(u.Path, "/")); err == nil {
			break
		}
		if time.Now().After(end) {
			r.t.Fatal(err)
		}
	}
	r.t.Cleanup(func() { _, _ = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)") })
	u.Path = "/" + name
	return u.String()
}

func sqlRun(t *testing.T, dsn, stmt string, args ...any) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), stmt, args...); err != nil {
		t.Fatal(err)
	}
}

func sqlText(t *testing.T, dsn, query string) string {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var out string
	if err := conn.QueryRow(context.Background(), query).Scan(&out); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return out
}

// evidenceTables are the tables a core writes, but the marker's own and the schema's.
var evidenceTables = []string{"clearance_evidence", "clearance_ledger_keys", "clearance_signing_keys", "clearance_ledger_checkpoints",
	"clearance_verified_checkpoints", "clearance_changes", "clearance_tokens", "clearance_feeds"}

// contents is every row of every table a start could write, as text.
func contents(t *testing.T, dsn string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tab := range evidenceTables {
		out[tab] = sqlText(t, dsn, "SELECT count(*) || ' rows ' || COALESCE(string_agg(r, E'\n' ORDER BY r), '') FROM (SELECT x::text AS r FROM "+tab+" x) y")
	}
	return out
}

func same(t *testing.T, before, after map[string]string) {
	t.Helper()
	for tab, b := range before {
		if a := after[tab]; a != b {
			t.Errorf("%s changed:\nbefore %.300s\nafter  %.300s", tab, b, a)
		}
	}
}

// onlyAsked fails unless every request the witness got is the stored checkpoint, at its own size: nothing newly signed.
func onlyAsked(t *testing.T, dsn string, w *startWitness) {
	t.Helper()
	got := w.requests()
	if len(got) == 0 {
		t.Errorf("witness %s was not asked", w.name)
	}
	stored := sqlText(t, dsn, "SELECT 'old ' || size || E'\n\n' || convert_from(note, 'UTF8') FROM clearance_ledger_checkpoints ORDER BY size DESC LIMIT 1")
	for _, q := range got {
		if q != stored {
			t.Errorf("witness %s received something else than the stored checkpoint:\n%s", w.name, q)
		}
	}
}

// A database restored to a point before the last cosigned checkpoint: the core starts in chain-suspect, the marker names the
// witness, and nothing is written or signed: no record (the directory's, the clear of an old marker), no key (the token
// signing key, a new log key), no checkpoint, and nothing reaches the witness but the question.
func TestARestoredCoreWritesAndSignsNothing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		witnesses []string
		down      int // this many of the first witnesses are unreachable
		minted    bool
		require   bool
	}{
		{name: "one witness", witnesses: []string{"wa"}},
		{name: "the other witness is unreachable, and the chain asks for a new log key", witnesses: []string{"wa", "wb"}, down: 1, minted: true},
		{name: "required, and the other witness is unreachable", witnesses: []string{"wa", "wb"}, down: 1, minted: true, require: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newStartRig(t, tc.witnesses...)
			old := r.grow(r.dsn, 3, startOpt{})
			sqlRun(t, r.dsn, `INSERT INTO clearance_chain_suspect (seq, reason, found_at, cleared_at, cleared_by, cleared_reason) VALUES (1, 'an older finding', now(), now(), 'ops', 'looked at')`)
			backup := r.snapshot()
			sqlRun(t, r.dsn, `DELETE FROM clearance_chain_suspect`)
			now := r.grow(r.dsn, 2, startOpt{})
			teller := r.ws[len(r.ws)-1]
			if now <= old {
				t.Fatalf("the backup holds %d, the chain %d", old, now)
			}
			for i, w := range r.ws {
				w.forget()
				w.down.Store(i < tc.down)
			}
			held := teller.size()

			before := contents(t, backup)
			dir := filepath.Join(t.TempDir(), "directory.yaml")
			writeDir(t, dir, dirDoc)
			o := startOpt{require: tc.require, signer: newSigner(t), dirFile: dir}
			if tc.minted {
				o.minted = &ledger.MemoryKeyStore{}
			}
			for start := 1; start <= 2; start++ { // a restart changes nothing
				c := r.run(backup, o)
				code, rd := c.readyz()
				if code != 503 || rd.State != "chain-suspect" || rd.Seq != old || !strings.Contains(rd.Reason, "witness "+teller.name+" cosigned") {
					t.Fatalf("start %d: readyz %d %+v", start, code, rd)
				}
				if code := c.post(); code != 503 {
					t.Fatalf("start %d: a write: %d", start, code)
				}
				time.Sleep(700 * time.Millisecond) // the first rounds of every loop
				if code, body, err := get(c.addr, "/v1/keys"); err != nil || code != 200 {
					t.Fatalf("start %d: a read: %d %s %v", start, code, body, err)
				}
				c.stop()
			}
			same(t, before, contents(t, backup))
			onlyAsked(t, backup, teller)
			if teller.size() != held {
				t.Errorf("the witness moved from %d to %d", held, teller.size())
			}
			if o.minted != nil && o.minted.Held() != 0 {
				t.Errorf("%d log keys were made", o.minted.Held())
			}
			if m := sqlText(t, backup, `SELECT string_agg(seq || ' ' || reason, '|') FROM clearance_chain_suspect WHERE cleared_at IS NULL`); strings.Contains(m, "|") ||
				!strings.HasPrefix(m, fmt.Sprintf("%d core start: witness %s cosigned %d records", old, teller.name, held)) {
				t.Errorf("markers: %s", m)
			}
			if n := sqlText(t, backup, `SELECT count(*)::text FROM clearance_chain_suspect WHERE recorded`); n != "0" {
				t.Errorf("%s clears were recorded", n)
			}
		})
	}
}

// A witness that cosigned a different tree of the stored checkpoint's size.
func TestACoreStartedOnAnotherTreeOfTheSameSize(t *testing.T) {
	r := newStartRig(t, "wa")
	r.grow(r.dsn, 2, startOpt{})
	backup := r.snapshot()
	real := r.ws[0].w
	n := r.grow(r.dsn, 2, startOpt{})
	// The other history: the same backup, continued with other records before a witness with the same key and no memory.
	r.ws[0].set(r.fresh(r.ws[0]))
	if m := r.grow(backup, 2, startOpt{}); m != n {
		t.Fatalf("the two chains have %d and %d records", n, m)
	}
	r.ws[0].set(real)
	r.ws[0].forget()
	before := contents(t, backup)
	c := r.run(backup, startOpt{})
	if code, rd := c.readyz(); code != 503 || rd.State != "chain-suspect" || rd.Seq != n-1 || !strings.Contains(rd.Reason, "witness wa cosigned a different tree") {
		t.Fatalf("%d %+v", code, rd)
	}
	c.stop()
	same(t, before, contents(t, backup))
	onlyAsked(t, backup, r.ws[0])
}

// A core killed after the witness's answer and before it stored the checkpoint: the witness is ahead of the stored
// checkpoint and the chain holds that many records. It starts, and the ledger goes on. The wait counts from the stored
// checkpoint, so a start later than StallAfter also writes one ledger.state record; nothing else but the posted records is
// written, and nothing twice.
func TestACoreKilledBeforeItStoredTheCheckpointContinues(t *testing.T) {
	const posted = `SELECT count(*)::text FROM clearance_evidence WHERE record->>'tool' = 'run.launch'`
	const others = `SELECT coalesce(string_agg(concat_ws(' ', record->>'tool', record#>>'{audit,action}', record#>>'{audit,detail,from}',
		record#>>'{audit,detail,to}'), '|' ORDER BY seq), '') FROM clearance_evidence WHERE record->>'tool' <> 'run.launch'`
	for _, tc := range []struct {
		name  string
		stall time.Duration
		first string // the records of the first start that nobody posted
	}{
		{name: "soon", first: ""},
		{name: "after the time a record may wait", stall: time.Millisecond, first: "audit.event ledger.state unknown stalled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newStartRig(t, "wa")
			stored := r.grow(r.dsn, 2, startOpt{})
			n := r.grow(r.dsn, 3, startOpt{})
			sqlRun(t, r.dsn, `DELETE FROM clearance_ledger_checkpoints WHERE size > $1`, stored)
			if s := sqlText(t, r.dsn, `SELECT max(size)::text FROM clearance_ledger_checkpoints`); s != fmt.Sprint(stored) || r.ws[0].size() != uint64(n) {
				t.Fatalf("stored size %s, the witness holds %d", s, r.ws[0].size())
			}
			for i, o := range []startOpt{{require: true, stall: tc.stall}, {}} {
				free := func() {}
				if i == 0 && tc.first != "" { // no new checkpoint before the record: else a late first round finds a healthy ledger
					free = r.ws[0].hold(uint64(stored))
				}
				t.Cleanup(free)
				c := r.run(r.dsn, o)
				if code, rd := c.readyz(); code != 200 || rd.Ledger.Comparison.State != ledger.ComparisonConfirmed {
					t.Fatalf("%d %+v", code, rd)
				}
				if code := c.post(); code != 200 {
					t.Fatalf("a write: %d", code)
				}
				n++
				want := n
				if tc.first != "" {
					want++
				}
				for end := time.Now().Add(15 * time.Second); sqlText(t, r.dsn, others) != tc.first; time.Sleep(20 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("start %d: records nobody posted: %q, want %q", i+1, sqlText(t, r.dsn, others), tc.first)
					}
				}
				free()
				c.until("the next checkpoint", witnessedTo(want))
				c.stop()
				if got := sqlText(t, r.dsn, others); got != tc.first {
					t.Fatalf("start %d: records nobody posted: %q, want %q", i+1, got, tc.first)
				}
				if got := sqlText(t, r.dsn, posted); got != fmt.Sprint(n) {
					t.Fatalf("start %d: %s posted records, want %d", i+1, got, n)
				}
			}
		})
	}
}

// No witness answers at the start and the setting is off: the core writes. The witness comes back with what the chain holds:
// confirmed. It comes back with a larger tree: the marker is recorded, without a restart, although the chain has grown past the
// witness's size meanwhile, and the witness never got a checkpoint of the second history.
func TestASilentWitnessIsAskedAgain(t *testing.T) {
	r := newStartRig(t, "wa")
	w := r.ws[0]
	old := r.grow(r.dsn, 2, startOpt{})
	backup := r.snapshot()

	w.down.Store(true)
	c := r.run(r.dsn, startOpt{})
	code, rd := c.readyz()
	if code != 200 || rd.Ledger.Comparison.State != ledger.ComparisonUnconfirmed || !slices.Equal(rd.Ledger.Comparison.Unconfirmed, []string{"wa"}) {
		t.Fatalf("%d %+v", code, rd)
	}
	for range 3 {
		if code := c.post(); code != 200 {
			t.Fatalf("a write: %d", code)
		}
	}
	w.down.Store(false)
	c.until("the witness's answer", func(code int, s startReady) bool {
		return code == 200 && s.Ledger.Comparison.State == ledger.ComparisonConfirmed && s.Ledger.Witnessed == s.Head+1
	})
	c.stop()
	held := w.size()
	if held <= uint64(old) {
		t.Fatalf("the witness holds %d", held)
	}

	w.down.Store(true)
	w.forget()
	c = r.run(backup, startOpt{})
	for i := uint64(0); i < held+3; i++ {
		if code := c.post(); code != 200 {
			t.Fatalf("a write: %d", code)
		}
	}
	w.down.Store(false)
	rd = c.until("the finding", func(code int, s startReady) bool { return code == 503 && s.State == "chain-suspect" })
	if rd.Seq != old || !strings.Contains(rd.Reason, fmt.Sprintf("witness wa cosigned %d records and the chain held %d", held, old)) {
		t.Fatalf("%+v", rd)
	}
	if code := c.post(); code != 503 {
		t.Fatalf("a write after the finding: %d", code)
	}
	time.Sleep(time.Second) // several checkpoint intervals
	c.stop()
	onlyAsked(t, backup, w)
	if m := sqlText(t, backup, `SELECT string_agg(reason, '|') FROM clearance_chain_suspect`); !strings.Contains(m, "witness wa cosigned") || strings.Contains(m, "|") {
		t.Errorf("markers: %s", m)
	}
}

// The same with the setting on: no write is accepted and reads work while a witness is silent; writes open without a restart
// once every witness has answered, and a finding is recorded without a restart.
func TestRequiredWitnessesHoldTheWrites(t *testing.T) {
	r := newStartRig(t, "wa", "wb")
	r.grow(r.dsn, 2, startOpt{})
	backup := r.snapshot()
	r.grow(r.dsn, 2, startOpt{})
	dir := filepath.Join(t.TempDir(), "directory.yaml")
	writeDir(t, dir, dirDoc)

	for _, w := range r.ws {
		w.down.Store(true)
		w.forget()
	}
	before := contents(t, r.dsn)
	sg := newSigner(t)
	c := r.run(r.dsn, startOpt{require: true, signer: sg, dirFile: dir})
	closed := func(names ...string) {
		t.Helper()
		resp, err := http.Post("http://"+c.addr+"/v1/records", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		var refusal map[string]any
		err = json.NewDecoder(resp.Body).Decode(&refusal)
		resp.Body.Close()
		if msg, _ := refusal["error"].(string); err != nil || resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "10" ||
			len(refusal) != 1 || !strings.Contains(msg, "witnesses") {
			t.Fatalf("a write while held: %d %v %v", resp.StatusCode, refusal, err)
		}
		code, rd := c.readyz()
		if code != 503 || rd.OK || rd.State != "" || rd.Ledger.Comparison.State != ledger.ComparisonUnconfirmed || !slices.Equal(rd.Ledger.Comparison.Unconfirmed, names) {
			t.Fatalf("readyz while held: %d %+v, want %v", code, rd, names)
		}
		for _, n := range names {
			if !strings.Contains(rd.Error, n) {
				t.Fatalf("the error does not name %s: %q", n, rd.Error)
			}
		}
	}
	closed("wa", "wb")
	if code, body, err := get(c.addr, "/v1/keys"); err != nil || code != 200 {
		t.Fatalf("a read while held: %d %s %v", code, body, err)
	}
	req, _ := http.NewRequest("GET", "http://"+c.addr+"/v1/version", nil)
	req.Header.Set("Authorization", "Bearer site/gw")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("a read of the store while held: %v %v", resp, err)
	}
	r.ws[0].down.Store(false)
	c.until("the first witness", func(_ int, s startReady) bool { return slices.Equal(s.Ledger.Comparison.Unconfirmed, []string{"wb"}) })
	time.Sleep(500 * time.Millisecond)
	closed("wb") // one of two is not enough, although it meets the quorum
	same(t, before, contents(t, r.dsn))
	onlyAsked(t, r.dsn, r.ws[0])
	r.ws[1].down.Store(false)
	c.until("the core to open", func(code int, s startReady) bool {
		return code == 200 && s.OK && s.Ledger.Comparison.State == ledger.ComparisonConfirmed
	})
	if code := c.post(); code != 200 {
		t.Fatalf("a write once open: %d", code)
	}
	c.until("the next checkpoint", func(_ int, s startReady) bool { return s.Ledger.Witnessed == s.Head+1 })
	c.stop()
	// What the start left out was done when it opened.
	if n := sqlText(t, r.dsn, `SELECT count(*)::text FROM clearance_evidence WHERE record->>'tool' = 'directory.load'`); n != "1" {
		t.Errorf("%s directory records", n)
	}
	if n := sqlText(t, r.dsn, `SELECT count(*)::text FROM clearance_signing_keys`); n != "1" {
		t.Errorf("%s signing keys", n)
	}

	// The restored copy: the witness that comes back holds more than the chain.
	for _, w := range r.ws {
		w.down.Store(true)
		w.forget()
	}
	before = contents(t, backup)
	c = r.run(backup, startOpt{require: true, signer: sg, dirFile: dir})
	closed("wa", "wb")
	r.ws[0].down.Store(false)
	rd := c.until("the finding", func(code int, s startReady) bool { return code == 503 && s.State == "chain-suspect" })
	if !strings.Contains(rd.Reason, "witness wa cosigned") {
		t.Fatalf("%+v", rd)
	}
	r.ws[1].down.Store(false)
	time.Sleep(500 * time.Millisecond)
	if code := c.post(); code != 503 {
		t.Fatalf("a write after the finding: %d", code)
	}
	c.stop()
	same(t, before, contents(t, backup))
	onlyAsked(t, backup, r.ws[0])
}

// A held core's store embeds the whole database store and refuses its writes one by one. So a method that the database store
// gains is one a held core would run: put it here once it is either refused in heldStore or known to write nothing.
func TestAHeldStoreDecidesOnEveryMethod(t *testing.T) {
	decided := map[string]string{
		"Atomic": "refused", "UnlessSuspect": "refused", "WriteCheckpoint": "refused", "WriteStartCheckpoint": "refused",
		"PutLedgerCheckpoint": "refused", "MarkCheckpointed": "refused",
		"EnterChainSuspect": "the marker of a finding, which a held core must write",
		"Begin":             "Opened calls it, once every witness has answered", "BackfillEverCleared": "only Begin runs it", "BuildIndexes": "only Begin runs it",
		"FillLastApplied": "only Begin runs it",
	}
	for _, m := range []string{"ChainSuspect", "Close", "Head", "StartedFrom", "VerifyChain", "Written"} {
		decided[m] = "writes nothing"
	}
	db, held, reader := reflect.TypeFor[*pg.Store](), reflect.TypeFor[heldStore](), reflect.TypeFor[*pg.Reader]() // a Reader only reads
	for i := range db.NumMethod() {
		name := db.Method(i).Name
		if _, reads := reader.MethodByName(name); !reads && decided[name] == "" {
			t.Errorf("pg.Store.%s: refuse it in heldStore if it writes, then name it here", name)
		}
	}
	for name := range decided {
		if _, ok := held.MethodByName(name); !ok {
			t.Errorf("%s: no such method any more", name)
		}
	}
}

// A held core refuses every write for good, those of a request that is still running when another core takes over included.
func TestAHeldCoreNeverWrites(t *testing.T) {
	r := newStartRig(t, "wa")
	n := r.grow(r.dsn, 2, startOpt{})
	r.ws[0].down.Store(true)
	ctx := context.Background()
	c, err := Build(ctx, r.config(r.dsn, startOpt{require: true}), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Held() || c.Ledger != nil {
		t.Fatalf("held %v, ledger %v", c.Held(), c.Ledger)
	}
	write := func(s store.Store) error {
		return s.Atomic(ctx, func(tx store.Tx) error {
			_, err := tx.Append(ctx, store.Event{"tool": "t"}, evidence.Core("test"))
			return err
		})
	}
	refused := func(when string) {
		t.Helper()
		if err := write(c.Store); !errors.Is(err, store.ErrWritesHeld) {
			t.Fatalf("%s: a write: %v", when, err)
		}
		if err := c.Store.(store.SuspectGuard).UnlessSuspect(func() error { t.Error("something was signed"); return nil }); !errors.Is(err, store.ErrWritesHeld) {
			t.Fatalf("%s: a signing: %v", when, err)
		}
	}
	refused("held")
	r.ws[0].down.Store(false)
	next, err := c.Opened(ctx)
	if err != nil || next == nil {
		t.Fatalf("%v %v", next, err)
	}
	defer next.Close()
	refused("after another core took over")
	if err := write(next.Store); err != nil || next.Held() || next.Ledger == nil {
		t.Fatalf("the core that took over: %v", err)
	}
	if h, _, err := next.Store.Head(ctx); err != nil || h != n {
		t.Fatalf("head %d %v, want %d", h, err, n)
	}
}

// The starts that do not change: an empty database (nothing to ask, also with the setting on), the ledger off on a database
// that a witness is ahead of, and a witness that lost its state.
func TestOrdinaryStartsAreUnchanged(t *testing.T) {
	r := newStartRig(t, "wa")
	w := r.ws[0]
	w.down.Store(true)
	c := r.run(r.dsn, startOpt{require: true, minted: &ledger.MemoryKeyStore{}})
	if code, rd := c.readyz(); code != 200 || rd.Ledger.Comparison.State != ledger.ComparisonNotPossible {
		t.Fatalf("an empty database: %d %+v", code, rd)
	}
	if code := c.post(); code != 200 {
		t.Fatalf("a first write: %d", code)
	}
	c.stop()

	w.down.Store(false)
	r = newStartRig(t, "wa")
	w = r.ws[0]
	r.grow(r.dsn, 2, startOpt{})
	backup := r.snapshot()
	r.grow(r.dsn, 2, startOpt{})
	w.forget()
	c = r.run(backup, startOpt{off: true})
	if code, _ := c.readyz(); code != 200 || c.post() != 200 || len(w.requests()) != 0 {
		t.Fatalf("the ledger off: %d, %d requests", code, len(w.requests()))
	}
	c.stop()

	w.set(r.fresh(w))
	var logs lockedBuffer
	c = r.run(r.dsn, startOpt{require: true, logs: &logs})
	if code, rd := c.readyz(); code != 200 || rd.Ledger.Comparison.State != ledger.ComparisonConfirmed || c.post() != 200 {
		t.Fatalf("a witness that lost its state: %d %+v", code, rd)
	}
	c.until("the next checkpoint", func(_ int, s startReady) bool { return s.Ledger.Witnessed == s.Head+1 })
	if !strings.Contains(logs.String(), "its state was lost") || !strings.Contains(logs.String(), "witness=wa") {
		t.Errorf("no warning that names the witness:\n%s", logs.String())
	}
}
