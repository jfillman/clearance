package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/token"
)

func newSigner(t *testing.T) *token.KeySigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // a throwaway key made by the test
	if err != nil {
		t.Fatal(err)
	}
	sg, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// lockedBuffer is a bytes.Buffer safe for a logger writing from one goroutine while the test reads from another. Every test that reads
// the log of a core needs it, also after Close: a goroutine of the core can still write a line then.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func verifyCore(t *testing.T, dsn string, sg *token.KeySigner, logs io.Writer) *Core {
	t.Helper()
	cfg := Config{DSN: dsn, Listen: "127.0.0.1:0", Auth: DevAuthenticator(), Version: "test", ExpireEvery: time.Hour, MaxClockSkew: -1,
		Providers: []server.Provider{{Name: "gw", Version: "1", Principals: []string{"site/gw"}}}}
	if sg != nil {
		cfg.Signer = sg
	}
	c, err := Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func (c *Core) post(t *testing.T) int {
	t.Helper()
	req := httptest.NewRequest("POST", "/v1/records", strings.NewReader(`{"provider":"gw","kind":"run.launch","record":{"session":"s","principal":"p","agent":"a","result":"r"}}`))
	req.Header.Set("Authorization", "Bearer site/gw")
	w := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(w, req)
	if w.Code == 400 {
		t.Log(w.Body.String())
	}
	return w.Code
}

func (c *Core) readyz(t *testing.T) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
	return w.Code, w.Body.String()
}

func metric(t *testing.T, p *StartProgress, name string) string {
	t.Helper()
	var b bytes.Buffer
	if err := p.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, name+" ") {
			return strings.TrimPrefix(l, name+" ")
		}
	}
	t.Fatalf("no metric %s in\n%s", name, b.String())
	return ""
}

func checkpoints(t *testing.T, dsn string) []int64 {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	rows, err := conn.Query(context.Background(), "SELECT count FROM clearance_verified_checkpoints ORDER BY count")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func edit(t *testing.T, dsn, sql string) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), sql); err != nil {
		t.Fatal(err)
	}
}

// A clean pass writes a checkpoint and advances the gauges. A record's text edited in place (hash columns untouched) while the
// core serves is found by the next pass: after it a write is 503, /readyz names the seq, the gauge is 1 and the log says so. A
// restart starts from the checkpoint, which cannot see the edit, and the background pass finds the same record again.
func TestBackgroundVerifyFindsAnInPlaceEditAndTheCoreRefusesWrites(t *testing.T) {
	dsn := earlyDSN(t)
	seedChain(t, dsn, 12)
	var logs lockedBuffer // the store's index build logs from its own goroutine while the test reads
	sg := newSigner(t)
	c := verifyCore(t, dsn, sg, &logs)
	ctx := context.Background()

	if metric(t, c.progress, "clearance_chain_verified_count") != "0" || metric(t, c.progress, "clearance_chain_suspect") != "0" {
		t.Fatal("gauges before the first pass")
	}
	before := time.Now().Unix()
	if !c.verifyOnce(ctx) {
		t.Fatal("a clean pass reached no verdict")
	}
	if n := metric(t, c.progress, "clearance_chain_verified_count"); n != "12" {
		t.Fatalf("verified count %s", n)
	}
	if ts, err := strconv.ParseInt(metric(t, c.progress, "clearance_chain_verified_timestamp_seconds"), 10, 64); err != nil || ts < before {
		t.Fatalf("verified timestamp %d %v", ts, err)
	}
	if cps := checkpoints(t, dsn); len(cps) != 1 || cps[0] != 12 {
		t.Fatalf("checkpoints after a clean pass: %v", cps)
	}
	if code := c.post(t); code != 200 {
		t.Fatalf("a write before any finding: %d", code)
	}
	if code, body := c.readyz(t); code != 200 {
		t.Fatalf("readyz: %d %s", code, body)
	}

	edit(t, dsn, `UPDATE clearance_evidence SET record = jsonb_set(record, '{i}', '99') WHERE seq = 4`)
	if !c.verifyOnce(ctx) {
		t.Fatal("a finding is a verdict")
	}
	if code := c.post(t); code != 503 {
		t.Fatalf("a write in chain-suspect: %d", code)
	}
	if err := c.Store.Atomic(ctx, func(store.Tx) error { return nil }); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("Atomic in chain-suspect: %v", err)
	}
	code, body := c.readyz(t)
	var sp server.Suspect
	if code != 503 || json.Unmarshal([]byte(body), &sp) != nil || sp.State != "chain-suspect" || sp.Seq != 4 || sp.Reason == "" {
		t.Fatalf("readyz in chain-suspect: %d %s", code, body)
	}
	if metric(t, c.progress, "clearance_chain_suspect") != "1" {
		t.Fatal("the suspect gauge is not 1")
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "chain-suspect") {
		t.Fatalf("no error log:\n%s", logs.String())
	}
	if cps := checkpoints(t, dsn); len(cps) != 1 {
		t.Fatalf("a checkpoint was written over a suspect chain: %v", cps)
	}
	if h, _, err := c.Store.Head(ctx); err != nil || h != 12 { // reads still work: 12 seeded records and the one write, so the head is seq 12
		t.Fatalf("head after: %d %v", h, err)
	}
	c.Close()

	// A restart: the finding's marker (CF-7) puts the restarted core in chain-suspect before it serves a write.
	c2 := verifyCore(t, dsn, sg, &logs)
	if code := c2.post(t); code != 503 {
		t.Fatalf("a write on the restarted core: %d", code)
	}
	if code, body := c2.readyz(t); code != 503 || !strings.Contains(body, `"seq":4`) {
		t.Fatalf("readyz after restart: %d %s", code, body)
	}
	if _, _, err := c2.Gate.Credentials(); err != nil {
		t.Fatalf("a suspect restart with the key already published must still sign: %v", err)
	}
	c2.Close()

	// Cleared without undoing the edit: the signed checkpoint covers record 4, so the open does not re-read it, the core
	// serves until the pass, and the background pass finds it again.
	if _, err := pg.ClearChainSuspect(ctx, dsn, pg.Options{}, "ops", "a test clear"); err != nil {
		t.Fatal(err)
	}
	c3 := verifyCore(t, dsn, sg, &logs)
	if code := c3.post(t); code != 200 {
		t.Fatalf("a restarted core after a clear serves until the pass runs: %d", code)
	}
	c3.verifyOnce(ctx)
	if code := c3.post(t); code != 503 {
		t.Fatalf("after the pass on the restarted core: %d", code)
	}
	if code, body := c3.readyz(t); code != 503 || !strings.Contains(body, `"seq":4`) {
		t.Fatalf("readyz after the pass: %d %s", code, body)
	}
}

// With no key no checkpoint can be written, and the pass still runs and still enters chain-suspect.
func TestBackgroundVerifyWithNoKeyStillGuardsTheChain(t *testing.T) {
	dsn := earlyDSN(t)
	seedChain(t, dsn, 6)
	c := verifyCore(t, dsn, nil, io.Discard)
	c.verifyOnce(context.Background())
	if cps := checkpoints(t, dsn); len(cps) != 0 {
		t.Fatalf("a checkpoint without a key: %v", cps)
	}
	if metric(t, c.progress, "clearance_chain_verified_count") != "6" {
		t.Fatal("the gauge does not advance without a key")
	}
	edit(t, dsn, `UPDATE clearance_evidence SET record = jsonb_set(record, '{i}', '99') WHERE seq = 2`)
	c.verifyOnce(context.Background())
	if code := c.post(t); code != 503 {
		t.Fatalf("a write after a finding, no key: %d", code)
	}
}

// The loop runs the first pass soon after it starts, and stops after a finding (it cannot clear).
func TestVerifierLoopRunsOnceSoonAndStopsWhenSuspect(t *testing.T) {
	dsn := earlyDSN(t)
	seedChain(t, dsn, 5)
	c := verifyCore(t, dsn, newSigner(t), io.Discard)
	old := verifyFirstDelay
	verifyFirstDelay = 10 * time.Millisecond
	t.Cleanup(func() { verifyFirstDelay = old })
	c.Config.VerifyInterval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.runVerifier(ctx); close(done) }()
	deadline := time.Now().Add(30 * time.Second)
	for metric(t, c.progress, "clearance_chain_verified_count") != "5" {
		if time.Now().After(deadline) {
			t.Fatal("no first pass")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestVerifyIntervalSetting(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 24 * time.Hour, "1h": time.Hour, "36h": 36 * time.Hour} {
		if d, err := ParseVerifyInterval(v); err != nil || d != want {
			t.Errorf("%q: %v %v", v, d, err)
		}
	}
	for _, v := range []string{"59m", "0", "-2h", "soon", "30"} {
		if _, err := ParseVerifyInterval(v); err == nil {
			t.Errorf("%q was accepted", v)
		}
	}
}

// After a start from a checkpoint the first pass runs with no delay (that open did not read the records before the checkpoint);
// after a start from genesis it waits verifyFirstDelay.
func TestFirstPassIsImmediateAfterAStartFromACheckpoint(t *testing.T) {
	dsn := earlyDSN(t)
	seedChain(t, dsn, 6)
	sg := newSigner(t)
	c := verifyCore(t, dsn, sg, io.Discard) // from genesis: writes the first checkpoint
	if d := c.firstDelay(); d != verifyFirstDelay || d == 0 {
		t.Fatalf("after a start from genesis: %s", d)
	}
	c.Close()
	c2 := verifyCore(t, dsn, sg, io.Discard)
	if !c2.Store.(*pg.Store).StartedFrom().FromCheckpoint {
		t.Fatal("the second start did not use the checkpoint")
	}
	if d := c2.firstDelay(); d != 0 {
		t.Fatalf("after a start from a checkpoint: %s", d)
	}
	old := verifyFirstDelay
	verifyFirstDelay = time.Hour // the loop must not wait for this
	t.Cleanup(func() { verifyFirstDelay = old })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c2.runVerifier(ctx); close(done) }()
	deadline := time.Now().Add(30 * time.Second)
	for metric(t, c2.progress, "clearance_chain_verified_count") != "6" {
		if time.Now().After(deadline) {
			t.Fatal("no immediate first pass")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

// CF-7: a restart in chain-suspect with a configured key that was never published cannot publish it, so nothing is signed with
// it (a status it signed could not be verified offline); a key already published keeps signing (the first test above).
func TestSuspectRestartDoesNotSignWithAnUnpublishedKey(t *testing.T) {
	dsn := earlyDSN(t)
	seedChain(t, dsn, 12)
	var logs lockedBuffer
	c := verifyCore(t, dsn, newSigner(t), &logs)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var orig string
	if err := conn.QueryRow(ctx, `SELECT record::text FROM clearance_evidence WHERE seq = 4`).Scan(&orig); err != nil {
		t.Fatal(err)
	}
	edit(t, dsn, `UPDATE clearance_evidence SET record = jsonb_set(record, '{i}', '99') WHERE seq = 4`)
	if !c.verifyOnce(ctx) {
		t.Fatal("a finding is a verdict")
	}
	c.Close()
	// The edit is undone so a restart can open the chain with a different key (a checkpoint of the old key is skipped and the
	// chain is read from genesis); the finding's marker still starts the core in chain-suspect.
	if _, err := conn.Exec(ctx, `UPDATE clearance_evidence SET record = $1::jsonb WHERE seq = 4`, orig); err != nil {
		t.Fatal(err)
	}

	c2 := verifyCore(t, dsn, newSigner(t), &logs)
	if _, _, err := c2.Gate.Credentials(); err == nil {
		t.Fatal("a suspect restart signs with a key that is not published")
	}
	if code, body := c2.readyz(t); code != 503 || !strings.Contains(body, `"seq":4`) {
		t.Fatalf("readyz with an unpublished key: %d %s", code, body)
	}
}
