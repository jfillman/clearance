package pg

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// lockedLog is a log buffer safe for the store's index build logging from its own goroutine while the test reads.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// replaceTail swaps record n-1 of dsn's n-record chain for another record chained to the true record n-2, its hash
// recomputed: the chain stays valid and ends at another head (FS-5's replaced-tail case). It returns the new head.
func replaceTail(t *testing.T, dsn string, n int) string {
	t.Helper()
	other := newDB(t)
	o := open(t, other)
	appendN(t, o, n-1)
	if err := o.Atomic(bg, func(tx store.Tx) error {
		_, err := tx.Append(bg, store.Event{"tool": "t", "i": 1000, "f": 0.5}, storetest.Writer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	o.Close()
	src, err := pgx.Connect(bg, other)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close(bg)
	var hash, prev, rec string
	if err := src.QueryRow(bg, `SELECT hash, prev_hash, record::text FROM clearance_evidence WHERE seq = $1`, n-1).Scan(&hash, &prev, &rec); err != nil {
		t.Fatal(err)
	}
	sqlOn(t, dsn, `DELETE FROM clearance_evidence WHERE seq = $1`, n-1)
	sqlOn(t, dsn, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record) VALUES ($1, $2, $3, $4)`, n-1, hash, prev, rec)
	return hash
}

// markers reads every chain-suspect marker, oldest first.
func markers(t *testing.T, dsn string) []SuspectMarker {
	t.Helper()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	ms, err := readMarkers(bg, conn, `ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// auditEvents are the chain's audit.event records.
func auditEvents(t *testing.T, s *Store) []store.Record {
	t.Helper()
	recs, err := s.Records(bg, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Record
	for _, r := range recs {
		if r["tool"] == evidence.KindAuditEvent {
			out = append(out, r)
		}
	}
	return out
}

// findReplacedTail runs a pass over a chain whose tail was replaced under a running store and puts it in chain-suspect.
func findReplacedTail(t *testing.T, s *Store, n int) *evidence.BadRecord {
	t.Helper()
	_, err := s.VerifyChain(bg)
	var bad *evidence.BadRecord
	if !errors.As(err, &bad) || bad.Seq != int64(n-1) {
		t.Fatalf("the replaced tail was not found: %v", err)
	}
	s.EnterChainSuspect(bad)
	return bad
}

// Done when 1: a finding survives a restart. The replaced tail is the case that matters: after a restart the chain verifies
// clean from genesis, and without the marker the core would accept writes and sign a checkpoint over the rewrite.
func TestAFindingSurvivesARestart(t *testing.T) {
	const n = 6
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, n)
	replaceTail(t, dsn, n)
	bad := findReplacedTail(t, s, n)
	if ms := markers(t, dsn); len(ms) != 1 || ms[0].Seq != bad.Seq || ms[0].Reason != bad.Reason || ms[0].ClearedAt != nil || ms[0].Recorded {
		t.Fatalf("the marker: %+v", ms)
	}
	s.Close()

	s2 := open(t, dsn) // the chain itself verifies from genesis: only the marker remembers
	sp := s2.ChainSuspect()
	if sp == nil || sp.Seq != bad.Seq || sp.Reason != bad.Reason {
		t.Fatalf("after a restart: %+v", sp)
	}
	if err := appendOne(s2); !errors.Is(err, store.ErrChainSuspect) || !strings.Contains(err.Error(), "record 5") {
		t.Fatalf("a write after the restart: %v", err)
	}
	sg := &countingSigner{CheckpointSigner: newEd(t, "k", "o")}
	if err := s2.WriteCheckpoint(bg, evidence.Checkpoint{Count: n, Head: s2.committedHead().Head}, sg); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("a checkpoint after the restart: %v", err)
	}
	if wrote, err := s2.WriteStartCheckpoint(bg, sg); wrote || !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("the start checkpoint after the restart: %v %v", wrote, err)
	}
	if sg.n.Load() != 0 { // refused before signing: the key signs nothing while the store is suspect
		t.Fatalf("the key signed %d checkpoints in chain-suspect", sg.n.Load())
	}
	if h, _, err := s2.Head(bg); err != nil || h != n-1 { // reads still answer
		t.Fatalf("head: %d %v", h, err)
	}
	if ms := markers(t, dsn); len(ms) != 1 {
		t.Fatalf("a restart in chain-suspect wrote another marker: %+v", ms)
	}
	s2.Close()
	// And again: it stays until an operator clears it.
	if s3 := open(t, dsn); s3.ChainSuspect() == nil || s3.ChainSuspect().Seq != bad.Seq {
		t.Fatal("the second restart forgot the finding")
	}
}

// Done when 3: an operator clears the finding; the next open appends exactly one audit.event that holds the finding and the
// clear, sets recorded, and a later open appends nothing.
func TestAClearIsRecordedInTheChainOnce(t *testing.T) {
	const n = 6
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, n)
	replaceTail(t, dsn, n)
	bad := findReplacedTail(t, s, n)
	s.Close()

	cleared, err := ClearChainSuspect(bg, dsn, Options{}, "ops-a", "restored from the off-site copy; the replaced record was confirmed against the ledger")
	if err != nil || len(cleared) != 1 || cleared[0].Seq != bad.Seq || cleared[0].ClearedAt == nil {
		t.Fatalf("clear: %+v %v", cleared, err)
	}
	if again, err := ClearChainSuspect(bg, dsn, Options{}, "ops-b", "again"); err != nil || len(again) != 0 {
		t.Fatalf("a second clear found markers to clear: %+v %v", again, err)
	}

	s2 := open(t, dsn)
	if s2.ChainSuspect() != nil {
		t.Fatalf("a cleared marker still suspect: %+v", s2.ChainSuspect())
	}
	evs := auditEvents(t, s2)
	if len(evs) != 1 {
		t.Fatalf("%d audit.event records, want 1", len(evs))
	}
	ev := evs[0]
	if ev["seq"].(interface{ String() string }).String() != "6" || ev["provider"].(map[string]any)["name"] != evidence.CoreProviderName {
		t.Fatalf("the record: %v", ev)
	}
	a := ev[evidence.AuditField].(map[string]any)
	d := a["detail"].(map[string]any)
	m := markers(t, dsn)[0]
	want := map[string]string{"seq": "5", "reason": bad.Reason, "found_at": evidence.ISO(m.FoundAt), "cleared_by": "ops-a",
		"cleared_at": evidence.ISO(*m.ClearedAt), "cleared_reason": cleared[0].ClearedReason}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("detail %s = %v, want %q", k, d[k], v)
		}
	}
	if a["action"] != ActionChainSuspectCleared || a["actor"].(map[string]any)["id"] != "ops-a" || a["occurred_at"] != evidence.ISO(*m.ClearedAt) {
		t.Fatalf("the audit object: %v", a)
	}
	if !m.Recorded {
		t.Fatal("recorded is not set")
	}
	if cp, err := s2.Verify(bg, nil); err != nil || cp.Count != n+1 {
		t.Fatalf("the chain after the clear: %+v %v", cp, err)
	}
	if err := appendOne(s2); err != nil {
		t.Fatalf("a write after the clear: %v", err)
	}
	s2.Close()

	s3 := open(t, dsn)
	if evs := auditEvents(t, s3); len(evs) != 1 {
		t.Fatalf("a second open appended again: %d audit.event records", len(evs))
	}
	if h, _, _ := s3.Head(bg); h != n+1 {
		t.Fatalf("head %d", h)
	}
}

// Done when 4: a clear does not vouch for the chain. The start and the first pass run as before, and a bad record still there
// is found again, with a new marker.
func TestAClearedFindingThatIsStillThereIsFoundAgain(t *testing.T) {
	const n = 8
	dsn, hs := chainOf(t, n)
	k := newEd(t, "k1", "o")
	checkpoint(t, dsn, hs, n, k) // the start reads from here, so an edit below it is not seen until a pass
	sqlOn(t, dsn, `UPDATE clearance_evidence SET record = jsonb_set(record, '{i}', '99') WHERE seq = 3`)

	s, _, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.VerifyChain(bg)
	var bad *evidence.BadRecord
	if !errors.As(err, &bad) || bad.Seq != 3 {
		t.Fatalf("the edit: %v", err)
	}
	s.EnterChainSuspect(bad)
	s.Close()
	if _, err := ClearChainSuspect(bg, dsn, Options{}, "ops", "cleared before the edit was undone"); err != nil {
		t.Fatal(err)
	}

	s2, _, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if s2.ChainSuspect() != nil {
		t.Fatal("suspect before the pass")
	}
	if evs := auditEvents(t, s2); len(evs) != 1 {
		t.Fatalf("the clear was not recorded: %d", len(evs))
	}
	_, err = s2.VerifyChain(bg)
	if !errors.As(err, &bad) || bad.Seq != 3 {
		t.Fatalf("the pass after the clear: %v", err)
	}
	s2.EnterChainSuspect(bad)
	ms := markers(t, dsn)
	if len(ms) != 2 || ms[0].ClearedAt == nil || !ms[0].Recorded || ms[1].ClearedAt != nil || ms[1].Seq != 3 || ms[1].ID == ms[0].ID {
		t.Fatalf("the markers: %+v", ms)
	}
	s2.Close()
	s3, _, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if sp := s3.ChainSuspect(); sp == nil || sp.Seq != 3 {
		t.Fatalf("after the new finding and a restart: %+v", sp)
	}
}

// Done when 5: a marker that cannot be written is logged at error level, and the in-memory barrier holds.
func TestAFailedMarkerInsertIsLoggedAndTheBarrierHolds(t *testing.T) {
	dsn := newDB(t)
	var logs lockedLog
	s, err := Open(bg, dsn, Options{VerifyBatch: 3, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	appendN(t, s, 4)
	sqlOn(t, dsn, `DROP TABLE clearance_chain_suspect`)
	s.EnterChainSuspect(&evidence.BadRecord{Seq: 2, Reason: "a test finding"})
	if out := logs.String(); !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "marker was not written") {
		t.Fatalf("no error log:\n%s", out)
	}
	if err := appendOne(s); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("a write after a finding whose marker failed: %v", err)
	}
	if sp := s.ChainSuspect(); sp == nil || sp.Seq != 2 {
		t.Fatalf("suspect: %+v", sp)
	}
	if hs := hashes(t, dsn); len(hs) != 4 {
		t.Fatalf("a refused write reached the chain: %d", len(hs))
	}
}

// A marker table that cannot be read refuses the start: the barrier does not fall open on a read error.
func TestAnUnreadableMarkerTableRefusesTheStart(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 2)
	s.Close()
	sqlOn(t, dsn, `DROP TABLE clearance_chain_suspect`)
	if _, err := Open(bg, dsn, Options{VerifyBatch: 3}); err == nil || !strings.Contains(err.Error(), "chain-suspect markers") {
		t.Fatalf("Open with the marker table gone: %v", err)
	}
}

// The clear's text is held to what the audit.event can carry whole.
func TestCheckClear(t *testing.T) {
	for name, c := range map[string]struct{ by, reason string }{
		"empty reason":   {"ops", ""},
		"blank reason":   {"ops", " \t\n"},
		"long reason":    {"ops", strings.Repeat("x", MaxClearedReason+1)},
		"nul reason":     {"ops", "a\x00b"},
		"empty name":     {"", "r"},
		"long name":      {strings.Repeat("o", MaxClearedBy+1), "r"},
		"two-line name":  {"a\nb", "r"},
		"bad utf-8 name": {"\xff", "r"},
	} {
		if err := CheckClear(c.by, c.reason); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckClear("ops", "line one\nline two"); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(CheckClear("ops", ""), ErrNoReason) {
		t.Fatal("an empty reason is not ErrNoReason")
	}
}

// A marker row written by hand with text the record cannot carry whole is clipped, not dropped: the clear is still recorded.
func TestAClearOfAnOversizedRowIsClippedAndRecorded(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 2)
	s.Close()
	sqlOn(t, dsn, `INSERT INTO clearance_chain_suspect (seq, reason, found_at, cleared_at, cleared_by, cleared_reason)
VALUES (1, $1, now(), now(), $2, 'r')`, strings.Repeat("é", 400), strings.Repeat("b", 300))
	s2 := open(t, dsn)
	evs := auditEvents(t, s2)
	if len(evs) != 1 {
		t.Fatalf("%d audit.event records", len(evs))
	}
	d := evs[0][evidence.AuditField].(map[string]any)["detail"].(map[string]any)
	if r := d["reason"].(string); len(r) > MaxClearedReason || !strings.HasPrefix(r, "éé") {
		t.Fatalf("reason %d bytes", len(r))
	}
	if by := d["cleared_by"].(string); len(by) != MaxClearedBy {
		t.Fatalf("cleared_by %d bytes", len(by))
	}
}

// CF-7: UnlessSuspect and EnterChainSuspect are serialised. The transition waits for an fn already running (a signing in
// flight) while writes are already refused, and every fn after it is refused without running.
func TestEnterChainSuspectWaitsForAnUnlessSuspectInFlight(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 2)
	started, release := make(chan struct{}), make(chan struct{})
	ran := make(chan error, 1)
	go func() {
		ran <- s.UnlessSuspect(func() error { close(started); <-release; return nil })
	}()
	<-started
	entered := make(chan struct{})
	go func() { s.EnterChainSuspect(&evidence.BadRecord{Seq: 1, Reason: "a test finding"}); close(entered) }()
	select {
	case <-entered:
		t.Fatal("EnterChainSuspect returned while an UnlessSuspect fn was running")
	case <-time.After(100 * time.Millisecond):
	}
	if s.ChainSuspect() == nil {
		t.Fatal("the state is not set while the transition waits")
	}
	if err := appendOne(s); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("a write while the transition waits: %v", err)
	}
	close(release)
	<-entered
	if err := <-ran; err != nil {
		t.Fatalf("the fn in flight: %v", err)
	}
	called := false
	if err := s.UnlessSuspect(func() error { called = true; return nil }); !errors.Is(err, store.ErrChainSuspect) || called {
		t.Fatalf("UnlessSuspect after the transition: %v, ran %v", err, called)
	}
}

// countingSigner counts the signatures it makes.
type countingSigner struct {
	CheckpointSigner
	n atomic.Int32
}

func (c *countingSigner) Sign(ctx context.Context, msg []byte) (string, []byte, error) {
	c.n.Add(1)
	return c.CheckpointSigner.Sign(ctx, msg)
}
