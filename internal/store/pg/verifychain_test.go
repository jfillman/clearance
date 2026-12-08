package pg

import (
	"errors"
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

func appendOne(s *Store) error {
	return s.Atomic(bg, func(tx store.Tx) error {
		_, err := tx.Append(bg, store.Event{"tool": "t", "i": 1}, storetest.Writer)
		return err
	})
}

// A pass verifies up to the count it read when it began, on the read pool: a writer is not blocked while it runs, and what it
// appends is not part of that pass.
func TestVerifyChainDoesNotBlockAppendsAndStopsAtItsSnapshot(t *testing.T) {
	dsn := newDB(t)
	var armed atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	s, err := Open(bg, dsn, Options{VerifyBatch: 3, rowRead: func() {
		if armed.Load() && once.CompareAndSwap(false, true) {
			close(started)
			<-release
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	// Release the held pass on every exit, before s.Close runs (cleanups run last-in first-out): a t.Fatal below would
	// otherwise leave the pass holding a pool connection and s.Close waiting for it.
	var released sync.Once
	releasePass := func() { released.Do(func() { close(release) }) }
	t.Cleanup(releasePass)
	appendN(t, s, 9)
	armed.Store(true)
	type res struct {
		cp  evidence.Checkpoint
		err error
	}
	done := make(chan res, 1)
	go func() { cp, err := s.VerifyChain(bg); done <- res{cp, err} }()
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("the pass never started reading")
	}
	wrote := make(chan error, 1)
	go func() { wrote <- errors.Join(appendOne(s), appendOne(s)) }()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("an append was blocked by the running pass")
	}
	releasePass()
	r := <-done
	if r.err != nil || r.cp.Count != 9 {
		t.Fatalf("the pass covers the 9 records it saw, not the 2 appended during it: %+v %v", r.cp, r.err)
	}
	if h := hashes(t, dsn); r.cp.Head != h[8] {
		t.Fatalf("head %s is not record 8's hash %s", r.cp.Head, h[8])
	}
	// The next pass covers them.
	if r, err := s.VerifyChain(bg); err != nil || r.Count != 11 {
		t.Fatalf("next pass: %+v %v", r, err)
	}
}

// A record edited in place under a running store is a *BadRecord naming it; the store then refuses every write and every
// checkpoint with store.ErrChainSuspect, names the first bad record, and stays that way.
func TestVerifyChainFindsAnEditAndSuspectRefusesWrites(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 8)
	if _, err := s.VerifyChain(bg); err != nil {
		t.Fatal(err)
	}
	if s.ChainSuspect() != nil {
		t.Fatal("suspect before any finding")
	}
	sqlOn(t, dsn, `UPDATE clearance_evidence SET record = jsonb_set(record, '{i}', '99') WHERE seq = 5`)
	_, err := s.VerifyChain(bg)
	var bad *evidence.BadRecord
	if !errors.As(err, &bad) || bad.Seq != 5 {
		t.Fatalf("an edit of record 5: %v", err)
	}
	s.EnterChainSuspect(bad)
	s.EnterChainSuspect(&evidence.BadRecord{Seq: 7, Reason: "a later finding"}) // the first stays
	if sp := s.ChainSuspect(); sp == nil || sp.Seq != 5 {
		t.Fatalf("suspect: %+v", sp)
	}
	err = appendOne(s)
	if !errors.Is(err, store.ErrChainSuspect) || !strings.Contains(err.Error(), "record 5") {
		t.Fatalf("a write in chain-suspect: %v", err)
	}
	if err := s.WriteCheckpoint(bg, evidence.Checkpoint{Count: 4, Head: strings.Repeat("a", 64)}, newEC(t, "k")); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("a checkpoint in chain-suspect: %v", err)
	}
	if hs := hashes(t, dsn); len(hs) != 8 {
		t.Fatalf("a refused write reached the chain: %d records", len(hs))
	}
}

// A removed record is found too (a row is missing), and a chain shorter than the snapshot is a finding, not a success.
func TestVerifyChainFindsAMissingRow(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 6)
	sqlOn(t, dsn, `DELETE FROM clearance_evidence WHERE seq = 3`)
	var bad *evidence.BadRecord
	if _, err := s.VerifyChain(bg); !errors.As(err, &bad) || bad.Seq != 3 {
		t.Fatalf("a missing row: %v", err)
	}
}

// Rows removed from the tail are a finding: the pass compares with the count the store committed, not with the table's
// last row, so a chain cut back to seq 3 is a bad record at seq 4 and the store can be put in chain-suspect before the
// next append would build on the removed head.
func TestVerifyChainFindsTailRowsRemoved(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 6)
	sqlOn(t, dsn, `DELETE FROM clearance_evidence WHERE seq >= 4`)
	_, err := s.VerifyChain(bg)
	var bad *evidence.BadRecord
	if !errors.As(err, &bad) || bad.Seq != 4 || !strings.Contains(bad.Reason, "committed 6") {
		t.Fatalf("a chain cut back from 6 to 4 records: %v", err)
	}
	s.EnterChainSuspect(bad)
	if err := appendOne(s); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("a write after the tail was removed: %v", err)
	}
	if hs := hashes(t, dsn); len(hs) != 4 {
		t.Fatalf("a refused write reached the chain: %d records", len(hs))
	}
}

// An emptied table under a store that has committed records is a finding at seq 0, not a pass over nothing.
func TestVerifyChainFindsEveryRowRemoved(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 3)
	sqlOn(t, dsn, `DELETE FROM clearance_evidence`)
	var bad *evidence.BadRecord
	if _, err := s.VerifyChain(bg); !errors.As(err, &bad) || bad.Seq != 0 {
		t.Fatalf("every row removed: %v", err)
	}
}

// A store that has committed nothing has nothing to verify.
func TestVerifyChainEmptyStore(t *testing.T) {
	s := open(t, newDB(t))
	if cp, err := s.VerifyChain(bg); err != nil || cp.Count != 0 {
		t.Fatalf("an empty store: %+v %v", cp, err)
	}
}

// A tail replaced in place is a finding too: the last row is swapped for a different record at the same seq, with the true
// prev_hash and its own hash recomputed, so the chain is valid and reaches the committed count but ends at another head. The
// pass names the last seq, and the store then refuses writes.
func TestVerifyChainFindsAReplacedTail(t *testing.T) {
	const n = 6
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, n)
	hs := hashes(t, dsn)

	// The replacement: the same first n-1 records, then a different record n-1 chained to the true record n-2.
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
	oh := hashes(t, other)
	if oh[n-2] != hs[n-2] || oh[n-1] == hs[n-1] {
		t.Fatal("the replacement is not a different record n-1 on the same prefix")
	}
	src, err := pgx.Connect(bg, other)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close(bg)
	var hash, prev, rec string
	if err := src.QueryRow(bg, `SELECT hash, prev_hash, record::text FROM clearance_evidence WHERE seq = $1`, n-1).Scan(&hash, &prev, &rec); err != nil {
		t.Fatal(err)
	}
	if prev != hs[n-2] {
		t.Fatalf("the replacement's prev_hash %s is not record %d's hash %s", prev, n-2, hs[n-2])
	}
	sqlOn(t, dsn, `DELETE FROM clearance_evidence WHERE seq = $1`, n-1)
	sqlOn(t, dsn, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record) VALUES ($1, $2, $3, $4)`, n-1, hash, prev, rec)

	cp, err := s.VerifyChain(bg)
	var bad *evidence.BadRecord
	if !errors.As(err, &bad) || bad.Seq != n-1 || !strings.Contains(bad.Reason, "replaced") {
		t.Fatalf("a replaced tail: %+v %v", cp, err)
	}
	if cp.Count != n || cp.Head != hash {
		t.Fatalf("the pass did not reach the replaced record: %+v", cp)
	}
	s.EnterChainSuspect(bad)
	if sp := s.ChainSuspect(); sp == nil || sp.Seq != n-1 {
		t.Fatalf("suspect: %+v", sp)
	}
	if err := appendOne(s); !errors.Is(err, store.ErrChainSuspect) {
		t.Fatalf("a write after the tail was replaced: %v", err)
	}
}
