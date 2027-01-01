package memory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
)

var ctx = context.Background()

// fullReader is every read the memory store serves, from the Store and from a Tx.
type fullReader interface {
	store.Reader
	store.LedgerKeyReader
	store.SyncReader
}

// readCalls runs every read once and returns the errors by name.
func readCalls(r fullReader) map[string]error {
	now := time.Now()
	out := map[string]error{}
	rec := func(name string, err error) { out[name] = err }
	_, _, err := r.Head(ctx)
	rec("Head", err)
	_, err = r.Records(ctx, 0, 10)
	rec("Records", err)
	_, err = r.Receipts(ctx, "r", 1, []string{"t"})
	rec("Receipts", err)
	_, err = r.EventRecord(ctx, "p", "k", "s", "e", false)
	rec("EventRecord", err)
	_, err = r.LatestHealth(ctx, "s", "src")
	rec("LatestHealth", err)
	_, err = r.LatestConfig(ctx, "p")
	rec("LatestConfig", err)
	_, err = r.HasOutcome(ctx, 0)
	rec("HasOutcome", err)
	_, err = r.HasCoreStatement(ctx)
	rec("HasCoreStatement", err)
	_, err = r.Assurance(ctx, 0)
	rec("Assurance", err)
	_, err = r.Change(ctx, "c")
	rec("Change", err)
	_, err = r.ChangesForPR(ctx, "r", 1)
	rec("ChangesForPR", err)
	_, err = r.ChangesForHead(ctx, "r", "h")
	rec("ChangesForHead", err)
	_, err = r.ChangesCleared(ctx, "a", "e")
	rec("ChangesCleared", err)
	_, err = r.ChangesHolding(ctx)
	rec("ChangesHolding", err)
	_, err = r.ChangesApplied(ctx, "k", "e", now, now, 1)
	rec("ChangesApplied", err)
	_, err = r.ChangesUndelivered(ctx)
	rec("ChangesUndelivered", err)
	_, err = r.LastApplied(ctx, "c", "e", "a")
	rec("LastApplied", err)
	_, err = r.LapsedRunning(ctx, 1)
	rec("LapsedRunning", err)
	_, err = r.CommitChanges(ctx, "r", "h")
	rec("CommitChanges", err)
	_, err = r.DeploymentRequests(ctx, "r", 1, "e")
	rec("DeploymentRequests", err)
	_, err = r.GrantUse(ctx, "c")
	rec("GrantUse", err)
	_, err = r.GrantUsesOpen(ctx, "k")
	rec("GrantUsesOpen", err)
	_, err = r.GrantUsesOf(ctx, "k", "e", "a")
	rec("GrantUsesOf", err)
	_, err = r.GrantAnswers(ctx, "k")
	rec("GrantAnswers", err)
	_, err = r.TreePeople(ctx, "k")
	rec("TreePeople", err)
	_, err = r.TreePeopleForTarget(ctx, "t", now, 1)
	rec("TreePeopleForTarget", err)
	_, err = r.Definitions(ctx)
	rec("Definitions", err)
	_, err = r.Targets(ctx)
	rec("Targets", err)
	_, err = r.Protections(ctx)
	rec("Protections", err)
	_, err = r.Token(ctx, "c")
	rec("Token", err)
	_, err = r.TokensDue(ctx, now, "k", 1)
	rec("TokensDue", err)
	_, err = r.SigningKeys(ctx, now)
	rec("SigningKeys", err)
	_, err = r.LiveTokens(ctx, "c", now, 1)
	rec("LiveTokens", err)
	_, err = r.Feed(ctx, "c")
	rec("Feed", err)
	_, err = r.FeedClusters(ctx)
	rec("FeedClusters", err)
	_, err = r.Attestation(ctx, "c")
	rec("Attestation", err)
	_, err = r.Packet(ctx, "p")
	rec("Packet", err)
	_, err = r.Breakglass(ctx, "b")
	rec("Breakglass", err)
	_, err = r.BreakglassOpen(ctx)
	rec("BreakglassOpen", err)
	_, err = r.LedgerKeys(ctx)
	rec("LedgerKeys", err)
	_, err = r.SyncStream(ctx, "x")
	rec("SyncStream", err)
	_, err = r.SyncHashes(ctx, "x", 0, 1)
	rec("SyncHashes", err)
	_, err = r.SyncRecords(ctx, "x", 0, 1)
	rec("SyncRecords", err)
	_, err = r.SyncCheckpoints(ctx, "x", -1, 1000)
	rec("SyncCheckpoints", err)
	_, err = r.LatestSyncCheckpoint(ctx, "x")
	rec("LatestSyncCheckpoint", err)
	_, err = r.SyncAttestations(ctx, "x", -1, 1000)
	rec("SyncAttestations", err)
	_, _, err = r.SyncNoteCounts(ctx, "x")
	rec("SyncNoteCounts", err)
	_, err = r.SyncNotes(ctx, "x", store.SyncNoteCheckpoint, 0, 1, 1)
	rec("SyncNotes", err)
	return out
}

func TestClosedStoreRefusesEveryRead(t *testing.T) {
	s := New()
	s.Close()
	got := readCalls(s)
	if len(got) < 38 {
		t.Fatalf("only %d reads exercised", len(got))
	}
	for name, err := range got {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s on a closed store: %v, want ErrClosed", name, err)
		}
	}
	if _, err := s.LedgerCheckpoint(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("LedgerCheckpoint on a closed store: %v", err)
	}
	if err := s.PutLedgerCheckpoint(ctx, store.LedgerCheckpoint{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("PutLedgerCheckpoint on a closed store: %v", err)
	}
	if err := s.Atomic(ctx, func(store.Tx) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("Atomic on a closed store: %v", err)
	}
}

func TestFinishedTxRefusesEveryCall(t *testing.T) {
	s := New()
	t.Cleanup(s.Close)
	var kept *tx
	if err := s.Atomic(ctx, func(x store.Tx) error { kept = x.(*tx); return nil }); err != nil {
		t.Fatal(err)
	}
	got := readCalls(kept)
	for name, err := range got {
		if !errors.Is(err, ErrTxDone) {
			t.Errorf("%s on a finished tx: %v, want ErrTxDone", name, err)
		}
	}
	now := time.Now()
	writes := map[string]error{
		"PutChange":               kept.PutChange(ctx, store.Change{ID: "c"}),
		"PutTreePeople":           kept.PutTreePeople(ctx, store.TreePeople{Key: "k"}),
		"ReplaceDefinitions":      kept.ReplaceDefinitions(ctx, nil),
		"PutTargets":              kept.PutTargets(ctx, store.TargetSet{Source: "s"}),
		"PutProtection":           kept.PutProtection(ctx, store.ProtectionSet{Cluster: "c"}),
		"PutToken":                kept.PutToken(ctx, store.Token{ChangeID: "c"}),
		"PutFeed":                 kept.PutFeed(ctx, store.Feed{Cluster: "c"}),
		"UseSigningKey":           kept.UseSigningKey(ctx, store.SigningKey{KeyID: "k"}, now),
		"PutBreakglass":           kept.PutBreakglass(ctx, store.Breakglass{ID: "b"}),
		"PutAttestation":          kept.PutAttestation(ctx, store.Attestation{ChangeID: "c"}),
		"PutPacket":               kept.PutPacket(ctx, store.Packet{ID: "p"}),
		"AddLedgerKey":            kept.AddLedgerKey(ctx, store.LedgerKey{KeyID: "k"}),
		"RotateLedgerKey":         kept.RotateLedgerKey(ctx, store.LedgerKey{KeyID: "k"}, now),
		"SupersedeLedgerKey":      kept.SupersedeLedgerKey(ctx, store.LedgerKey{KeyID: "k"}, now),
		"RegisterSyncStream":      kept.RegisterSyncStream(ctx, store.SyncStream{ID: "x"}),
		"ReplaceSyncRegistration": kept.ReplaceSyncRegistration(ctx, "x", nil, nil, nil),
		"AppendSyncBatch":         kept.AppendSyncBatch(ctx, store.SyncBatch{Stream: "x"}),
		"MarkSyncDiverged":        kept.MarkSyncDiverged(ctx, "x"),
	}
	_, _, err := kept.RevokeSigningKey(ctx, "k", now)
	writes["RevokeSigningKey"] = err
	_, err = kept.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: "x"}, 0)
	writes["AddSyncCheckpoint"] = err
	_, err = kept.Append(ctx, store.Event{"tool": "late"}, storetest.Writer)
	writes["Append"] = err
	for name, err := range writes {
		if !errors.Is(err, ErrTxDone) {
			t.Errorf("%s on a finished tx: %v, want ErrTxDone", name, err)
		}
	}
}

func TestRecordsLimitsAndCursors(t *testing.T) {
	s := New()
	t.Cleanup(s.Close)
	for i := 0; i < 5; i++ {
		if err := s.Atomic(ctx, func(tx store.Tx) error {
			_, err := tx.Append(ctx, store.Event{"tool": fmt.Sprintf("t%d", i)}, storetest.Writer)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{0, -1} {
		if _, err := s.Records(ctx, 0, limit); err == nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
	recs, err := s.Records(ctx, -3, 2)
	if err != nil || len(recs) != 2 || recs[0]["seq"] != int64(0) && fmt.Sprint(recs[0]["seq"]) != "0" {
		t.Fatalf("negative cursor: %v %v", recs, err)
	}
	if recs, err = s.Records(ctx, 3, 10); err != nil || len(recs) != 2 {
		t.Fatalf("tail page: %d %v", len(recs), err)
	}
	if recs, err = s.Records(ctx, 99, 10); err != nil || recs == nil || len(recs) != 0 {
		t.Fatalf("past the end: %v %v", recs, err)
	}
	all, _ := s.Records(ctx, 0, 100)
	if ok, bad := evidence.Verify(all); !ok {
		t.Fatalf("chain breaks at %d", bad)
	}
	for i := 1; i < len(all); i++ {
		if all[i]["prev_hash"] != all[i-1]["hash"] {
			t.Fatalf("record %d prev_hash does not link", i)
		}
	}
}

// TestConcurrentAppendsAndReads: writers serialise, readers see a verifying prefix (run under -race).
func TestConcurrentAppendsAndReads(t *testing.T) {
	s := New()
	t.Cleanup(s.Close)
	const writers, each = 6, 10
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if err := s.Atomic(ctx, func(tx store.Tx) error {
					_, err := tx.Append(ctx, store.Event{"tool": "c"}, storetest.Writer)
					return err
				}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				recs, err := s.Records(ctx, 0, 1000)
				if err != nil {
					t.Error(err)
					return
				}
				if ok, bad := evidence.Verify(recs); !ok {
					t.Errorf("a reader saw a broken chain at %d", bad)
					return
				}
			}
		}()
	}
	wg.Wait()
	seq, _, err := s.Head(ctx)
	if err != nil || seq != writers*each-1 {
		t.Fatalf("head %d %v", seq, err)
	}
}

func sstream(id string) store.SyncStream {
	return store.SyncStream{ID: id, Origin: "o", VKeys: []string{"k"}, Principals: []string{"p/*"}, Binding: store.SyncBindingCheckpoint,
		AnchorCount: 2, AnchorHash: "anchor", AnchorFrontier: []string{"f"}, HeadCount: 99, Diverged: true}
}

func recs(from int64, n int, prev string) ([]store.SyncRecord, string) {
	var out []store.SyncRecord
	for i := 0; i < n; i++ {
		h := fmt.Sprintf("h%d", from+int64(i))
		out = append(out, store.SyncRecord{Seq: from + int64(i), Hash: h, Tool: "t", Raw: []byte("raw-" + h)})
		prev = h
	}
	return out, prev
}

func TestSyncStreamLifecycle(t *testing.T) {
	s := New()
	t.Cleanup(s.Close)
	if _, err := s.SyncStream(ctx, "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown stream: %v", err)
	}
	batch1, h1 := recs(2, 3, "anchor")
	if err := s.Atomic(ctx, func(x store.Tx) error {
		tx := x.(*tx)
		if err := tx.RegisterSyncStream(ctx, sstream("a")); err != nil {
			return err
		}
		if err := tx.RegisterSyncStream(ctx, sstream("a")); !errors.Is(err, store.ErrSyncStreamExists) {
			t.Errorf("second register: %v", err)
		}
		// registration normalises the head to the anchor and clears the flags
		m, err := tx.SyncStream(ctx, "a")
		if err != nil || m.HeadCount != 2 || m.HeadHash != "anchor" || m.Diverged || m.CreatedAt.IsZero() || len(m.Frontier) != 1 {
			t.Errorf("registered stream: %+v %v", m, err)
		}
		if _, err := tx.LatestSyncCheckpoint(ctx, "a"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("no checkpoint yet: %v", err)
		}
		if _, err := tx.SyncStream(ctx, "zz"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("tx unknown stream: %v", err)
		}
		if err := tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "zz"}); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("batch to unknown stream: %v", err)
		}
		if err := tx.ReplaceSyncRegistration(ctx, "zz", nil, nil, nil); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("replace unknown: %v", err)
		}
		if err := tx.MarkSyncDiverged(ctx, "zz"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("diverge unknown: %v", err)
		}
		if _, err := tx.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: "zz"}, 0); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("checkpoint unknown: %v", err)
		}
		if err := tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "a", WasCount: 2, WasHash: "anchor", Records: batch1, HeadCount: 5, HeadHash: h1,
			Frontier: []string{"f", "g"}, AttestedCount: 4,
			Attestation: &store.SyncAttestation{Stream: "a", N: 4, Note: "att4", Proof: []string{"p1"}},
			Checkpoint:  &store.SyncCheckpoint{Stream: "a", Size: 5, Root: "r", Note: "cp5"}}); err != nil {
			return err
		}
		// the tx sees its own writes before commit
		if m, err := tx.SyncStream(ctx, "a"); err != nil || m.HeadCount != 5 || m.AttestedCount != 4 {
			t.Errorf("tx view: %+v %v", m, err)
		}
		c, a, err := tx.SyncNoteCounts(ctx, "a")
		if err != nil || c != 1 || a != 1 {
			t.Errorf("tx counts %d %d %v", c, a, err)
		}
		if n, err := tx.SyncNotes(ctx, "a", store.SyncNoteAttestation, 0, 10, 5); err != nil || len(n) != 1 || n[0].Note != "att4" {
			t.Errorf("tx notes %v %v", n, err)
		}
		if h, err := tx.SyncHashes(ctx, "a", 0, 10); err != nil || len(h) != 3 {
			t.Errorf("tx hashes %v %v", h, err)
		}
		if r, err := tx.SyncRecords(ctx, "a", 0, 10); err != nil || len(r) != 3 {
			t.Errorf("tx records %v %v", r, err)
		}
		if c, err := tx.SyncCheckpoints(ctx, "a", -1, 1000); err != nil || len(c) != 1 {
			t.Errorf("tx cps %v %v", c, err)
		}
		if c, err := tx.LatestSyncCheckpoint(ctx, "a"); err != nil || c.Note != "cp5" {
			t.Errorf("tx latest %v %v", c, err)
		}
		if a, err := tx.SyncAttestations(ctx, "a", -1, 1000); err != nil || len(a) != 1 {
			t.Errorf("tx atts %v %v", a, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	m, err := s.SyncStream(ctx, "a")
	if err != nil || m.HeadCount != 5 || m.HeadHash != h1 || len(m.Frontier) != 2 {
		t.Fatalf("committed: %+v %v", m, err)
	}
	// the returned meta is a copy
	m.VKeys[0], m.Frontier[0] = "mutated", "mutated"
	if m2, _ := s.SyncStream(ctx, "a"); m2.VKeys[0] != "k" || m2.Frontier[0] != "f" {
		t.Fatal("SyncStream returned shared slices")
	}
	// hashes and records: anchor offset, bounds
	if h, err := s.SyncHashes(ctx, "a", 0, 99); err != nil || len(h) != 3 || h[0] != "h2" {
		t.Fatalf("hashes %v %v", h, err)
	}
	if h, _ := s.SyncHashes(ctx, "a", 3, 4); len(h) != 1 || h[0] != "h3" {
		t.Fatalf("hashes window %v", h)
	}
	if h, _ := s.SyncHashes(ctx, "a", 4, 4); len(h) != 0 {
		t.Fatalf("empty window %v", h)
	}
	rs, err := s.SyncRecords(ctx, "a", 3, 1)
	if err != nil || len(rs) != 1 || rs[0].Seq != 3 || rs[0].ReceivedAt.IsZero() {
		t.Fatalf("records page %+v %v", rs, err)
	}
	rs[0].Raw[0] = 'X'
	if again, _ := s.SyncRecords(ctx, "a", 3, 1); !bytes.Equal(again[0].Raw, []byte("raw-h3")) {
		t.Fatal("SyncRecords returned the stored bytes")
	}
	if rs, _ := s.SyncRecords(ctx, "a", 0, 10); len(rs) != 3 {
		t.Fatalf("cursor below the anchor starts at the anchor: %d", len(rs))
	}
	if rs, _ := s.SyncRecords(ctx, "a", 5, 10); len(rs) != 0 {
		t.Fatalf("past head: %d", len(rs))
	}
	cps, err := s.SyncCheckpoints(ctx, "a", -1, 1000)
	if err != nil || len(cps) != 1 || cps[0].ReceivedAt.IsZero() {
		t.Fatalf("checkpoints %+v %v", cps, err)
	}
	if c, err := s.LatestSyncCheckpoint(ctx, "a"); err != nil || c.Size != 5 {
		t.Fatalf("latest %+v %v", c, err)
	}
	atts, err := s.SyncAttestations(ctx, "a", -1, 1000)
	if err != nil || len(atts) != 1 {
		t.Fatalf("atts %+v %v", atts, err)
	}
	atts[0].Proof[0] = "mutated"
	if again, _ := s.SyncAttestations(ctx, "a", -1, 1000); again[0].Proof[0] != "p1" {
		t.Fatal("SyncAttestations returned shared proof")
	}
	if c, a, err := s.SyncNoteCounts(ctx, "a"); err != nil || c != 1 || a != 1 {
		t.Fatalf("counts %d %d %v", c, a, err)
	}
	// notes: bounded, largest first, row counter moves, unknown kind is empty
	before := s.SyncNoteRowsRead()
	if n, err := s.SyncNotes(ctx, "a", store.SyncNoteCheckpoint, 0, 100, 10); err != nil || len(n) != 1 || n[0].Size != 5 {
		t.Fatalf("cp notes %v %v", n, err)
	}
	if n, _ := s.SyncNotes(ctx, "a", store.SyncNoteAttestation, 5, 100, 10); len(n) != 0 {
		t.Fatalf("lo bound %v", n)
	}
	if n, _ := s.SyncNotes(ctx, "a", "bogus", 0, 100, 10); len(n) != 0 {
		t.Fatalf("unknown kind %v", n)
	}
	if got := s.SyncNoteRowsRead() - before; got != 1 {
		t.Fatalf("note rows read %d, want 1", got)
	}
	if _, err := s.SyncHashes(ctx, "zz", 0, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.SyncRecords(ctx, "zz", 0, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.SyncCheckpoints(ctx, "zz", -1, 1000); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.LatestSyncCheckpoint(ctx, "zz"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.SyncAttestations(ctx, "zz", -1, 1000); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := s.SyncNoteCounts(ctx, "zz"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.SyncNotes(ctx, "zz", "x", 0, 1, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSyncWritesRefuseStaleBackwardAndDiverged(t *testing.T) {
	s := New()
	t.Cleanup(s.Close)
	b1, h1 := recs(2, 2, "anchor")
	if err := s.Atomic(ctx, func(x store.Tx) error {
		tx := x.(*tx)
		if err := tx.RegisterSyncStream(ctx, sstream("a")); err != nil {
			return err
		}
		return tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "a", WasCount: 2, WasHash: "anchor", Records: b1, HeadCount: 4, HeadHash: h1, AttestedCount: 1})
	}); err != nil {
		t.Fatal(err)
	}
	b2, h2 := recs(4, 1, h1)
	try := func(f func(tx *tx) error) error {
		return s.Atomic(ctx, func(x store.Tx) error { return f(x.(*tx)) })
	}
	// stale: was-hash is wrong
	if err := try(func(tx *tx) error {
		return tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "a", WasCount: 4, WasHash: "old", Records: b2, HeadCount: 5, HeadHash: h2, AttestedCount: 1})
	}); !errors.Is(err, store.ErrSyncStale) {
		t.Fatalf("stale: %v", err)
	}
	// backward: attested count falls
	if err := try(func(tx *tx) error {
		return tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "a", WasCount: 4, WasHash: h1, Records: b2, HeadCount: 5, HeadHash: h2, AttestedCount: 0})
	}); !errors.Is(err, store.ErrSyncBackward) {
		t.Fatalf("backward: %v", err)
	}
	// a failed batch left nothing behind
	if m, _ := s.SyncStream(ctx, "a"); m.HeadCount != 4 {
		t.Fatalf("head moved to %d", m.HeadCount)
	}
	// checkpoint attesting beyond the head is refused
	if err := try(func(tx *tx) error {
		_, err := tx.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: "a", Size: 4}, 99)
		return err
	}); !errors.Is(err, store.ErrSyncBackward) {
		t.Fatalf("attested past head: %v", err)
	}
	// a checkpoint is added once; its attested count only moves forward
	var added, again bool
	if err := try(func(tx *tx) (err error) {
		if added, err = tx.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: "a", Size: 4, Note: "n"}, 3); err != nil {
			return err
		}
		again, err = tx.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: "a", Size: 4, Note: "dup"}, 2)
		return err
	}); err != nil || !added || again {
		t.Fatalf("checkpoint idempotence: added=%v again=%v err=%v", added, again, err)
	}
	m, _ := s.SyncStream(ctx, "a")
	if m.AttestedCount != 3 {
		t.Fatalf("attested %d, want 3 (never lowered)", m.AttestedCount)
	}
	if cps, _ := s.SyncCheckpoints(ctx, "a", -1, 1000); len(cps) != 1 || cps[0].Note != "n" {
		t.Fatalf("duplicate checkpoint replaced the first: %+v", cps)
	}
	// duplicate attestation n keeps the first; attestations stay sorted
	if err := try(func(tx *tx) error {
		for i, n := range []int64{3, 1, 3} {
			a := store.SyncAttestation{Stream: "a", N: n, Note: fmt.Sprint("a", i)}
			if err := tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "a", WasCount: 4 + 0, WasHash: h1, HeadCount: 4, HeadHash: h1, AttestedCount: 3, Attestation: &a}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	atts, _ := s.SyncAttestations(ctx, "a", -1, 1000)
	if len(atts) != 2 || atts[0].N != 1 || atts[1].N != 3 || atts[1].Note != "a0" {
		t.Fatalf("attestations %+v", atts)
	}
	if n, _ := s.SyncNotes(ctx, "a", store.SyncNoteAttestation, 0, 2, 10); len(n) != 1 || n[0].Size != 1 {
		t.Fatalf("hi bound %v", n)
	}
	// replace the registration; diverge; then nothing more is written
	if err := try(func(tx *tx) error {
		if err := tx.ReplaceSyncRegistration(ctx, "a", []string{"k2"}, []string{"q/*"}, []string{"r/*"}); err != nil {
			return err
		}
		return tx.MarkSyncDiverged(ctx, "a")
	}); err != nil {
		t.Fatal(err)
	}
	m, _ = s.SyncStream(ctx, "a")
	if !m.Diverged || m.VKeys[0] != "k2" || m.Principals[0] != "q/*" || m.Readers[0] != "r/*" {
		t.Fatalf("after replace+diverge: %+v", m)
	}
	if err := try(func(tx *tx) error {
		return tx.AppendSyncBatch(ctx, store.SyncBatch{Stream: "a", WasCount: 4, WasHash: h1, Records: b2, HeadCount: 5, HeadHash: h2, AttestedCount: 3})
	}); !errors.Is(err, store.ErrSyncDiverged) {
		t.Fatalf("diverged batch: %v", err)
	}
	if err := try(func(tx *tx) error {
		_, err := tx.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: "a", Size: 9}, 0)
		return err
	}); !errors.Is(err, store.ErrSyncDiverged) {
		t.Fatalf("diverged checkpoint: %v", err)
	}
}

// A rolled-back transaction leaves a stream as it was.
func TestSyncRollback(t *testing.T) {
	s := New()
	t.Cleanup(s.Close)
	boom := errors.New("boom")
	if err := s.Atomic(ctx, func(x store.Tx) error {
		if err := x.(*tx).RegisterSyncStream(ctx, sstream("a")); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := s.SyncStream(ctx, "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rolled-back registration visible: %v", err)
	}
	if err := s.Atomic(ctx, func(x store.Tx) error { return x.(*tx).RegisterSyncStream(ctx, sstream("a")) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Atomic(ctx, func(x store.Tx) error {
		if err := x.(*tx).MarkSyncDiverged(ctx, "a"); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if m, _ := s.SyncStream(ctx, "a"); m.Diverged {
		t.Fatal("a rolled-back divergence stuck")
	}
}
