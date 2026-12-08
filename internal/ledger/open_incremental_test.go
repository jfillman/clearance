package ledger_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/transparency-dev/tessera/api/layout"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

// recordingChain remembers the lowest chain seq read through Records since the last reset.
type recordingChain struct {
	ledger.Chain
	mu  sync.Mutex
	low int64
}

func newRecording(c ledger.Chain) *recordingChain { return &recordingChain{Chain: c, low: -1} }

func (r *recordingChain) reset() { r.mu.Lock(); r.low = -1; r.mu.Unlock() }

func (r *recordingChain) lowest() int64 { r.mu.Lock(); defer r.mu.Unlock(); return r.low }

func (r *recordingChain) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	r.mu.Lock()
	if r.low < 0 || from < r.low {
		r.low = from
	}
	r.mu.Unlock()
	return r.Chain.Records(ctx, from, limit)
}

// FS-6: with a verified checkpoint's count the start audits the volume's entries only from that count and does not recompute the
// witnessed root from every leaf, so it reads only the new records; without one it reads from record 0 as before.
func TestOpenReadsOnlyRecordsAfterTheVerifiedCount(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 10)
	s, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "10 witnessed", witnessedAll(s, st))
	closeSvc(t, s)
	appendN(t, st, "b", 3)

	rec := newRecording(st)
	cfg := lab.config(dir, logKey(k))
	cfg.Log.AuditFrom = 10
	s2, err := ledger.Open(bg, cfg, rec, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if got := rec.lowest(); got != 10 {
		t.Fatalf("a start from a checkpoint of 10 read from record %d, want 10", got)
	}
	run(t, s2, "13 witnessed", witnessedAll(s2, st))
	closeSvc(t, s2)

	rec.reset() // the probe is not vacuous: the same start without the count reads the chain from 0
	s3, err := ledger.Open(bg, lab.config(dir, logKey(k)), rec, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s3)
	if got := rec.lowest(); got != 0 {
		t.Fatalf("a start without a verified count read from record %d, want 0", got)
	}
}

// An altered entry below the verified count is not looked at by the start; the background pass (Service.VerifyAgainstChain) finds it.
func TestBackgroundAuditFindsAnAlteredEntryTheStartSkipped(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 10)
	s, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "10 witnessed", witnessedAll(s, st))
	closeSvc(t, s)

	bad := tampered{Chain: st, seq: 6, hash: strings.Repeat("ab", 32)}
	cfg := lab.config(dir, logKey(k))
	cfg.Log.AuditFrom = 10
	s2, err := ledger.Open(bg, cfg, bad, st, nil, quiet())
	if err != nil {
		t.Fatalf("the start must not read below the verified count: %v", err)
	}
	defer closeSvc(t, s2)
	var ar *ledger.AlteredRow
	if err := s2.VerifyAgainstChain(bg); !errors.As(err, &ar) || ar.Seq != 6 {
		t.Fatalf("the background audit: %v", err)
	}
}

// A chain that no longer hashes to the root a witness signed: the start (from a checkpoint) does not recompute it, the
// background pass does and answers ErrRootMismatch. A clean chain passes.
func TestBackgroundAuditFindsARootMismatchTheStartSkipped(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 10)
	s, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "10 witnessed", witnessedAll(s, st))
	closeSvc(t, s)
	held, _ := st.LedgerCheckpoint(bg)

	cfg := lab.config(dir, logKey(k))
	cfg.Log.AuditFrom = 10
	s2, err := ledger.Open(bg, cfg, st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	closeSvc(t, s2)
	s3, err := ledger.Open(bg, cfg, st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if err := s3.VerifyAgainstChain(bg); err != nil {
		t.Fatalf("a clean ledger fails the background audit: %v", err)
	}
	closeSvc(t, s3)

	forked := held
	forked.Root = strings.Repeat("0", 64)
	s4, err := ledger.Open(bg, cfg, st, &fixedLedger{forked}, nil, quiet())
	if err != nil {
		t.Fatalf("the start must not recompute the witnessed root from the leaves: %v", err)
	}
	defer closeSvc(t, s4)
	if err := s4.VerifyAgainstChain(bg); !errors.Is(err, ledger.ErrRootMismatch) {
		t.Fatalf("want ErrRootMismatch, got %v", err)
	}
}

// ErrChainBehind stays a refusal at the start, whatever the verified count.
func TestChainBehindStillRefusesAtStartFromACheckpoint(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 10)
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "10 witnessed", witnessedAll(s, st))
	closeSvc(t, s)
	held, _ := st.LedgerCheckpoint(bg)

	short := newChain(t)
	appendN(t, short, "a", 4)
	cfg := lab.config(logDir(t), logKey(k))
	cfg.Log.AuditFrom = 4
	rec := newRecording(short)
	if _, err := ledger.Open(bg, cfg, rec, &fixedLedger{held}, nil, quiet()); !errors.Is(err, ledger.ErrChainBehind) {
		t.Fatalf("want ErrChainBehind, got %v", err)
	}
	if rec.lowest() != -1 {
		t.Fatal("the refusal read records: it must be O(1)")
	}
}

// hookChain runs fn once, on the first chain read after arm, as the pass is under way.
type hookChain struct {
	ledger.Chain
	mu    sync.Mutex
	armed bool
	fn    func()
}

func (h *hookChain) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	h.mu.Lock()
	fn := h.fn
	if h.armed {
		h.armed = false
	} else {
		fn = nil
	}
	h.mu.Unlock()
	if fn != nil {
		fn()
	}
	return h.Chain.Records(ctx, from, limit)
}

// A chain, ledger and witnessed checkpoint that advance while the background pass runs are normal: the pass compares one
// consistent point and finds nothing.
func TestBackgroundAuditIgnoresGrowthDuringThePass(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 10)
	hc := &hookChain{Chain: st}
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), hc, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)
	run(t, s, "10 witnessed", witnessedAll(s, st))

	hc.mu.Lock()
	hc.armed = true
	hc.fn = func() {
		appendN(t, st, "b", 5)
		run(t, s, "15 witnessed during the pass", witnessedAll(s, st))
	}
	hc.mu.Unlock()
	if err := s.VerifyAgainstChain(bg); err != nil {
		t.Fatalf("growth during the pass is not a finding: %v", err)
	}
	if cp, _ := st.LedgerCheckpoint(bg); cp.Size != 15 {
		t.Fatalf("the hook did not advance the witnessed checkpoint: %d", cp.Size)
	}
	if err := s.VerifyAgainstChain(bg); err != nil {
		t.Fatalf("the next pass: %v", err)
	}
}

// A persisted hash tile that is inconsistent with the volume's entries: a start from a checkpoint extends the volume over it
// without the root over every leaf, and the background pass compares the volume's root, from its tiles, with the chain's and
// answers ErrRootMismatch for the size it audited. The same volume with its tile intact passes.
func TestBackgroundAuditFindsAnInconsistentHashTile(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 10)
	s, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "10 witnessed", witnessedAll(s, st))
	closeSvc(t, s)

	cfg := lab.config(dir, logKey(k))
	cfg.Log.AuditFrom = 10
	clean, err := ledger.Open(bg, cfg, st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if err := clean.VerifyAgainstChain(bg); err != nil { // the probe is not vacuous: the intact tile passes
		t.Fatalf("an intact volume fails the background audit: %v", err)
	}
	closeSvc(t, clean)

	tile := filepath.Join(dir, layout.TilePath(0, 0, 10))
	raw, err := os.ReadFile(tile)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff // leaf 0's hash in the level-0 tile; the entry bundle is untouched
	if err := os.WriteFile(tile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	appendN(t, st, "b", 3)

	s2, err := ledger.Open(bg, cfg, st, st, nil, quiet())
	if err != nil {
		t.Fatalf("the start from a checkpoint must not compute the root over every leaf: %v", err)
	}
	defer closeSvc(t, s2)
	if n, _ := s2.Log().Size(bg); n != 13 {
		t.Fatalf("the start did not extend the volume: %d", n)
	}
	err = s2.VerifyAgainstChain(bg)
	var f *ledger.Finding
	if !errors.Is(err, ledger.ErrRootMismatch) || !errors.As(err, &f) || f.Size != 13 {
		t.Fatalf("want ErrRootMismatch for the 13 records audited, got %v", err)
	}
}

// cutChain is a chain that loses every record from n on once n is set (a truncation or an older restore after the start).
type cutChain struct {
	ledger.Chain
	mu sync.Mutex
	n  int64 // -1: the whole chain
}

func (c *cutChain) cut() int64 { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

func (c *cutChain) Head(ctx context.Context) (int64, string, error) {
	if n := c.cut(); n >= 0 {
		return n - 1, "", nil
	}
	return c.Chain.Head(ctx)
}

func (c *cutChain) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	n := c.cut()
	if n >= 0 && from >= n {
		return nil, nil
	}
	if n >= 0 && from+int64(limit) > n {
		limit = int(n - from)
	}
	return c.Chain.Records(ctx, from, limit)
}

// A chain that loses records under the volume after the start is ErrChainBehind in the background pass, not a failed read.
func TestBackgroundAuditClassifiesAShorterChain(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	appendN(t, st, "a", 10)
	cc := &cutChain{Chain: st, n: -1}
	s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), cc, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)
	run(t, s, "10 witnessed", witnessedAll(s, st))

	cc.mu.Lock()
	cc.n = 4
	cc.mu.Unlock()
	err = s.VerifyAgainstChain(bg)
	var f *ledger.Finding
	if !errors.Is(err, ledger.ErrChainBehind) || !errors.As(err, &f) || f.Size != 10 {
		t.Fatalf("want ErrChainBehind for the volume's 10 records, got %v", err)
	}
}
