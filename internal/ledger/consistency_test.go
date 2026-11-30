package ledger_test

import (
	"errors"
	"testing"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// ConsistencyTo proves every earlier size is a prefix of the latest signed checkpoint, and the proof verifies with the
// receiver's own check against roots computed from the chain.
func TestConsistencyToTheLatestCheckpoint(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	s, err := ledger.Open(bg, lab.config(t.TempDir(), logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)
	if _, err := s.Log().ConsistencyTo(bg, 1); !errors.Is(err, ledger.ErrNoCheckpoint) {
		t.Fatalf("before any checkpoint: %v", err)
	}
	appendN(t, st, "a", 21)
	run(t, s, "21 records witnessed", witnessedAll(s, st))

	sizes := []int64{1, 2, 7, 8, 13, 20, 21}
	roots, err := ledger.Roots(bg, st, sizes...)
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range sizes {
		c, err := s.Log().ConsistencyTo(bg, n)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if c.From != n || c.Checkpoint.Size != 21 || len(c.Checkpoint.Note) == 0 {
			t.Fatalf("n=%d: %+v", n, c)
		}
		if _, err := s.Log().ParseCheckpoint(c.Checkpoint.Note); err != nil {
			t.Fatalf("n=%d: the note does not verify: %v", n, err)
		}
		if (n == 21) != (len(c.Hashes) == 0) {
			t.Fatalf("n=%d: %d proof hashes", n, len(c.Hashes))
		}
		if err := syncverify.VerifyConsistency(n, c.Checkpoint.Size, roots[i], c.Checkpoint.Root, c.Hashes); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
	for _, n := range []int64{0, -1, 22} {
		if _, err := s.Log().ConsistencyTo(bg, n); err == nil {
			t.Fatalf("n=%d: a proof was built for a size that has none", n)
		}
	}
}
