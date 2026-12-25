package ledger_test

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/jfillman/clearance/internal/ledger"
)

// Every entry of every tree size up to 70 has a proof that verifies, also from a tree that holds more entries.
func TestTreeProvesEveryEntryOfEverySize(t *testing.T) {
	entry := func(i int64) []byte {
		h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i)))
		return h[:]
	}
	const most = 70
	whole := ledger.NewTreeOf(most, entry)
	for size := int64(0); size <= most; size++ {
		tree := ledger.NewTreeOf(size, entry)
		if tree.Size() != size {
			t.Fatalf("size %d, want %d", tree.Size(), size)
		}
		root, err := tree.Root(size)
		if err != nil {
			t.Fatal(err)
		}
		for seq := int64(0); seq < size; seq++ {
			for _, from := range []*ledger.Tree{tree, whole} {
				path, err := from.Prove(seq, size)
				if err == nil {
					err = ledger.VerifyInclusion(seq, size, entry(seq), path, root)
				}
				if err != nil {
					t.Fatalf("entry %d of %d, from a tree of %d: %v", seq, size, from.Size(), err)
				}
			}
		}
	}
	if _, err := whole.Prove(3, most+1); err == nil {
		t.Error("a proof in a larger tree than is held")
	}
}
