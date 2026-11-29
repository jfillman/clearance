package syncverify

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// The tree is the ledger's (internal/ledger): entry i is the 32-byte hash of chain record i, the leaf hash of entry i
// is the RFC 6962 leaf hash of those 32 bytes, and the root is RFC 6962's. The code is github.com/transparency-dev/merkle
// (rfc6962, compact, proof), the same module the ledger imports for it.

var hasher = rfc6962.DefaultHasher

// Frontier is the RFC 6962 compact range of the first Count leaves: the at most log2(Count)+1 hashes of the perfect
// subtrees that make them up, left to right (the largest first, as github.com/transparency-dev/merkle/compact gives
// them). It is all a receiver needs to extend the tree and to recompute any later root without the earlier record
// hashes, which is how a stream that begins at an anchor (a held head with Count above 0) attests.
//
// The hashes are node hashes, not record hashes: a perfect subtree of one leaf is that leaf's RFC 6962 leaf hash.
type Frontier struct {
	Count  int64
	Hashes [][]byte
}

var rangeFactory = &compact.RangeFactory{Hash: hasher.HashChildren}

// rangeOf is the compact range a frontier states, which refuses a frontier whose number of hashes is not the number
// of subtrees Count leaves decompose into.
func rangeOf(f Frontier) (*compact.Range, error) {
	if f.Count < 0 {
		return nil, errors.New("syncverify: a frontier of a negative count")
	}
	for _, h := range f.Hashes {
		if len(h) != hasher.Size() {
			return nil, fmt.Errorf("syncverify: a frontier hash is %d bytes, want %d", len(h), hasher.Size())
		}
	}
	// The range keeps and rewrites the slice it is given, so it gets a copy: a Frontier stays what the caller holds.
	hs := make([][]byte, len(f.Hashes))
	for i, h := range f.Hashes {
		hs[i] = bytes.Clone(h)
	}
	return rangeFactory.NewRange(0, uint64(f.Count), hs)
}

// Validate checks that the frontier is one: its hashes are the subtrees the first Count leaves decompose into.
// That makes it foldable to a root. It cannot say the root is the right one: the first checkpoint above an anchor
// is what does, so a wrong frontier fails attestation loudly and never passes.
func (f Frontier) Validate() error {
	_, err := rangeOf(f)
	return err
}

// Root is the RFC 6962 root of the first Count leaves (the empty root for 0).
func (f Frontier) Root() ([]byte, error) {
	r, err := rangeOf(f)
	if err != nil {
		return nil, err
	}
	return rootOf(r)
}

func rootOf(r *compact.Range) ([]byte, error) {
	if r.End() == 0 {
		return hasher.EmptyRoot(), nil
	}
	return r.GetRootHash(nil)
}

// Accumulator extends a tree one chain-record hash at a time, holding only a frontier: O(log n) memory however long
// the stream. It is not safe for concurrent use.
type Accumulator struct{ r *compact.Range }

// NewAccumulator starts at a frontier (the zero Frontier is the empty tree: a stream that starts at genesis).
func NewAccumulator(f Frontier) (*Accumulator, error) {
	r, err := rangeOf(f)
	if err != nil {
		return nil, err
	}
	return &Accumulator{r: r}, nil
}

// Add appends the next chain record's hash (lowercase hex SHA-256).
func (a *Accumulator) Add(recordHash string) error {
	if !IsHash(recordHash) {
		return fmt.Errorf("syncverify: %q is not a record hash", recordHash)
	}
	b, _ := hex.DecodeString(recordHash)
	return a.r.Append(hasher.HashLeaf(b), nil)
}

// Count is how many leaves the tree holds.
func (a *Accumulator) Count() int64 { return int64(a.r.End()) }

// Root is the root of the tree so far.
func (a *Accumulator) Root() ([]byte, error) { return rootOf(a.r) }

// Frontier is a copy of the frontier of the tree so far.
func (a *Accumulator) Frontier() Frontier {
	hs := a.r.Hashes()
	out := make([][]byte, len(hs))
	for i, h := range hs {
		out[i] = bytes.Clone(h)
	}
	return Frontier{Count: int64(a.r.End()), Hashes: out}
}

// FrontierOf is the frontier of the tree over recordHashes (lowercase hex), the first len(recordHashes) records of a
// chain: what an admin pins for a stream that starts at an anchor.
func FrontierOf(recordHashes []string) (Frontier, error) {
	a, err := NewAccumulator(Frontier{})
	if err != nil {
		return Frontier{}, err
	}
	for _, h := range recordHashes {
		if err := a.Add(h); err != nil {
			return Frontier{}, err
		}
	}
	return a.Frontier(), nil
}

// Root is the RFC 6962 root of the tree that has f's leaves first and then recordHashes after them: with the zero
// Frontier it is the root over recordHashes alone, which for an anchored stream means the hashes held from the
// anchor on.
func Root(f Frontier, recordHashes []string) ([]byte, error) {
	a, err := NewAccumulator(f)
	if err != nil {
		return nil, err
	}
	for _, h := range recordHashes {
		if err := a.Add(h); err != nil {
			return nil, err
		}
	}
	return a.Root()
}

// VerifyConsistency checks an RFC 6962 consistency proof that the tree of size n with root rootN is a prefix of the
// tree of size m with root rootM. n is at least 1 (an empty tree is consistent with anything and proves nothing) and
// at most m; a proof of a size that cannot have one is ErrBadSizes, and one that does not link the roots is
// ErrBadProof (the proof's own message follows).
func VerifyConsistency(n, m int64, rootN, rootM []byte, hashes [][]byte) error {
	switch {
	case n < 1 || m < n:
		return fmt.Errorf("%w: %d to %d", ErrBadSizes, n, m)
	case len(rootN) != hasher.Size() || len(rootM) != hasher.Size():
		return fmt.Errorf("%w: a root is %d bytes", ErrBadProof, hasher.Size())
	case n == m && len(hashes) != 0:
		return fmt.Errorf("%w: sizes are equal and the proof is not empty", ErrBadProof)
	}
	for _, h := range hashes {
		if len(h) != hasher.Size() {
			return fmt.Errorf("%w: a proof hash is %d bytes", ErrBadProof, hasher.Size())
		}
	}
	if err := proof.VerifyConsistency(hasher, uint64(n), uint64(m), hashes, rootN, rootM); err != nil {
		return fmt.Errorf("%w: %v", ErrBadProof, err)
	}
	return nil
}

// DecodeHashes reads a proof or a frontier as the wire carries it: lowercase hex, 32 bytes each.
func DecodeHashes(hexes []string) ([][]byte, error) {
	out := make([][]byte, len(hexes))
	for i, s := range hexes {
		if !IsHash(s) {
			return nil, fmt.Errorf("syncverify: hash %d is not a lowercase hex SHA-256", i)
		}
		out[i], _ = hex.DecodeString(s)
	}
	return out, nil
}

// VerifyBinding is the check that binds a continuation to its sender (docs/sync.md, Binding): acc is the tree at the
// held head, with the batch's new records' hashes still to add (they are, here, in newHashes); the tree it makes ends at
// N = acc.Count() + len(newHashes). cp is a verified checkpoint of the sender's (VerifyCheckpointNote) at size M, and
// consistency is the RFC 6962 proof from N to M. The batch binds only when root(N) links to the signed root(M). Any
// failure is CodeBadProof, names no record, and stores nothing; acc is not changed.
func VerifyBinding(acc *Accumulator, newHashes []string, cp Checkpoint, consistency [][]byte) (n int64, f *Failure) {
	c, err := NewAccumulator(acc.Frontier())
	if err != nil {
		return 0, fail(0, -1, CodeBadProof, false, "the held frontier is not one")
	}
	for i, h := range newHashes {
		if err := c.Add(h); err != nil {
			return 0, fail(i, -1, CodeBadProof, false, "record %d has no hash to add", i)
		}
	}
	n = c.Count()
	if n > cp.Size {
		return n, fail(0, -1, CodeBadProof, false, "the batch ends at %d, past the checkpoint's size %d", n, cp.Size)
	}
	root, err := c.Root()
	if err != nil {
		return n, fail(0, -1, CodeBadProof, false, "the batch's root cannot be computed")
	}
	if err := VerifyConsistency(n, cp.Size, root, cp.Root, consistency); err != nil {
		return n, fail(0, -1, CodeBadProof, false, "the batch ending at %d does not link to the checkpoint of size %d: %v", n, cp.Size, err)
	}
	return n, nil
}
