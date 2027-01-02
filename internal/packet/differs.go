package packet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/statement"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// carriedRecords are the records a packet carries, for a build that is compared with it. The build stops at the first
// record that does not fit. It has no disk, so what other builds put in a file is in memory (newMemTempFile):
//
//   - the records from the window's first to its last, which the packet carries too, and the later ones it needs: no more
//     than about the packet.
//   - the records chain.take marks to look at again (look), wherever they stand: every close of a break-glass window and every
//     recipient's key that the core recorded as revoked, which an admin does, one record each. An assessment, resolution or
//     verification about itself or a later record would be one too, but the core's routes refuse it, and this chain is the core's own.
//
// What grows with the chain is what every build has of it, 9 bytes for each record from the window's first on (index, flags) and
// an entry for each change (state), and one byte more for each record after the window's last. The hashes of the chain's records
// and the tree over them, which a build that makes a packet holds for its proofs, are not kept: no statement is made of the
// proofs, and the tree's root at the checkpoint is worked out as the records pass (tree).
type carriedRecords struct {
	hashes  map[int64]string // of the packet's own records, by seq
	size    int64            // the records the packet's checkpoint covers; 0 for none
	tree    *syncverify.Accumulator
	last    int64 // the last record of its window, as the packet says; -1 for none
	matched int
}

// notThePacket is what a record or a figure of the chain says against the packet.
type notThePacket string

func (e notThePacket) Error() string { return string(e) }

// take compares the chain's next record with the packet. started is true once the window's first record was read.
func (a *carriedRecords) take(seq int64, hash []byte, inWindow, started bool) error {
	h := hex.EncodeToString(hash)
	if seq < a.size {
		if err := a.tree.Add(h); err != nil {
			return err
		}
	}
	got, carried := a.hashes[seq]
	switch {
	case carried && got != h:
		return notThePacket(fmt.Sprintf("the packet's record %d is not this chain's", seq))
	case carried:
		a.matched++
	case inWindow:
		return notThePacket(fmt.Sprintf("record %d is of the packet's period and the packet does not carry it", seq))
	case started && seq <= a.last:
		return notThePacket(fmt.Sprintf("record %d is between the first and the last of the packet's period and the packet does not carry it", seq))
	}
	if inWindow && seq > a.last {
		return notThePacket(fmt.Sprintf("record %d is of the packet's period and comes after the last one the packet names (%d)", seq, a.last))
	}
	return nil
}

// root is the root of the tree over the chain's first size records, for the size of the packet's checkpoint.
func (a *carriedRecords) root(size int64) ([]byte, error) {
	if n := a.tree.Count(); size != n {
		return nil, fmt.Errorf("packet: a checkpoint over %d records, the tree holds %d", size, n)
	}
	return a.tree.Root()
}

// Differs builds the packet in b again from the chain in r, as that was when the packet was made, and says how b is not that
// packet: nothing when it is. What is compared is what a statement is made of (statement.Differs), and the records: each
// carried one is the chain's, and none from the first to the last of the period is left out. The words of the packet are
// not compared, so a packet an older release made is not held to this release's sentences.
//
// err is a chain that could not be read or does not verify: then nothing is known of b. The build uses no disk.
func Differs(ctx context.Context, r recordReader, b *Bundle) (why []string, err error) {
	var pk struct {
		Header Header `json:"header"`
	}
	raw := b.Files["packet.json"]
	if json.Unmarshal(raw, &pk) != nil {
		return []string{"packet.json is not readable"}, nil
	}
	h := pk.Header
	from, e1 := time.Parse(time.RFC3339, h.From)
	to, e2 := time.Parse(time.RFC3339, h.To)
	now, e3 := time.Parse(time.RFC3339, h.GeneratedAt)
	switch {
	case e1 != nil || e2 != nil || e3 != nil:
		return []string{"the header's from, to and generated_at are not RFC 3339 times"}, nil
	case h.Chain.Stream != nil:
		return []string{"it says it is of a mirrored stream, and this chain is not that stream"}, nil
	case h.Chain.Count < 1:
		return []string{"it names no chain"}, nil
	}
	recs, err := statement.RecordsOf(b.Files[FileRecords])
	if err != nil {
		return []string{err.Error()}, nil
	}
	tree, err := syncverify.NewAccumulator(syncverify.Frontier{})
	if err != nil {
		return nil, err
	}
	a := &carriedRecords{hashes: make(map[int64]string, len(recs)), last: h.Chain.LastSeq, tree: tree}
	if cp := b.Meta.Checkpoint; cp != nil {
		a.size = cp.Size
	}
	for _, rec := range recs {
		a.hashes[rec.Seq] = rec.Hash
	}
	if len(a.hashes) != len(recs) {
		return []string{"it carries a record twice"}, nil
	}
	p := Params{From: from, To: to, Now: now, View: h.View, App: h.Filter.App, Env: h.Filter.Env, Cluster: h.Filter.Cluster, against: a}
	if h.ScopesNamed {
		p.Scopes = h.Scopes
	}
	src := &chainAsOf{r: r, count: h.Chain.Count, cp: b.Meta.Checkpoint, note: b.Files[FileCheckpoint]}
	res, err := Build(ctx, src, p)
	if err != nil {
		var not notThePacket
		var broken recordError
		switch {
		case errors.As(err, &not):
			return []string{not.Error()}, nil
		case src.err != nil || ctx.Err() != nil || errors.As(err, &broken):
			return nil, err
		}
		return []string{strings.TrimPrefix(err.Error(), "packet: ")}, nil
	}
	defer res.Close() //nolint:errcheck // it is in memory

	if c := res.Packet.Header.Chain; c.Count != h.Chain.Count || c.Head != h.Chain.Head {
		why = append(why, fmt.Sprintf("the chain's first %d records do not end in the head it names", h.Chain.Count))
	}
	if n := len(a.hashes) - a.matched; n > 0 {
		why = append(why, fmt.Sprintf("it carries %d record(s) from after the chain it names", n))
	}
	again, err := json.Marshal(res.Packet)
	if err != nil {
		return nil, err
	}
	parts, err := statement.Differs(raw, again)
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		why = append(why, "its "+part+" are not what the chain's records give")
	}
	return why, nil
}

// chainAsOf is a chain as it was at a count of records, with the checkpoint the packet stood on. Build compares that
// checkpoint's root with the root of the chain's own records.
type chainAsOf struct {
	r     recordReader
	count int64
	cp    *CheckpointRef
	note  []byte
	err   error // the first failure to read
}

func (s *chainAsOf) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	if from >= s.count {
		return nil, nil
	}
	recs, err := s.r.Records(ctx, from, int(min(int64(limit), s.count-from)))
	if err != nil {
		s.err = err
	}
	return recs, err
}

// Attestation: no statement is made of the attestations, so the build is not given them.
func (s *chainAsOf) Attestation(context.Context, string) (store.Attestation, error) {
	return store.Attestation{}, store.ErrNotFound
}

func (s *chainAsOf) LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error) {
	if s.cp == nil {
		return store.LedgerCheckpoint{}, store.ErrNotFound
	}
	return store.LedgerCheckpoint{Origin: s.cp.Origin, Size: s.cp.Size, Root: s.cp.Root, Note: s.note}, nil
}
