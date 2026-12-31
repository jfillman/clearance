package packet_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/syncstream"
)

// The docs' table has every reason and no other, in the order of the code's list.
func TestReasonsAreThoseOfTheDocs(t *testing.T) {
	doc, err := os.ReadFile("../../docs/packet.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(doc), "| Code | When |\n")
	if !ok {
		t.Fatal("docs/packet.md has no table of codes")
	}
	table, _, _ = strings.Cut(table, "\n\n")
	var got []packet.Reason
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\|").FindAllStringSubmatch(table, -1) {
		got = append(got, packet.Reason(m[1]))
	}
	if !slices.Equal(got, packet.Reasons) {
		t.Fatalf("the docs list %q, the code %q", got, packet.Reasons)
	}
}

// attest pushes the records [from, to) with a partial attestation of them, bound to the checkpoint over every record.
func (s *sender) attest(st *memory.Store, from, to int64) {
	s.t.Helper()
	n := int64(len(s.recs))
	mt := testonly.New(rfc6962.DefaultHasher)
	for _, r := range s.recs {
		h, _ := hex.DecodeString(r.Hash)
		mt.AppendData(h)
	}
	nodes, err := mt.ConsistencyProof(uint64(to), uint64(n))
	if err != nil {
		s.t.Fatal(err)
	}
	var proof []string
	for _, h := range nodes {
		proof = append(proof, hex.EncodeToString(h))
	}
	b := store.SyncBatch{Stream: "site-a", WasCount: from, WasHash: s.recs[from-1].Hash, Records: s.recs[from:to], HeadCount: to,
		HeadHash: s.recs[to-1].Hash, Frontier: syncstream.Hex(s.front[to]), AttestedCount: to,
		Attestation: &store.SyncAttestation{Stream: "site-a", N: to, Note: s.checkpoint("site-a", n).Note, Proof: proof}}
	if err := st.Atomic(bg, func(tx store.Tx) error { return tx.(store.SyncWriter).AppendSyncBatch(bg, b) }); err != nil {
		s.t.Fatal(err)
	}
}

// stream_key_unlisted is for a stream whose one trouble is a key that is not registered now. The stored count may be part
// of that only when it is the largest size among the verified and the unlisted notes.
func TestReasonOfAStreamWithAnUnlistedKey(t *testing.T) {
	src, _ := labChain(t)
	old := newSender(t, src) // signs with the key that is dropped
	cur := newSender(t, src) // signs with the key that stays
	n := int64(len(old.recs))
	mid, late := n/2, n-2
	newOnly := []string{cur.vkey}
	rowOf := func(vkeys []string, attested int64) func(*store.SyncStream) {
		return func(s *store.SyncStream) { s.VKeys, s.AttestedCount = vkeys, attested }
	}
	// oldThenNew: a checkpoint of mid by the old key, and one of all by the new key.
	oldThenNew := func() *memory.Store {
		st := old.receiver(mid, mid)
		cur.push(st, "site-a", mid, n, n, cur.checkpoint("site-a", n))
		return st
	}
	// newThenOld: the other way round.
	newThenOld := func() *memory.Store {
		st := cur.receiver(mid, mid)
		old.push(st, "site-a", mid, n, n, old.checkpoint("site-a", n))
		return st
	}
	attested := func() *memory.Store {
		st := cur.receiver(mid, mid)
		old.attest(st, mid, late)
		return st
	}
	changed := func(f func(*store.SyncCheckpoint)) func([]store.SyncCheckpoint) []store.SyncCheckpoint {
		return func(cs []store.SyncCheckpoint) []store.SyncCheckpoint {
			cs = slices.Clone(cs)
			for i := range cs {
				f(&cs[i])
			}
			return cs
		}
	}
	noted := func(text string) func([]store.SyncAttestation) []store.SyncAttestation {
		return func(as []store.SyncAttestation) []store.SyncAttestation {
			as = slices.Clone(as)
			for i := range as {
				as[i].Note = text
			}
			return as
		}
	}
	root, err := old.tree.Root(n)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: "another-log", Size: uint64(n), Hash: root}.Marshal())}, old.sign)
	if err != nil {
		t.Fatal(err)
	}
	// What the dropped key signed about other records than the ones held.
	other := sha256.Sum256([]byte("other records"))
	contradicts, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: senderOrigin, Size: uint64(n), Hash: other[:]}.Marshal())}, old.sign)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		r        *meddled
		problems int
		want     packet.Reason
	}{
		// The key alone. The count of the first two is said to be wrong, and is what the unlisted note makes it.
		"one checkpoint":                    {&meddled{SyncReader: old.receiver(n, n), row: rowOf(newOnly, n)}, 2, packet.ReasonKeyUnlisted},
		"no key is registered at all":       {&meddled{SyncReader: old.receiver(n, n), row: rowOf(nil, n)}, 2, packet.ReasonKeyUnlisted},
		"a listed checkpoint after it":      {&meddled{SyncReader: oldThenNew(), row: rowOf(newOnly, n)}, 1, packet.ReasonKeyUnlisted},
		"a listed checkpoint before it":     {&meddled{SyncReader: newThenOld(), row: rowOf(newOnly, n)}, 2, packet.ReasonKeyUnlisted},
		"an attestation after a listed one": {&meddled{SyncReader: attested(), row: rowOf(newOnly, late)}, 2, packet.ReasonKeyUnlisted},

		// Nobody vouches for an unlisted note, so it is not compared with the records (docs/packet.md).
		"a checkpoint with another root": {&meddled{SyncReader: old.receiver(n, n), row: rowOf(newOnly, n), cps: changed(func(c *store.SyncCheckpoint) {
			c.Note, c.Root = string(contradicts), hex.EncodeToString(other[:])
		})}, 2, packet.ReasonKeyUnlisted},

		// The stored count is neither what was verified nor what the unlisted note makes it.
		"and a count too low":                         {&meddled{SyncReader: old.receiver(n, n), row: rowOf(newOnly, n-1)}, 2, packet.ReasonNotVerified},
		"and a count too high":                        {&meddled{SyncReader: old.receiver(n, mid), row: rowOf(newOnly, mid+1)}, 2, packet.ReasonNotVerified},
		"and a count between the two":                 {&meddled{SyncReader: newThenOld(), row: rowOf(newOnly, mid+1)}, 2, packet.ReasonNotVerified},
		"and the smaller, unlisted size as the count": {&meddled{SyncReader: oldThenNew(), row: rowOf(newOnly, mid)}, 2, packet.ReasonNotVerified},
		"an attestation and a wrong count":            {&meddled{SyncReader: attested(), row: rowOf(newOnly, late-1)}, 2, packet.ReasonNotVerified},

		// Another problem beside it.
		"and a wrong frontier": {&meddled{SyncReader: old.receiver(n, n), row: func(s *store.SyncStream) { s.VKeys, s.Frontier = newOnly, []string{} }},
			3, packet.ReasonNotVerified},
		"and a listed checkpoint that fails": {&meddled{SyncReader: oldThenNew(), row: rowOf(newOnly, n), cps: changed(func(c *store.SyncCheckpoint) {
			if c.Size == n {
				c.Root = strings.Repeat("0", 64)
			}
		})}, 3, packet.ReasonNotVerified},

		// Refused with the words of an unlisted key or like them, and not one.
		"a row that is not its note's": {&meddled{SyncReader: old.receiver(n, n), row: rowOf(newOnly, n),
			cps: changed(func(c *store.SyncCheckpoint) { c.Root = strings.Repeat("0", 64) })}, 2, packet.ReasonNotVerified},
		"a listed key's signature that is wrong": {&meddled{SyncReader: old.receiver(n, n), cps: changed(func(c *store.SyncCheckpoint) {
			c.Note = strings.Replace(c.Note, fmt.Sprintf("\n%d\n", n), fmt.Sprintf("\n%d\n", n-1), 1)
		})}, 2, packet.ReasonNotVerified},
		"no note at all": {&meddled{SyncReader: old.receiver(n, n), row: rowOf(newOnly, n),
			cps: changed(func(c *store.SyncCheckpoint) { c.Note = "stream_key_unlisted\n" })}, 2, packet.ReasonNotVerified},
		"an attestation with no note": {&meddled{SyncReader: attested(), row: rowOf(newOnly, late), atts: noted("stream_key_unlisted\n")},
			2, packet.ReasonNotVerified},
		"an attestation of another log": {&meddled{SyncReader: attested(), row: rowOf(newOnly, late), atts: noted(string(elsewhere))},
			2, packet.ReasonNotVerified},
		"a registered key of another log": {&meddled{SyncReader: old.receiver(n, n), row: rowOf([]string{otherKey(t, "another-log")}, n)},
			2, packet.ReasonNotVerified},
	} {
		t.Run(name, func(t *testing.T) {
			rep, err := syncstream.Verify(bg, c.r, "site-a")
			if err != nil || len(rep.Problems) != c.problems || len(rep.Kinds) != c.problems {
				t.Fatalf("%d problems and %d kinds, want %d: %q, %v", len(rep.Problems), len(rep.Kinds), c.problems, rep.Problems, err)
			}
			res, err := packet.BuildStream(bg, c.r, "site-a", params(t))
			if err == nil || res != nil {
				t.Fatal("a packet was made")
			}
			if got := packet.ReasonOf(err); got != c.want {
				t.Errorf("%s, want %s: %v", got, c.want, err)
			}
		})
	}
}

// cut fails every read of records from the nth on, and runs stop, when given, before it does.
type cut struct {
	store.SyncReader
	left int
	stop func()
}

func (c *cut) SyncRecords(ctx context.Context, id string, from int64, limit int) ([]store.SyncRecord, error) {
	if c.left--; c.left < 0 {
		if c.stop != nil {
			c.stop()
			return nil, ctx.Err()
		}
		return nil, io.ErrUnexpectedEOF
	}
	return c.SyncReader.SyncRecords(ctx, id, from, limit)
}

// What is not the stream's fault is "failed": a read that breaks off or is interrupted, while the stream is verified and
// while the packet is made, and what the caller asked for.
func TestReasonOfWhatIsNotTheStreams(t *testing.T) {
	src, _ := labChain(t)
	snd := newSender(t, src)
	n := int64(len(snd.recs))
	st := snd.receiver(n, n)
	for left := range 3 { // the records and the one past the head for the verification, the records again for the packet
		if _, err := packet.BuildStream(bg, &cut{SyncReader: st, left: left}, "site-a", params(t)); !errors.Is(err, io.ErrUnexpectedEOF) || packet.ReasonOf(err) != packet.ReasonFailed {
			t.Errorf("read %d broke off: %s: %v", left, packet.ReasonOf(err), err)
		}
		ctx, cancel := context.WithCancel(bg)
		if _, err := packet.BuildStream(ctx, &cut{SyncReader: st, left: left, stop: cancel}, "site-a", params(t)); !errors.Is(err, context.Canceled) || packet.ReasonOf(err) != packet.ReasonFailed {
			t.Errorf("read %d was interrupted: %s: %v", left, packet.ReasonOf(err), err)
		}
		cancel()
	}
	p := params(t)
	p.LogKeys = []string{otherKey(t, senderOrigin)}
	if _, err := packet.BuildStream(bg, st, "site-a", p); err == nil || packet.ReasonOf(err) != packet.ReasonFailed {
		t.Errorf("the caller's own log keys: %s: %v", packet.ReasonOf(err), err)
	}
	p = params(t)
	p.Mappings = []string{"stream_diverged"}
	if _, err := packet.BuildStream(bg, st, "site-a", p); err == nil || packet.ReasonOf(err) != packet.ReasonFailed {
		t.Errorf("an unknown mapping: %s: %v", packet.ReasonOf(err), err)
	}
}
