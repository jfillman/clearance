// Package syncstream reads a mirrored stream (docs/sync.md, C-25) back from the store and checks it: the chain from the
// anchor, the roots of the sender's checkpoints and the consistency proofs of the partial attestations, from the stored
// rows and the registered keys alone. The receiver uses its helpers to recompute a root from what it holds, and
// `clearance verify --stream` and `clearance chain verify --stream` use Verify on a database, so the answer a receiver
// gives and the answer an auditor gets are one code path.
package syncstream

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	f_log "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// pageSize is how many records or hashes one read takes: memory stays at one page however long the stream.
const pageSize = 1000

// notePageSize is how many checkpoints or attestations one read takes, so no one statement grows with the stream.
const notePageSize = 500

// allByKey reads every row of a keyed list, a page at a time.
func allByKey[T any](ctx context.Context, id string, page func(context.Context, string, int64, int) ([]T, error), key func(T) int64) ([]T, error) {
	var out []T
	for after := int64(-1); ; {
		rows, err := page(ctx, id, after, notePageSize)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < notePageSize {
			return out, nil
		}
		after = key(rows[len(rows)-1])
	}
}

// FrontierOf reads a frontier as the store keeps it (hex node hashes) for the first count leaves.
func FrontierOf(count int64, hexes []string) (syncverify.Frontier, error) {
	hs, err := syncverify.DecodeHashes(hexes)
	if err != nil {
		return syncverify.Frontier{}, err
	}
	f := syncverify.Frontier{Count: count, Hashes: hs}
	if err := f.Validate(); err != nil {
		return syncverify.Frontier{}, err
	}
	return f, nil
}

// Hex is a frontier as the store keeps it.
func Hex(f syncverify.Frontier) []string {
	out := make([]string, len(f.Hashes))
	for i, h := range f.Hashes {
		out[i] = hex.EncodeToString(h)
	}
	return out
}

// Held is the accumulator of a stream's held head: its frontier, extended by nothing. It is O(log n) state, so the
// receiver rebuilds it from the stream row and not from the records.
func Held(s store.SyncStream) (*syncverify.Accumulator, error) {
	f, err := FrontierOf(s.HeadCount, s.Frontier)
	if err != nil {
		return nil, fmt.Errorf("the stream's frontier is not one: %w", err)
	}
	return syncverify.NewAccumulator(f)
}

// RootAt is the RFC 6962 root of the first size leaves of the stream: the head's from its frontier, the anchor's from
// the anchor's frontier, and any size between from the anchor's frontier extended by the held hashes. A size outside
// [anchor, head] is an error.
func RootAt(ctx context.Context, r store.SyncReader, s store.SyncStream, size int64) ([]byte, error) {
	switch {
	case size < s.AnchorCount || size > s.HeadCount:
		return nil, fmt.Errorf("syncstream: size %d is outside the stream's %d to %d", size, s.AnchorCount, s.HeadCount)
	case size == s.HeadCount:
		a, err := Held(s)
		if err != nil {
			return nil, err
		}
		return a.Root()
	}
	f, err := FrontierOf(s.AnchorCount, s.AnchorFrontier)
	if err != nil {
		return nil, fmt.Errorf("the stream's anchor frontier is not one: %w", err)
	}
	a, err := syncverify.NewAccumulator(f)
	if err != nil {
		return nil, err
	}
	for from := s.AnchorCount; from < size; {
		to := min(size, from+pageSize)
		hs, err := r.SyncHashes(ctx, s.ID, from, to)
		if err != nil {
			return nil, err
		}
		if int64(len(hs)) != to-from {
			return nil, fmt.Errorf("syncstream: the stream holds %d of the %d hashes asked for from %d", len(hs), to-from, from)
		}
		for _, h := range hs {
			if err := a.Add(h); err != nil {
				return nil, err
			}
		}
		from = to
	}
	return a.Root()
}

// Head is a stream's held head: how many records it holds and the hash of the last.
type Head struct {
	Count int64  `json:"count"`
	Hash  string `json:"hash"`
}

// CheckpointInfo is the last verified checkpoint a stream state reports.
type CheckpointInfo struct {
	Size       int64  `json:"size"`
	Root       string `json:"root"`
	ReceivedAt string `json:"received_at"`
}

// State is GET /v1/sync/streams/{id}: the state a sender resumes from.
type State struct {
	Stream        string          `json:"stream"`
	Head          Head            `json:"head"`
	AttestedCount int64           `json:"attested_count"`
	Checkpoint    *CheckpointInfo `json:"checkpoint"`
	Binding       string          `json:"binding"`
	Diverged      bool            `json:"diverged,omitempty"`
	// UnknownKinds is always empty in this version: the receiver holds a record of any kind as claimed data and keeps no
	// per-kind schema registry for mirrored records.
	UnknownKinds []string `json:"unknown_kinds"`
	// Witness is what the receiver found when it re-verified the witness cosignatures on the checkpoints and attestations it
	// holds (C-25a). Absent when the receiver has no witness keys configured, and on the read API, which has none.
	Witness *WitnessState `json:"witness,omitempty"`
}

// The statuses of WitnessState.
const (
	WitnessVerified = "verified" // every held checkpoint and attestation note satisfies the configured witness keys
	WitnessFailing  = "failing"  // at least one stored note does not
	WitnessPartial  = "partial"  // some notes are not checked yet and none checked failed (the per-read budget)
	WitnessNone     = "none"     // the stream holds no checkpoint or attestation
)

// WitnessState is a stream's witness-cosignature status: counts and the places that fail, never a note.
type WitnessState struct {
	Status   string `json:"status"`
	Required int    `json:"required"` // distinct witnesses that must have cosigned
	Checked  int    `json:"checked"`
	Total    int    `json:"total"`
	// FailingCount is how many stored notes fail; Failing names up to MaxWitnessFailing of them.
	FailingCount int              `json:"failing_count"`
	Failing      []WitnessFailure `json:"failing"`
}

// MaxWitnessFailing bounds WitnessState.Failing.
const MaxWitnessFailing = 16

// WitnessFailure names a stored note that fails: a checkpoint by its size, an attestation by its n.
type WitnessFailure struct {
	Kind string `json:"kind"` // checkpoint or attestation
	Size int64  `json:"size"`
}

// StateOf builds the state a stream row and its last checkpoint give.
func StateOf(st store.SyncStream, last *store.SyncCheckpoint) State {
	out := State{Stream: st.ID, Head: Head{Count: st.HeadCount, Hash: st.HeadHash}, AttestedCount: st.AttestedCount,
		Binding: st.Binding, Diverged: st.Diverged, UnknownKinds: []string{}}
	if last != nil {
		out.Checkpoint = &CheckpointInfo{Size: last.Size, Root: last.Root, ReceivedAt: last.ReceivedAt.UTC().Format("2006-01-02T15:04:05Z")}
	}
	return out
}

// MayUse says whether a caller is one of the stream's registered principals or readers (a glob match) or an admin: the
// check the reads of a stream make before a row is returned. It never lets a caller write: a write checks the principals
// alone.
func MayUse(principal string, st store.SyncStream, admins []string) bool {
	return pycompat.MatchAny(principal, admins) || pycompat.MatchAny(principal, st.Principals) || pycompat.MatchAny(principal, st.Readers)
}

// Denied is a caller that may not read a stream: 403 for a caller that is neither one of the stream's principals or readers
// nor an admin, whether or not the stream exists (so the route is no oracle for which streams exist), 404 for an admin and an
// unknown stream. A zero status is no refusal.
type Denied struct {
	Status  int
	Message string
}

// Authorize reads a stream for a caller. A refusal is a Denied with a status; an error is a read that failed.
func Authorize(ctx context.Context, rd store.SyncReader, principal string, admins []string, id string) (store.SyncStream, Denied, error) {
	st, err := rd.SyncStream(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if pycompat.MatchAny(principal, admins) {
			return st, Denied{404, "the stream is not registered here"}, nil
		}
		return st, Denied{403, principal + " may not read this stream"}, nil
	case err != nil:
		return st, Denied{}, err
	case !MayUse(principal, st, admins):
		return st, Denied{403, principal + " may not read this stream"}, nil
	}
	return st, Denied{}, nil
}

// StateFor reads a stream's state for a caller (the core's route and the read API share it).
//
// The last checkpoint is read before the stream row: a batch that commits between the two reads can only make the head
// newer than the checkpoint, never older, so the answer is never a head behind a checkpoint no committed stream has.
func StateFor(ctx context.Context, rd store.SyncReader, principal string, admins []string, id string) (State, int, string, error) {
	var last *store.SyncCheckpoint
	if c, err := rd.LatestSyncCheckpoint(ctx, id); err == nil {
		last = &c
	} else if !errors.Is(err, store.ErrNotFound) {
		return State{}, 0, "", err
	}
	st, d, err := Authorize(ctx, rd, principal, admins, id)
	if err != nil || d.Status != 0 {
		return State{}, d.Status, d.Message, err
	}
	return StateOf(st, last), 0, "", nil
}

// Report is what Verify found. Problems is empty when every check passed.
type Report struct {
	Stream  string
	Origin  string
	Binding string
	// Count and Head are the head the replay reached; AnchorCount where the stream starts.
	Count       int64
	Head        string
	AnchorCount int64
	// Attested is the count rebuilt from the stored rows (the larger of every verified attestation's n and checkpoint's
	// size); Cached is the stream row's own.
	Attested     int64
	Cached       int64
	Checkpoints  int
	Attestations int
	Diverged     bool
	// ChainOK says the records replayed from the anchor to the head the stream row names, and that the row's frontier is
	// theirs: the chain half of Verify, before any checkpoint is looked at.
	ChainOK  bool
	Problems []string
	// Kinds has the kind of each of Problems, in the same order.
	Kinds []ProblemKind
	// Row is the stream's row as read at the start: the head the checks are bounded to. Newest is the sender's newest
	// checkpoint held in full that verified, nil when there is none. Both mean nothing unless OK.
	Row    store.SyncStream
	Newest *store.SyncCheckpoint
}

// OK says whether every check passed.
func (r Report) OK() bool { return len(r.Problems) == 0 }

// ProblemKind is what a problem comes from, for a caller that must not read the sentence.
type ProblemKind int

const (
	// ProblemOther is every problem that is not one of the kinds below.
	ProblemOther ProblemKind = iota
	// ProblemKeyUnlisted is a checkpoint or attestation signed by no key that is registered now, so it was not checked, or a
	// cached attested count that is right when those notes count.
	ProblemKeyUnlisted
)

// OnlyKeysUnlisted says whether there are problems and each is a ProblemKeyUnlisted.
func (r Report) OnlyKeysUnlisted() bool {
	return len(r.Problems) > 0 && len(r.Kinds) == len(r.Problems) &&
		!slices.ContainsFunc(r.Kinds, func(k ProblemKind) bool { return k != ProblemKeyUnlisted })
}

func (r *Report) problem(format string, a ...any) { r.problemOf(ProblemOther, format, a...) }

func (r *Report) problemOf(k ProblemKind, format string, a ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, a...))
	r.Kinds = append(r.Kinds, k)
}

// unlistedNote reads a note of the stream's that syncverify.VerifyCheckpointNote refused. ok says that the one thing wrong
// with it is its key: it is a checkpoint of the stream's origin, and no signature on it is by a registered key. What it
// says is then as claimed, checked by nothing. syncverify has one code for every such failure, so this looks again.
func unlistedNote(raw string, s store.SyncStream) (cp f_log.Checkpoint, ok bool) {
	if len(raw) > syncverify.CeilingMaxNoteBytes {
		return cp, false
	}
	var vs []note.Verifier
	for _, k := range s.VKeys {
		v, err := note.NewVerifier(k)
		if err != nil || v.Name() != s.Origin {
			return cp, false // the registration is wrong, not the note's key
		}
		vs = append(vs, v)
	}
	_, err := note.Open([]byte(raw), note.VerifierList(vs...))
	var unverified *note.UnverifiedNoteError // a registered key's signature that is wrong is another error
	if !errors.As(err, &unverified) {
		return cp, false
	}
	_, err = cp.Unmarshal([]byte(unverified.Note.Text))
	return cp, err == nil && cp.Origin == s.Origin
}

// Verify replays a stored stream from its anchor and checks everything the receiver stored, from the rows and the
// registered keys alone, never from the cached attested count:
//
//   - the chain: every record is canonical as stored, links to the one before it (evidence's own verifier), and its hash
//     column is its hash;
//   - the head and the frontier the stream row caches are what the records give;
//   - every stored checkpoint's note verifies against the registered keys and origin, names its size, and its root is the
//     root recomputed over the held hashes;
//   - every stored attestation's note verifies, and its consistency proof links the root of the first n held hashes to
//     the note's signed root;
//   - the attested count is rebuilt as the largest of those n and sizes and compared with the cached one.
//
// Every check is bounded to the head the stream row names when it is first read: what a write commits meanwhile is left
// out, so it neither fails the check nor changes what it found.
//
// An error is a read that failed; a check that failed is a Problem.
func Verify(ctx context.Context, r store.SyncReader, id string) (Report, error) {
	s, err := r.SyncStream(ctx, id)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Stream: s.ID, Origin: s.Origin, Binding: s.Binding, AnchorCount: s.AnchorCount, Cached: s.AttestedCount, Diverged: s.Diverged,
		Count: s.AnchorCount, Head: s.AnchorHash, Row: s}
	cps, err := allByKey(ctx, id, r.SyncCheckpoints, func(c store.SyncCheckpoint) int64 { return c.Size })
	if err != nil {
		return rep, err
	}
	atts, err := allByKey(ctx, id, r.SyncAttestations, func(a store.SyncAttestation) int64 { return a.N })
	if err != nil {
		return rep, err
	}
	// A row the first read of the stream does not account for is left out only when the stream's row, read again, now
	// does: a write committed meanwhile. Otherwise it stays, and the checks below name it.
	var now *store.SyncStream
	current := func() (store.SyncStream, error) {
		if now == nil {
			c, err := r.SyncStream(ctx, id)
			if err != nil {
				return c, err
			}
			now = &c
		}
		return *now, nil
	}
	var later error
	arrived := func(key int64) bool {
		if key <= s.AttestedCount {
			return false
		}
		c, err := current()
		later = errors.Join(later, err)
		return err == nil && c.AttestedCount > s.AttestedCount && key <= c.AttestedCount
	}
	cps = slices.DeleteFunc(cps, func(c store.SyncCheckpoint) bool { return arrived(c.Size) })
	atts = slices.DeleteFunc(atts, func(a store.SyncAttestation) bool { return arrived(a.N) })
	if later != nil {
		return rep, later
	}
	rep.Checkpoints, rep.Attestations = len(cps), len(atts)

	f, err := FrontierOf(s.AnchorCount, s.AnchorFrontier)
	if err != nil {
		rep.problem("the anchor's frontier is not one: %v", err)
		return rep, nil
	}
	acc, err := syncverify.NewAccumulator(f)
	if err != nil {
		rep.problem("the anchor's frontier is not one: %v", err)
		return rep, nil
	}
	if s.AnchorCount == 0 && s.AnchorHash != syncverify.Genesis || s.AnchorCount > 0 && !syncverify.IsHash(s.AnchorHash) {
		rep.problem("the anchor's hash is not a head")
		return rep, nil
	}
	// The sizes whose roots are wanted, taken while the replay passes them.
	want := map[int64][]byte{}
	for _, c := range cps {
		want[c.Size] = nil
	}
	for _, a := range atts {
		want[a.N] = nil
	}
	take := func() {
		if _, ok := want[acc.Count()]; ok {
			want[acc.Count()], _ = acc.Root()
		}
	}
	take()
	v := evidence.Resume(evidence.Checkpoint{Count: s.AnchorCount, Head: s.AnchorHash})
	for from := s.AnchorCount; from < s.HeadCount; {
		recs, err := r.SyncRecords(ctx, id, from, int(min(pageSize, s.HeadCount-from)))
		if err != nil {
			return rep, err
		}
		if len(recs) == 0 {
			break
		}
		for _, rec := range recs {
			at := v.Checkpoint().Count
			if rec.Seq != at {
				rep.problem("record %d is stored at position %d", at, rec.Seq)
				return rep, nil
			}
			val, err := canon.Parse(rec.Raw)
			m, ok := val.(map[string]any)
			if err != nil || !ok {
				rep.problem("record %d is not a JSON object", at)
				return rep, nil
			}
			if c, err := canon.Canonical(m); err != nil || !bytes.Equal(c, rec.Raw) {
				rep.problem("record %d is not stored as its canonical bytes", at)
				return rep, nil
			}
			if err := v.Add(m); err != nil {
				rep.problem("record %d: %v", at, err)
				return rep, nil
			}
			if h, _ := m["hash"].(string); h != rec.Hash {
				rep.problem("record %d: the hash column is not the record's hash", at)
				return rep, nil
			}
			if err := acc.Add(rec.Hash); err != nil {
				rep.problem("record %d: %v", at, err)
				return rep, nil
			}
			rep.Count, rep.Head = v.Checkpoint().Count, v.Checkpoint().Head // progress is kept if a later record fails
			take()
			from = rec.Seq + 1
		}
	}
	at := v.Checkpoint()
	rep.Count, rep.Head = at.Count, at.Head
	// A record past the head is left out only when the row has since moved over it.
	more, err := r.SyncRecords(ctx, id, s.HeadCount, 1)
	if err != nil {
		return rep, err
	}
	if len(more) > 0 {
		now = nil
		c, err := current()
		if err != nil {
			return rep, err
		}
		if c.HeadCount <= more[0].Seq {
			rep.problem("the stream row says %d records, and a record is stored at %d past them", s.HeadCount, more[0].Seq)
		}
	}
	if at.Count != s.HeadCount || at.Head != s.HeadHash {
		rep.problem("the stream row says %d records ending %s, the records give %d ending %s", s.HeadCount, s.HeadHash, at.Count, at.Head)
	}
	if !slices.Equal(Hex(acc.Frontier()), s.Frontier) {
		rep.problem("the stream row's frontier is not the frontier of the records")
	}
	rep.ChainOK = len(rep.Problems) == 0

	vk := func(note string) (syncverify.Checkpoint, *syncverify.Failure) {
		return syncverify.VerifyCheckpointNote([]byte(note), s.Origin, s.VKeys, syncverify.Limits{MaxNoteBytes: syncverify.CeilingMaxNoteBytes})
	}
	// claimed is the largest size of the notes whose key is not registered now: what they would add to rep.Attested.
	var claimed int64
	for _, c := range cps {
		cp, f := vk(c.Note)
		switch {
		case f != nil:
			kind := ProblemOther
			if n, ok := unlistedNote(c.Note, s); ok && n.Size == uint64(c.Size) && hex.EncodeToString(n.Hash) == c.Root {
				kind, claimed = ProblemKeyUnlisted, max(claimed, c.Size)
			}
			rep.problemOf(kind, "checkpoint %d: %s", c.Size, f.Message)
		case cp.Size != c.Size || hex.EncodeToString(cp.Root) != c.Root:
			rep.problem("checkpoint %d: the stored size or root is not the note's", c.Size)
		case c.Size < s.AnchorCount || c.Size > at.Count:
			rep.problem("checkpoint %d: outside the records held", c.Size)
		case !bytes.Equal(want[c.Size], cp.Root):
			rep.problem("checkpoint %d: its root is not the root of the held hashes", c.Size)
		default:
			rep.Attested = max(rep.Attested, c.Size)
			rep.Newest = &c // cps is by size
		}
	}
	for _, a := range atts {
		cp, f := vk(a.Note)
		proof, perr := syncverify.DecodeHashes(a.Proof)
		switch {
		case f != nil:
			kind := ProblemOther
			if _, ok := unlistedNote(a.Note, s); ok {
				kind, claimed = ProblemKeyUnlisted, max(claimed, a.N)
			}
			rep.problemOf(kind, "attestation %d: %s", a.N, f.Message)
		case perr != nil:
			rep.problem("attestation %d: %v", a.N, perr)
		case a.N <= s.AnchorCount || a.N > at.Count:
			rep.problem("attestation %d: outside the records held", a.N)
		case syncverify.VerifyConsistency(a.N, cp.Size, want[a.N], cp.Root, proof) != nil:
			rep.problem("attestation %d: the proof does not link the held hashes to the signed root", a.N)
		default:
			rep.Attested = max(rep.Attested, a.N)
		}
	}
	if rep.Attested != s.AttestedCount {
		// The count is as it should be when the unlisted notes make up the whole difference. Any other count is wrong whatever
		// their keys are, and must not pass for a key problem.
		kind := ProblemOther
		if s.AttestedCount == max(rep.Attested, claimed) {
			kind = ProblemKeyUnlisted
		}
		rep.problemOf(kind, "the cached attested count is %d, the stored rows give %d", s.AttestedCount, rep.Attested)
	}
	return rep, nil
}
