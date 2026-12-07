package server

import (
	"cmp"
	"context"
	"math"
	"net/http"
	"slices"
	"sync"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// Witness cosignatures on mirrored checkpoints (docs/sync.md, Witness cosignatures; C-25a).
//
// With CLEARANCE_SYNC_WITNESS_KEYS_FILE set the receiver verifies, before it stores a checkpoint, that the note carries valid
// cosignatures of at least CLEARANCE_SYNC_WITNESS_MIN distinct configured witnesses, and refuses it (409 witness-unverified, a
// sync.refused record) when it does not: nothing is stored, so a stream never holds a checkpoint the keys do not vouch for.
// What was stored before the keys were configured, or by an earlier configuration, is re-verified on read: a GET of the stream
// checks the notes of its checkpoints and attestations, a bounded number per read, and reports the result in the answer, in
// /readyz and in a log line. A stored note that fails is reported and never deleted (the rows are immutable); it stops
// nothing, because a read that changed what a stream accepts would put the decision on the read path.

// witnessRecheckBudget is how many stored notes one GET verifies; a stream with more converges over several reads.
var witnessRecheckBudget = 512

// witnessCache remembers which stored notes were verified, per stream, for the life of the process: the rows are
// immutable and the keys fixed for the process, so a note verified once is never verified again.
type witnessCache struct {
	mu      sync.Mutex // guards streams and fail; a stream's own state is under its mu
	streams map[string]*witnessStream
	fail    int64 // notes that failed, over every stream: kept as notes first fail, not recounted
}

type witnessStream struct {
	mu      sync.Mutex
	checked map[witnessKey]bool // value: the note satisfied the keys
	// covered are, per kind, the sorted disjoint inclusive size ranges in which every note held was checked when the range
	// was recorded: the next read asks the store only for the sizes outside them. It is an index into what is already in
	// checked, never a second source of truth: a note the store returns that checked holds is skipped.
	covered [2][]sizeSpan
	failed  []witnessKey // the notes that failed, newest first (witnessBefore)
}

type sizeSpan struct{ lo, hi int64 }

type witnessKey struct {
	kind string
	size int64
}

// witnessBefore orders notes newest first: the larger size, and at one size a checkpoint before an attestation (the order
// the full read gave: checkpoints were listed first and the sort was stable).
func witnessBefore(a, b witnessKey) bool {
	if a.size != b.size {
		return a.size > b.size
	}
	return a.kind == store.SyncNoteCheckpoint && b.kind != store.SyncNoteCheckpoint
}

func kindIndex(kind string) int {
	if kind == store.SyncNoteCheckpoint {
		return 0
	}
	return 1
}

func newWitnessCache() *witnessCache { return &witnessCache{streams: map[string]*witnessStream{}} }

// failing is the total of failing notes over every stream; the caller holds mu.
func (c *witnessCache) failing() int64 { return c.fail }

// gaps are the size ranges of the kind outside covered, largest first.
func (ws *witnessStream) gaps(kind string) []sizeSpan {
	var out []sizeSpan
	next := int64(math.MaxInt64) // the largest size not yet placed in a gap or a span
	cov := ws.covered[kindIndex(kind)]
	for i := len(cov) - 1; i >= 0; i-- {
		if cov[i].hi < next {
			out = append(out, sizeSpan{cov[i].hi + 1, next})
		}
		next = cov[i].lo - 1
	}
	if next >= 0 {
		out = append(out, sizeSpan{0, next})
	}
	return out
}

// cover records that every note of the kind in [lo, hi] is checked.
func (ws *witnessStream) cover(kind string, lo, hi int64) {
	i := kindIndex(kind)
	cov := ws.covered[i]
	out := make([]sizeSpan, 0, len(cov)+1)
	for _, c := range cov {
		switch {
		case c.hi+1 < lo || c.lo > hi+1: // apart (the +1 merges neighbours)
			out = append(out, c)
		default:
			lo, hi = min(lo, c.lo), max(hi, c.hi)
		}
	}
	out = append(out, sizeSpan{lo, hi})
	slices.SortFunc(out, func(a, b sizeSpan) int { return cmp.Compare(a.lo, b.lo) })
	ws.covered[i] = out
}

// candidates are up to need notes of the kind that are not checked, newest first, whether the store has no more of them,
// and the largest size of any row the walk read, checked or not (-1 when it read none).
func (ws *witnessStream) candidates(ctx context.Context, rd store.SyncReader, id, kind string, need int) ([]store.SyncNote, bool, int64, error) {
	var out []store.SyncNote
	top := int64(-1)
	for _, g := range ws.gaps(kind) {
		hi := g.hi
		for hi >= g.lo {
			if len(out) >= need {
				return out, false, top, nil
			}
			lim := need - len(out)
			page, err := rd.SyncNotes(ctx, id, kind, g.lo, hi, lim)
			if err != nil {
				return nil, false, -1, err
			}
			for _, n := range page {
				top = max(top, n.Size)
				if _, done := ws.checked[witnessKey{kind, n.Size}]; !done {
					out = append(out, n)
				}
			}
			if len(page) < lim {
				break
			}
			hi = page[len(page)-1].Size - 1
		}
	}
	return out, true, top, nil
}

// checkWitnesses is the write path's check of a checkpoint note: nil when no keys are configured or the note satisfies
// them, else the refusal to send.
func (s *Server) checkWitnesses(note []byte, st store.SyncStream) *syncOutcome {
	w := s.sync.cfg.Witnesses
	if w == nil {
		return nil
	}
	if _, err := w.Check(note); err != nil {
		s.sync.stats.WitnessRefused()
		o := refusal(http.StatusConflict, syncverify.CodeWitnessUnverified, err.Error(), headOf(st), nil, true)
		return &o
	}
	s.sync.stats.WitnessChecked()
	return nil
}

// witnessState re-verifies the notes a stream holds against the configured keys (nil when none are configured).
//
// It reads a bounded number of note rows however old the stream is: the newest notes of each kind that are not yet checked
// (at most the budget, plus one to find where the checked ones resume), after two counts, which are index-only and grow with
// the stream. The counts are read before the notes, to decide whether the fallback below runs, so a concurrent commit cannot
// cause a rescan; they are read again after the notes for the answer's Total. The one exception to the row bound is a note that arrived out of order inside a range recorded
// as checked (the counts then exceed the checked set with nothing unchecked outside the ranges): one rescan of the stream
// finds it and rebuilds the ranges, so that cost is paid once per such arrival, never by a concurrent commit. Every field of
// the answer is a function of the checked set and the counts alone: Total is the two counts, Checked the notes checked, FailingCount and Failing the
// notes that failed (Failing the 16 newest), and Status follows from those. A note that is neither checked nor among the
// budget's newest unchecked is never needed, so it is never read.
func (s *Server) witnessState(ctx context.Context, rd store.SyncReader, id string) (*syncstream.WitnessState, error) {
	w := s.sync.cfg.Witnesses
	if w == nil {
		return nil, nil
	}
	c := s.sync.witness
	c.mu.Lock()
	ws := c.streams[id]
	if ws == nil {
		ws = &witnessStream{checked: map[witnessKey]bool{}}
		c.streams[id] = ws
	}
	c.mu.Unlock()
	ws.mu.Lock()
	defer ws.mu.Unlock()

	// The counts are read first for the fallback decision, so a note committed while this read runs cannot make the counts
	// exceed what the checked set can reach and force a rescan.
	cps, atts, err := rd.SyncNoteCounts(ctx, id)
	if err != nil {
		return nil, err
	}
	total := int(cps + atts)
	budget := witnessRecheckBudget
	used, exhausted, err := s.recheck(ctx, rd, w, ws, id, budget)
	if err != nil {
		return nil, err
	}
	if exhausted && used < budget && len(ws.checked) < total {
		// The store holds an unchecked note inside a range recorded as checked (a note that arrived out of order while the
		// range was recorded). Forget the ranges and look again; checked still decides what is skipped. The scan ends at
		// the budget, and the ranges are rebuilt from what it walked, so this is paid once per such note, not per read.
		ws.covered = [2][]sizeSpan{}
		if _, _, err := s.recheck(ctx, rd, w, ws, id, budget-used); err != nil {
			return nil, err
		}
	}
	// The answer's Total is counted again after the reads: a note committed after the first count may have taken a budget
	// slot an older unchecked note needed, and the first count alone would then report every note checked. The first count
	// still decides the fallback above, so a concurrent commit never causes a rescan.
	if cps, atts, err = rd.SyncNoteCounts(ctx, id); err != nil {
		return nil, err
	}
	total = max(int(cps+atts), len(ws.checked))

	out := &syncstream.WitnessState{Required: w.Min(), Total: total, Checked: len(ws.checked), FailingCount: len(ws.failed),
		Failing: []syncstream.WitnessFailure{}}
	for _, k := range ws.failed[:min(len(ws.failed), syncstream.MaxWitnessFailing)] {
		out.Failing = append(out.Failing, syncstream.WitnessFailure{Kind: k.kind, Size: k.size})
	}
	switch {
	case out.FailingCount > 0:
		out.Status = syncstream.WitnessFailing
	case out.Total == 0:
		out.Status = syncstream.WitnessNone
	case out.Checked < out.Total:
		out.Status = syncstream.WitnessPartial
	default:
		out.Status = syncstream.WitnessVerified
	}
	c.mu.Lock()
	s.sync.stats.SetWitnessFailing(c.failing())
	c.mu.Unlock()
	return out, nil
}

// recheck verifies up to budget of the stream's newest unchecked notes, newest first across both kinds. It returns how many
// it verified and whether the store has no unchecked note beyond them (outside the ranges recorded as checked).
func (s *Server) recheck(ctx context.Context, rd store.SyncReader, w *syncrecv.Witnesses, ws *witnessStream, id string, budget int) (int, bool, error) {
	if budget <= 0 {
		return 0, false, nil
	}
	kinds := [2]string{store.SyncNoteCheckpoint, store.SyncNoteAttestation}
	var cand [2][]store.SyncNote
	var seen [2]int64 // the largest size of the kind the walk read
	exhausted := true
	for i, k := range kinds {
		var ex bool
		var err error
		if cand[i], ex, seen[i], err = ws.candidates(ctx, rd, id, k, budget+1); err != nil {
			return 0, false, err
		}
		exhausted = exhausted && ex
	}
	var took [2]int
	used := 0
	for used < budget {
		var pick = -1
		for i := range kinds {
			if took[i] < len(cand[i]) && (pick < 0 || witnessBefore(witnessKey{kinds[i], cand[i][took[i]].Size}, witnessKey{kinds[pick], cand[pick][took[pick]].Size})) {
				pick = i
			}
		}
		if pick < 0 {
			break
		}
		n := cand[pick][took[pick]]
		took[pick]++
		used++
		k := witnessKey{kinds[pick], n.Size}
		_, err := w.Check([]byte(n.Note))
		ws.checked[k] = err == nil
		if err != nil {
			i, _ := slices.BinarySearchFunc(ws.failed, k, func(a, b witnessKey) int {
				switch {
				case a == b:
					return 0
				case witnessBefore(a, b):
					return -1
				}
				return 1
			})
			ws.failed = slices.Insert(ws.failed, i, k)
			s.sync.witness.mu.Lock()
			s.sync.witness.fail++
			s.sync.witness.mu.Unlock()
			s.log.WarnContext(ctx, "sync: a stored checkpoint fails the witness keys", "stream", id, "kind", k.kind, "size", k.size, "reason", err.Error())
		}
	}
	// Everything of a kind from the next unchecked note up to the newest row the walk read is now checked: the notes taken, and
	// the checked rows it skipped (a rescan after an out-of-order note records them too, so later reads do not read them again).
	for i, k := range kinds {
		if seen[i] < 0 {
			continue
		}
		lo := int64(0)
		if took[i] < len(cand[i]) {
			lo = cand[i][took[i]].Size + 1
		}
		if lo <= seen[i] {
			ws.cover(k, lo, seen[i])
		}
	}
	// What remains unchecked beyond the budget's notes: none when every kind ran dry and the budget took all it had.
	for i := range kinds {
		if took[i] < len(cand[i]) {
			exhausted = false
		}
	}
	return used, exhausted, nil
}

// syncStatus is the receiver's counters with the witness section filled when keys are configured.
func (s *Server) syncStatus() syncrecv.Status {
	st := s.sync.stats.Status()
	if w := s.sync.cfg.Witnesses; w != nil {
		v, r, f := s.sync.stats.WitnessCounters()
		st.Witness = &syncrecv.WitnessStatus{Required: w.Min(), Witnesses: w.Names(), Verified: v, Refused: r, StoredFailing: f}
	}
	return st
}
