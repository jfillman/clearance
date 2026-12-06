package server

import (
	"context"
	"net/http"
	"sort"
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
const witnessRecheckBudget = 512

// witnessCache remembers which stored notes were verified, per stream, for the life of the process: the rows are
// immutable and the keys fixed for the process, so a note verified once is never verified again.
type witnessCache struct {
	mu      sync.Mutex
	streams map[string]*witnessStream
}

type witnessStream struct {
	checked map[witnessKey]bool // value: the note satisfied the keys
}

type witnessKey struct {
	kind string
	size int64
}

func newWitnessCache() *witnessCache { return &witnessCache{streams: map[string]*witnessStream{}} }

// failing is the total of failing notes over every stream; the caller holds mu.
func (c *witnessCache) failing() int64 {
	var n int64
	for _, ws := range c.streams {
		for _, ok := range ws.checked {
			if !ok {
				n++
			}
		}
	}
	return n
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
func (s *Server) witnessState(ctx context.Context, rd store.SyncReader, id string) (*syncstream.WitnessState, error) {
	w := s.sync.cfg.Witnesses
	if w == nil {
		return nil, nil
	}
	cps, err := rd.SyncCheckpoints(ctx, id)
	if err != nil {
		return nil, err
	}
	atts, err := rd.SyncAttestations(ctx, id)
	if err != nil {
		return nil, err
	}
	type item struct {
		k    witnessKey
		note []byte
	}
	items := make([]item, 0, len(cps)+len(atts))
	for _, c := range cps {
		items = append(items, item{witnessKey{"checkpoint", c.Size}, []byte(c.Note)})
	}
	for _, a := range atts {
		items = append(items, item{witnessKey{"attestation", a.N}, []byte(a.Note)})
	}
	// Newest first, so the notes that matter most are checked first when the budget runs out.
	sort.SliceStable(items, func(i, j int) bool { return items[i].k.size > items[j].k.size })

	c := s.sync.witness
	c.mu.Lock()
	defer c.mu.Unlock()
	ws := c.streams[id]
	if ws == nil {
		ws = &witnessStream{checked: map[witnessKey]bool{}}
		c.streams[id] = ws
	}
	budget := witnessRecheckBudget
	for _, it := range items {
		if _, done := ws.checked[it.k]; done {
			continue
		}
		if budget == 0 {
			break
		}
		budget--
		_, err := w.Check(it.note)
		ws.checked[it.k] = err == nil
		if err != nil {
			s.log.WarnContext(ctx, "sync: a stored checkpoint fails the witness keys", "stream", id, "kind", it.k.kind, "size", it.k.size, "reason", err.Error())
		}
	}
	out := &syncstream.WitnessState{Required: w.Min(), Total: len(items), Failing: []syncstream.WitnessFailure{}}
	for _, it := range items {
		ok, done := ws.checked[it.k]
		switch {
		case !done:
		case ok:
			out.Checked++
		default:
			out.Checked++
			out.FailingCount++
			if len(out.Failing) < syncstream.MaxWitnessFailing {
				out.Failing = append(out.Failing, syncstream.WitnessFailure{Kind: it.k.kind, Size: it.k.size})
			}
		}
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
	s.sync.stats.SetWitnessFailing(c.failing())
	return out, nil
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
