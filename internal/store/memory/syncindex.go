package memory

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// The index of the mirrored streams in memory: memStream.idx holds the row of each record, in the records' order, and is
// level when it is as long as recs. It answers as store/pg does, by reading every row.

var _ store.SyncSearcher = (*Store)(nil)

// ForgetSyncIndex drops the stream's index, as if its records were held before there was one; FillSyncIndex indexes its
// next n records and says how many it did. They are the tests' stand-in for an upgrade and for store/pg's background fill.
func (s *Store) ForgetSyncIndex(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.syn[id]; ok {
		c := m.clone()
		c.idx = nil
		s.syn[id] = c
	}
}

func (s *Store) FillSyncIndex(id string, n int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.syn[id]
	if !ok {
		return 0
	}
	c := m.clone()
	n = min(n, len(c.recs)-len(c.idx))
	for range n {
		c.idx = append(c.idx, store.IndexSyncRecord(c.recs[len(c.idx)]))
	}
	s.syn[id] = c
	return n
}

func (s *Store) SyncIndexed(ctx context.Context, st store.SyncStream) (int64, error) {
	m, err := s.syncGet(st.ID)
	if err != nil {
		return 0, err
	}
	return m.meta.AnchorCount + int64(len(m.idx)), nil
}

// syncRows are the rows below st's head that keep accepts, newest ts first, then the highest seq.
func (s *Store) syncRows(st store.SyncStream, keep func(store.SyncIndexRow) bool) ([]store.SyncIndexRow, error) {
	m, err := s.syncGet(st.ID)
	if err != nil {
		return nil, err
	}
	var out []store.SyncIndexRow
	for _, r := range m.idx {
		if r.Seq < st.HeadCount && keep(r) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b store.SyncIndexRow) int {
		return cmp.Or(cmp.Compare(b.TS, a.TS), cmp.Compare(b.Seq, a.Seq))
	})
	return out, nil
}

func is(p *string, v string) bool { return p != nil && *p == v }

func (s *Store) SyncSearch(ctx context.Context, st store.SyncStream, q store.SyncQuery) (store.SyncHits, error) {
	kind, lead, rest := q.Lead()
	rows, err := s.syncRows(st, func(r store.SyncIndexRow) bool {
		switch {
		case kind == store.SyncLeadExceptions && !r.Exception, !r.Match(lead):
			return false
		case q.Since != "" && r.TS < q.Since, q.Until != "" && (r.TS >= q.Until || r.TS == ""):
			return false
		}
		a := q.After
		return a == nil || r.TS < a.TS || r.TS == a.TS && r.Seq < a.Seq
	})
	if err != nil {
		return store.SyncHits{}, err
	}
	var out store.SyncHits
	for i, r := range rows {
		if r.Match(rest) && (!q.Exceptions || r.Exception) &&
			(len(q.Coverage) == 0 || r.Coverage != nil && slices.Contains(q.Coverage, *r.Coverage)) {
			out.Seqs = append(out.Seqs, r.Seq)
		}
		if len(out.Seqs) == q.Limit || i+1 == q.Window {
			out.Next = &store.SyncCursor{TS: r.TS, Seq: r.Seq}
			break
		}
	}
	return out, nil
}

func (s *Store) SyncRecordsAt(ctx context.Context, id string, seqs []int64) ([]store.SyncRecord, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return nil, err
	}
	out := make([]store.SyncRecord, 0, len(seqs))
	for _, n := range seqs {
		i := n - m.meta.AnchorCount
		if i < 0 || i >= int64(len(m.recs)) {
			return nil, fmt.Errorf("memory: record %d of stream %s is not held", n, id)
		}
		r := m.recs[i]
		r.Raw = bytes.Clone(r.Raw)
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) SyncScopes(ctx context.Context, st store.SyncStream, since, until string, limit int) ([]string, bool, error) {
	rows, err := s.syncRows(st, func(r store.SyncIndexRow) bool {
		inWindow := r.TS >= since && (is(r.Tool, evidence.KindObservation) || is(r.Tool, evidence.KindAuditGap))
		return r.Scope != nil && r.TS != "" && r.TS < until && (inWindow || is(r.Tool, evidence.KindHealth))
	})
	if err != nil {
		return nil, false, err
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, *r.Scope)
	}
	slices.Sort(out)
	if out = slices.Compact(out); len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

func (s *Store) SyncHealthBefore(ctx context.Context, st store.SyncStream, scope, before string, limit int) ([]int64, bool, error) {
	rows, err := s.syncRows(st, func(r store.SyncIndexRow) bool {
		return is(r.Tool, evidence.KindHealth) && is(r.Scope, scope) && r.Source != nil && *r.Source != "" && r.TS != "" && r.TS < before
	})
	if err != nil {
		return nil, false, err
	}
	floor := map[string]string{} // by source, from its newest anchor
	for _, r := range rows {
		if _, ok := floor[*r.Source]; !ok && r.HealthAnchor {
			floor[*r.Source] = store.SyncHealthFloor(r.TS)
		}
	}
	var out []int64
	for _, r := range rows {
		if r.TS < floor[*r.Source] {
			continue
		}
		if len(out) == limit {
			return out, true, nil
		}
		out = append(out, r.Seq)
	}
	return out, false, nil
}
