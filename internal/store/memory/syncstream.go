package memory

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

var (
	_ store.SyncReader = (*Store)(nil)
	_ store.SyncReader = (*tx)(nil)
	_ store.SyncWriter = (*tx)(nil)
)

// memStream is a stream's state. Its slices only ever grow (append-only), so a transaction's shallow copy shares the
// committed rows and a rolled-back one leaves them as they were.
type memStream struct {
	meta store.SyncStream
	recs []store.SyncRecord
	idx  []store.SyncIndexRow // the rows of the first len(idx) records (syncindex.go)
	cps  []store.SyncCheckpoint
	atts []store.SyncAttestation
}

func cloneMeta(m store.SyncStream) store.SyncStream {
	m.VKeys, m.Principals = slices.Clone(m.VKeys), slices.Clone(m.Principals)
	m.Readers = slices.Clone(m.Readers)
	m.AnchorFrontier, m.Frontier = slices.Clone(m.AnchorFrontier), slices.Clone(m.Frontier)
	return m
}

func (m *memStream) clone() *memStream {
	c := *m
	c.meta = cloneMeta(m.meta)
	return &c
}

// committed reads a stream of the committed state.
func (s *Store) syncGet(id string) (*memStream, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrClosed
	}
	m, ok := s.syn[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return m, nil
}

// SyncPrincipals is store.SyncPrincipals.
func (s *Store) SyncPrincipals(context.Context) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrClosed
	}
	var out []string
	for _, m := range s.syn {
		out = append(out, m.meta.Principals...)
	}
	return out, nil
}

func (s *Store) SyncStream(ctx context.Context, id string) (store.SyncStream, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return store.SyncStream{}, err
	}
	return cloneMeta(m.meta), nil
}

func (s *Store) SyncHashes(ctx context.Context, id string, from, to int64) ([]string, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return nil, err
	}
	return m.hashes(from, to), nil
}

func (s *Store) SyncRecords(ctx context.Context, id string, from int64, limit int) ([]store.SyncRecord, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return nil, err
	}
	return m.records(from, limit), nil
}

func (s *Store) SyncCheckpoints(ctx context.Context, id string, after int64, limit int) ([]store.SyncCheckpoint, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return nil, err
	}
	return m.checkpoints(after, limit), nil
}

// checkpoints and attestations are one page by key: cps and atts are sorted by size and n.
func (m *memStream) checkpoints(after int64, limit int) []store.SyncCheckpoint {
	i := sort.Search(len(m.cps), func(i int) bool { return m.cps[i].Size > after })
	return slices.Clone(m.cps[i:min(len(m.cps), i+max(limit, 0))])
}

func (m *memStream) attestations(after int64, limit int) []store.SyncAttestation {
	i := sort.Search(len(m.atts), func(i int) bool { return m.atts[i].N > after })
	return cloneAtts(m.atts[i:min(len(m.atts), i+max(limit, 0))])
}

func (s *Store) LatestSyncCheckpoint(ctx context.Context, id string) (store.SyncCheckpoint, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return store.SyncCheckpoint{}, err
	}
	if len(m.cps) == 0 {
		return store.SyncCheckpoint{}, store.ErrNotFound
	}
	return m.cps[len(m.cps)-1], nil
}

// SyncNoteRowsRead is how many note rows SyncNotes has returned over the store's life: the evidence the witness re-check
// reads a bounded number of rows (the count of a stream is O(1) here and reads none).
func (s *Store) SyncNoteRowsRead() int64 { return s.syncNoteRows.Load() }

func (m *memStream) counts() (int64, int64) { return int64(len(m.cps)), int64(len(m.atts)) }

// notes returns up to limit notes of the kind in [lo, hi], largest first; cps and atts are sorted by size and n.
func (m *memStream) notes(kind string, lo, hi int64, limit int) []store.SyncNote {
	var out []store.SyncNote
	switch kind {
	case store.SyncNoteCheckpoint:
		i := sort.Search(len(m.cps), func(i int) bool { return m.cps[i].Size > hi })
		for i--; i >= 0 && len(out) < limit && m.cps[i].Size >= lo; i-- {
			out = append(out, store.SyncNote{Size: m.cps[i].Size, Note: m.cps[i].Note})
		}
	case store.SyncNoteAttestation:
		i := sort.Search(len(m.atts), func(i int) bool { return m.atts[i].N > hi })
		for i--; i >= 0 && len(out) < limit && m.atts[i].N >= lo; i-- {
			out = append(out, store.SyncNote{Size: m.atts[i].N, Note: m.atts[i].Note})
		}
	}
	return out
}

func (s *Store) SyncNoteCounts(ctx context.Context, id string) (int64, int64, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return 0, 0, err
	}
	c, a := m.counts()
	return c, a, nil
}

func (s *Store) SyncNotes(ctx context.Context, id, kind string, lo, hi int64, limit int) ([]store.SyncNote, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return nil, err
	}
	out := m.notes(kind, lo, hi, limit)
	s.syncNoteRows.Add(int64(len(out)))
	return out, nil
}

func (t *tx) SyncNoteCounts(ctx context.Context, id string) (int64, int64, error) {
	if err := t.lock(); err != nil {
		return 0, 0, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return 0, 0, err
	}
	c, a := m.counts()
	return c, a, nil
}

func (t *tx) SyncNotes(ctx context.Context, id, kind string, lo, hi int64, limit int) ([]store.SyncNote, error) {
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return nil, err
	}
	out := m.notes(kind, lo, hi, limit)
	t.s.syncNoteRows.Add(int64(len(out)))
	return out, nil
}

func cloneAtts(in []store.SyncAttestation) []store.SyncAttestation {
	out := slices.Clone(in)
	for i := range out {
		out[i].Proof = slices.Clone(out[i].Proof)
	}
	return out
}

func (s *Store) SyncAttestations(ctx context.Context, id string, after int64, limit int) ([]store.SyncAttestation, error) {
	m, err := s.syncGet(id)
	if err != nil {
		return nil, err
	}
	return m.attestations(after, limit), nil
}

// The records of a stream start at the anchor: recs[i] is seq AnchorCount+i.
func (m *memStream) hashes(from, to int64) []string {
	a := m.meta.AnchorCount
	from = max(from, a)
	var out []string
	for seq := from; seq < to && seq-a < int64(len(m.recs)); seq++ {
		out = append(out, m.recs[seq-a].Hash)
	}
	return out
}

func (m *memStream) records(from int64, limit int) []store.SyncRecord {
	a := m.meta.AnchorCount
	from = max(from, a)
	var out []store.SyncRecord
	for seq := from; len(out) < limit && seq-a < int64(len(m.recs)); seq++ {
		r := m.recs[seq-a]
		r.Raw = bytes.Clone(r.Raw)
		out = append(out, r)
	}
	return out
}

// view is the stream as this transaction sees it.
func (t *tx) syncView(id string) (*memStream, error) {
	if m, ok := t.syn[id]; ok {
		return m, nil
	}
	return t.s.syncGet(id)
}

func (t *tx) syncOwn(id string) (*memStream, error) {
	if m, ok := t.syn[id]; ok {
		return m, nil
	}
	m, err := t.s.syncGet(id)
	if err != nil {
		return nil, err
	}
	m = m.clone()
	if t.syn == nil {
		t.syn = map[string]*memStream{}
	}
	t.syn[id] = m
	return m, nil
}

func (t *tx) SyncStream(ctx context.Context, id string) (store.SyncStream, error) {
	if err := t.lock(); err != nil {
		return store.SyncStream{}, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return store.SyncStream{}, err
	}
	return cloneMeta(m.meta), nil
}

func (t *tx) SyncHashes(ctx context.Context, id string, from, to int64) ([]string, error) {
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return nil, err
	}
	return m.hashes(from, to), nil
}

func (t *tx) SyncRecords(ctx context.Context, id string, from int64, limit int) ([]store.SyncRecord, error) {
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return nil, err
	}
	return m.records(from, limit), nil
}

func (t *tx) SyncCheckpoints(ctx context.Context, id string, after int64, limit int) ([]store.SyncCheckpoint, error) {
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return nil, err
	}
	return m.checkpoints(after, limit), nil
}

func (t *tx) LatestSyncCheckpoint(ctx context.Context, id string) (store.SyncCheckpoint, error) {
	if err := t.lock(); err != nil {
		return store.SyncCheckpoint{}, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return store.SyncCheckpoint{}, err
	}
	if len(m.cps) == 0 {
		return store.SyncCheckpoint{}, store.ErrNotFound
	}
	return m.cps[len(m.cps)-1], nil
}

func (t *tx) SyncAttestations(ctx context.Context, id string, after int64, limit int) ([]store.SyncAttestation, error) {
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(id)
	if err != nil {
		return nil, err
	}
	return m.attestations(after, limit), nil
}

func (t *tx) RegisterSyncStream(ctx context.Context, s store.SyncStream) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if _, err := t.syncView(s.ID); err == nil {
		return store.ErrSyncStreamExists
	}
	s = cloneMeta(s)
	s.HeadCount, s.HeadHash, s.Frontier = s.AnchorCount, s.AnchorHash, slices.Clone(s.AnchorFrontier)
	s.AttestedCount, s.Diverged, s.CreatedAt = 0, false, time.Now().UTC()
	if t.syn == nil {
		t.syn = map[string]*memStream{}
	}
	t.syn[s.ID] = &memStream{meta: s}
	return nil
}

func (t *tx) ReplaceSyncRegistration(ctx context.Context, id string, vkeys, principals, readers []string) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	m, err := t.syncOwn(id)
	if err != nil {
		return err
	}
	m.meta.VKeys, m.meta.Principals, m.meta.Readers = slices.Clone(vkeys), slices.Clone(principals), slices.Clone(readers)
	return nil
}

func (t *tx) AppendSyncBatch(ctx context.Context, b store.SyncBatch) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(b.Stream)
	if err != nil {
		return err
	}
	if err := store.CheckSyncBatch(m.meta, b); err != nil {
		return err
	}
	m, err = t.syncOwn(b.Stream)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	level := len(m.idx) == len(m.recs)
	for _, r := range b.Records {
		r.Raw, r.ReceivedAt = bytes.Clone(r.Raw), now
		m.recs = append(m.recs, r)
		if level {
			m.idx = append(m.idx, store.IndexSyncRecord(r))
		}
	}
	m.meta.HeadCount, m.meta.HeadHash = b.HeadCount, b.HeadHash
	m.meta.Frontier = slices.Clone(b.Frontier)
	m.meta.AttestedCount = b.AttestedCount
	if a := b.Attestation; a != nil && !slices.ContainsFunc(m.atts, func(x store.SyncAttestation) bool { return x.N == a.N }) {
		c := *a
		c.Proof, c.ReceivedAt = slices.Clone(a.Proof), now
		m.atts = append(slices.Clone(m.atts), c)
		slices.SortFunc(m.atts, func(x, y store.SyncAttestation) int { return int(x.N - y.N) })
	}
	if c := b.Checkpoint; c != nil {
		addCheckpoint(m, *c, now)
	}
	return nil
}

func addCheckpoint(m *memStream, c store.SyncCheckpoint, now time.Time) bool {
	if slices.ContainsFunc(m.cps, func(x store.SyncCheckpoint) bool { return x.Size == c.Size }) {
		return false
	}
	c.ReceivedAt = now
	m.cps = append(slices.Clone(m.cps), c)
	slices.SortFunc(m.cps, func(x, y store.SyncCheckpoint) int { return int(x.Size - y.Size) })
	return true
}

func (t *tx) AddSyncCheckpoint(ctx context.Context, c store.SyncCheckpoint, attested int64) (bool, error) {
	if err := t.lock(); err != nil {
		return false, err
	}
	defer t.mu.Unlock()
	m, err := t.syncView(c.Stream)
	if err != nil {
		return false, err
	}
	if m.meta.Diverged {
		return false, store.ErrSyncDiverged
	}
	if attested > m.meta.HeadCount {
		return false, store.ErrSyncBackward
	}
	m, err = t.syncOwn(c.Stream)
	if err != nil {
		return false, err
	}
	added := addCheckpoint(m, c, time.Now().UTC())
	m.meta.AttestedCount = max(m.meta.AttestedCount, attested)
	return added, nil
}

func (t *tx) MarkSyncDiverged(ctx context.Context, id string) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	m, err := t.syncOwn(id)
	if err != nil {
		return err
	}
	m.meta.Diverged = true
	return nil
}
