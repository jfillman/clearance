// Package memory is store.Store in memory, for `clearance core --memory` and other packages' tests. It keeps
// store/pg's semantics: one Atomic at a time, a transaction's writes (chain records included) visible inside it
// and to no one else until it commits, and all of them gone, the chain head with them, if it fails.
//
// Records are kept as the canonical bytes that were hashed and decoded afresh on every read, so a caller can
// neither mutate the chain through a returned map nor see different value types than store/pg returns.
package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Store is an in-memory store.Store.
type Store struct {
	write sync.Mutex // one Atomic at a time, like store/pg's writer connection

	mu       sync.RWMutex // guards the committed state below
	records  [][]byte     // canonical record bytes, by seq
	head     evidence.Checkpoint
	changes  map[string]store.Change
	cleared  map[string]bool // the changes ever written in store.StateCleared (CF-45: Postgres's ever_cleared column)
	defs     []store.Definition
	targets  map[string]store.TargetSet
	protect  map[string]store.ProtectionSet
	tokens   map[string]store.Token
	keys     map[string]store.SigningKey
	feeds    map[string]store.Feed
	atts     map[string]store.Attestation
	packets  map[string]store.Packet
	glass    map[string]store.Breakglass
	last     map[[3]string]store.LastApplied  // by cluster, env, app
	commits  map[[6]string]store.CommitChange // by repo, head, env, app, cluster, target
	requests map[requestKey]store.DeploymentRequest
	uses     map[string]*store.GrantUse // by change id; nil in a tx: deleted
	answers  map[string]bool            // by cluster
	trees    map[string]store.TreePeople
	ledger   *store.LedgerCheckpoint // the latest witnessed checkpoint (C-3), nil when none
	lkeys    []store.LedgerKey       // the ledger's public keys (C-19), oldest first
	syn      map[string]*memStream   // the mirrored streams (C-25)
	closed   bool

	syncNoteRows atomic.Int64 // note rows SyncNotes returned (SyncNoteRowsRead)

	written store.Written // the records appended since New, by kind and source
}

var (
	_ store.Store          = (*Store)(nil)
	_ store.WrittenCounter = (*Store)(nil)
)

// Written counts the records this store appended and committed (store.WrittenCounter).
func (s *Store) Written() *store.Written { return &s.written }

// ErrClosed is returned after Close.
var ErrClosed = errors.New("memory: store closed")

// ErrTxDone is returned by a Tx used after its Atomic returned.
var ErrTxDone = errors.New("memory: transaction is finished")

// New returns an empty store.
func New() *Store {
	return &Store{head: evidence.Start, changes: map[string]store.Change{}, cleared: map[string]bool{}, targets: map[string]store.TargetSet{}, protect: map[string]store.ProtectionSet{}, tokens: map[string]store.Token{},
		keys: map[string]store.SigningKey{}, feeds: map[string]store.Feed{}, atts: map[string]store.Attestation{}, packets: map[string]store.Packet{}, glass: map[string]store.Breakglass{}, last: map[[3]string]store.LastApplied{}, commits: map[[6]string]store.CommitChange{}, requests: map[requestKey]store.DeploymentRequest{}, uses: map[string]*store.GrantUse{}, answers: map[string]bool{}, trees: map[string]store.TreePeople{}}
}

// Load returns a store holding an existing chain, verified from genesis like store/pg's Open.
func Load(records []store.Record) (*Store, error) {
	s := New()
	v := evidence.NewVerifier()
	for _, r := range records {
		if err := v.Add(r); err != nil {
			return nil, err
		}
		c, err := canon.Canonical(r)
		if err != nil {
			return nil, err
		}
		s.records = append(s.records, c)
	}
	s.head = v.Checkpoint()
	return s, nil
}

// Close marks the store closed.
func (s *Store) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// Atomic runs fn as one transaction.
func (s *Store) Atomic(ctx context.Context, fn func(tx store.Tx) error) (err error) {
	s.write.Lock()
	defer s.write.Unlock()
	if err := ctx.Err(); err != nil {
		return err // not started: nothing was written
	}
	s.mu.RLock()
	closed, head := s.closed, s.head
	s.mu.RUnlock()
	if closed {
		return ErrClosed
	}
	t := &tx{s: s, head: head, measured: store.Measured{Sender: store.SenderOf(ctx)}, changes: map[string]store.Change{}, cleared: map[string]bool{}, tokens: map[string]store.Token{},
		feeds: map[string]store.Feed{}, atts: map[string]store.Attestation{}, packets: map[string]store.Packet{}, glass: map[string]store.Breakglass{}, last: map[[3]string]store.LastApplied{}, commits: map[[6]string]store.CommitChange{}, requests: map[requestKey]store.DeploymentRequest{}, uses: map[string]*store.GrantUse{}, answers: map[string]bool{}, trees: map[string]store.TreePeople{}}
	defer func() {
		t.mu.Lock()
		t.done = true
		t.mu.Unlock()
	}()
	if err := fn(t); err != nil {
		return err // nothing staged reaches the committed state
	}
	// A cancel after the write began does not undo it (the pg store's contract: a decision that was made is recorded).
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, t.records...)
	s.written.Add(t.measured)
	s.head = t.head
	for id, c := range t.changes {
		s.changes[id] = c
	}
	for id := range t.cleared {
		s.cleared[id] = true
	}
	if t.defs != nil {
		s.defs = *t.defs
	}
	for src, ts := range t.targets {
		s.targets[src] = ts
	}
	for c, p := range t.protect {
		s.protect[c] = p
	}
	for id, tk := range t.tokens {
		s.tokens[id] = tk
	}
	for c, f := range t.feeds {
		s.feeds[c] = f
	}
	for id, a := range t.atts {
		s.atts[id] = a
	}
	for id, pk := range t.packets {
		if _, ok := s.packets[id]; !ok {
			s.packets[id] = pk
		}
	}
	for id, b := range t.glass {
		s.glass[id] = b
	}
	for k, tp := range t.trees {
		s.trees[k] = tp
	}
	for k, l := range t.last {
		s.last[k] = l
	}
	for k, c := range t.commits {
		s.commits[k] = c
	}
	for k, d := range t.requests {
		s.requests[k] = d
	}
	for id, u := range t.uses {
		if u == nil {
			delete(s.uses, id)
		} else {
			s.uses[id] = u
		}
	}
	for c, a := range t.answers {
		s.answers[c] = a
	}
	for id, m := range t.syn {
		if s.syn == nil {
			s.syn = map[string]*memStream{}
		}
		s.syn[id] = m
	}
	if t.keys != nil {
		s.keys = t.keys
	}
	if t.lkeys != nil {
		s.lkeys = t.lkeys
	}
	return nil
}

// tx stages writes; reads see the committed state overlaid with them.
type tx struct {
	s        *Store
	mu       sync.Mutex
	done     bool
	head     evidence.Checkpoint
	records  [][]byte
	measured store.Measured // who writes and what, counted only if the transaction commits
	changes  map[string]store.Change
	cleared  map[string]bool
	defs     *[]store.Definition
	targets  map[string]store.TargetSet
	protect  map[string]store.ProtectionSet
	tokens   map[string]store.Token
	feeds    map[string]store.Feed
	atts     map[string]store.Attestation
	packets  map[string]store.Packet
	keys     map[string]store.SigningKey // nil: unchanged
	lkeys    []store.LedgerKey           // nil: unchanged
	syn      map[string]*memStream       // the streams this transaction wrote
	glass    map[string]store.Breakglass
	last     map[[3]string]store.LastApplied  // by cluster, env, app
	commits  map[[6]string]store.CommitChange // by repo, head, env, app, cluster, target
	requests map[requestKey]store.DeploymentRequest
	uses     map[string]*store.GrantUse // by change id; nil in a tx: deleted
	answers  map[string]bool            // by cluster
	trees    map[string]store.TreePeople
}

func (t *tx) lock() error {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return ErrTxDone
	}
	return nil
}

func (t *tx) Append(ctx context.Context, event store.Event, w evidence.Writer) (store.Record, error) {
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	rec, full, err := evidence.Seal(t.head, event, w)
	if err != nil {
		return nil, err
	}
	t.records = append(t.records, full)
	t.measured.Records = append(t.measured.Records, store.WrittenRecord{Key: store.WrittenKeyOf(rec, w), Bytes: len(full)})
	t.head = evidence.Checkpoint{Count: t.head.Count + 1, Head: rec["hash"].(string)}
	return rec, nil
}

func (t *tx) PutChange(ctx context.Context, c store.Change) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if !json.Valid(c.Record) {
		return errors.New("memory: change record is not JSON")
	}
	c.Record = bytes.Clone(c.Record)
	t.measured.Changes = append(t.measured.Changes, len(c.Record))
	// The Postgres upsert: an existing change keeps its app, env, repo, pr and head; state, expiry and record move.
	if old, ok := t.change(c.ID); ok {
		if old.State == store.StateCleared {
			t.cleared[c.ID] = true // CF-45: as the Postgres upsert does, from the stored row
		}
		old.State, old.ExpiresAt, old.Record = c.State, c.ExpiresAt, c.Record
		c = old
	}
	t.changes[c.ID] = c
	if c.State == store.StateCleared {
		t.cleared[c.ID] = true // CF-45: never unset
	}
	return nil
}

func (t *tx) ReplaceDefinitions(ctx context.Context, defs []store.Definition) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	seen := map[[2]string]bool{}
	out := make([]store.Definition, 0, len(defs))
	for _, d := range defs {
		k := [2]string{d.Name, d.State}
		if seen[k] {
			return fmt.Errorf("memory: duplicate definition %s/%s", d.Name, d.State) // the (name, state) primary key
		}
		if !json.Valid(d.Record) {
			return errors.New("memory: definition record is not JSON")
		}
		seen[k] = true
		d.Record = bytes.Clone(d.Record)
		out = append(out, d)
	}
	t.defs = &out
	return nil
}

func (t *tx) PutTargets(ctx context.Context, ts store.TargetSet) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if !json.Valid(ts.Doc) {
		return errors.New("memory: targets doc is not JSON")
	}
	ts.Doc = bytes.Clone(ts.Doc)
	ts.UpdatedAt = time.Now().UTC()
	if t.targets == nil {
		t.targets = map[string]store.TargetSet{}
	}
	t.targets[ts.Source] = ts
	return nil
}

func (t *tx) PutProtection(ctx context.Context, p store.ProtectionSet) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if !json.Valid(p.Doc) {
		return errors.New("memory: protection doc is not JSON")
	}
	now := time.Now().UTC()
	p.Doc = bytes.Clone(p.Doc)
	p.ReportedAt, p.ChangedAt = now, now
	prior, ok := t.protect[p.Cluster]
	if !ok {
		prior, ok = t.s.committedProtection(p.Cluster)
	}
	if ok && prior.Digest == p.Digest {
		p.ChangedAt = prior.ChangedAt
	}
	if t.protect == nil {
		t.protect = map[string]store.ProtectionSet{}
	}
	t.protect[p.Cluster] = p
	return nil
}

func (s *Store) committedProtection(cluster string) (store.ProtectionSet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.protect[cluster]
	return p, ok
}

func (t *tx) PutToken(ctx context.Context, tk store.Token) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if tk.ChangeID == "" || !json.Valid(tk.Envelope) {
		return errors.New("memory: a token needs a change id and a JSON envelope")
	}
	t.tokens[tk.ChangeID] = cloneToken(tk)
	return nil
}

func (t *tx) UseSigningKey(ctx context.Context, k store.SigningKey, now time.Time) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if k.KeyID == "" || !json.Valid(k.JWK) {
		return errors.New("memory: a signing key needs an id and a JWK")
	}
	keys := t.keys
	if keys == nil {
		t.s.mu.RLock()
		keys = make(map[string]store.SigningKey, len(t.s.keys)+1)
		for id, x := range t.s.keys {
			keys[id] = x
		}
		t.s.mu.RUnlock()
	}
	for id, x := range keys {
		if id != k.KeyID && x.RetiredAt == nil {
			at := now
			x.RetiredAt = &at
			keys[id] = x
		}
	}
	if old, ok := keys[k.KeyID]; ok {
		if old.RevokedAt != nil {
			return store.ErrKeyRevoked
		}
		old.RetiredAt = nil
		keys[k.KeyID] = old
	} else {
		keys[k.KeyID] = store.SigningKey{KeyID: k.KeyID, JWK: bytes.Clone(k.JWK), CreatedAt: now}
	}
	t.keys = keys
	return nil
}

func (t *tx) RevokeSigningKey(ctx context.Context, keyID string, now time.Time) (store.SigningKey, bool, error) {
	if err := t.lock(); err != nil {
		return store.SigningKey{}, false, err
	}
	defer t.mu.Unlock()
	keys := t.keys
	if keys == nil {
		t.s.mu.RLock()
		keys = make(map[string]store.SigningKey, len(t.s.keys))
		for id, x := range t.s.keys {
			keys[id] = x
		}
		t.s.mu.RUnlock()
	}
	k, ok := keys[keyID]
	switch {
	case !ok:
		return store.SigningKey{}, false, store.ErrNotFound
	case k.RevokedAt != nil:
		k.JWK = bytes.Clone(k.JWK)
		return k, false, nil
	case k.RetiredAt == nil:
		return store.SigningKey{}, false, store.ErrKeyInUse
	}
	at := now
	k.RevokedAt = &at
	keys[keyID] = k
	t.keys = keys
	k.JWK = bytes.Clone(k.JWK)
	return k, true, nil
}

func (t *tx) PutBreakglass(ctx context.Context, b store.Breakglass) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if b.ID == "" || !json.Valid(b.Record) {
		return errors.New("memory: a break-glass window needs an id and a JSON record")
	}
	b.Record = bytes.Clone(b.Record)
	t.glass[b.ID] = b
	return nil
}

func (t *tx) PutFeed(ctx context.Context, f store.Feed) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if f.Cluster == "" || !json.Valid(f.Envelope) || !json.Valid(f.Tokens) {
		return errors.New("memory: a feed needs a cluster, a JSON envelope and JSON tokens")
	}
	t.feeds[f.Cluster] = cloneFeed(f)
	return nil
}

func cloneFeed(f store.Feed) store.Feed {
	f.Envelope, f.Tokens = bytes.Clone(f.Envelope), bytes.Clone(f.Tokens)
	return f
}

func cloneToken(tk store.Token) store.Token {
	tk.Envelope = bytes.Clone(tk.Envelope)
	if tk.RevokedAt != nil {
		at := *tk.RevokedAt
		tk.RevokedAt = &at
	}
	return tk
}

// change looks a change up in the overlay, then the committed state. Callers hold t.mu.
func (t *tx) change(id string) (store.Change, bool) {
	if c, ok := t.changes[id]; ok {
		return c, true
	}
	t.s.mu.RLock()
	defer t.s.mu.RUnlock()
	c, ok := t.s.changes[id]
	return c, ok
}

// view is the state a reader sees.
type view struct {
	head     evidence.Checkpoint
	records  [][]byte
	changes  map[string]store.Change
	cleared  map[string]bool
	defs     []store.Definition
	targets  map[string]store.TargetSet
	protect  map[string]store.ProtectionSet
	tokens   map[string]store.Token
	keys     map[string]store.SigningKey
	feeds    map[string]store.Feed
	atts     map[string]store.Attestation
	packets  map[string]store.Packet
	glass    map[string]store.Breakglass
	last     map[[3]string]store.LastApplied  // by cluster, env, app
	commits  map[[6]string]store.CommitChange // by repo, head, env, app, cluster, target
	requests map[requestKey]store.DeploymentRequest
	uses     map[string]*store.GrantUse // by change id; nil in a tx: deleted
	answers  map[string]bool            // by cluster
	trees    map[string]store.TreePeople
	ledger   *store.LedgerCheckpoint
	lkeys    []store.LedgerKey
}

func (s *Store) view() (view, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return view{}, ErrClosed
	}
	tokens := make(map[string]store.Token, len(s.tokens))
	for k, v := range s.tokens {
		tokens[k] = v
	}
	glass := make(map[string]store.Breakglass, len(s.glass))
	for k, v := range s.glass {
		glass[k] = v
	}
	trees := make(map[string]store.TreePeople, len(s.trees))
	for k, v := range s.trees {
		trees[k] = v
	}
	feeds := make(map[string]store.Feed, len(s.feeds))
	for k, v := range s.feeds {
		feeds[k] = v
	}
	atts := make(map[string]store.Attestation, len(s.atts))
	for k, v := range s.atts {
		atts[k] = v
	}
	targets := make(map[string]store.TargetSet, len(s.targets))
	for k, v := range s.targets {
		targets[k] = v
	}
	protect := make(map[string]store.ProtectionSet, len(s.protect))
	for k, v := range s.protect {
		protect[k] = v
	}
	packets := make(map[string]store.Packet, len(s.packets))
	for k, v := range s.packets {
		packets[k] = v
	}
	last := make(map[[3]string]store.LastApplied, len(s.last))
	for k, v := range s.last {
		last[k] = v
	}
	commits := make(map[[6]string]store.CommitChange, len(s.commits))
	for k, v := range s.commits {
		commits[k] = v
	}
	requests := make(map[requestKey]store.DeploymentRequest, len(s.requests))
	for k, v := range s.requests {
		requests[k] = v
	}
	uses := make(map[string]*store.GrantUse, len(s.uses))
	for k, v := range s.uses {
		uses[k] = v
	}
	return view{uses: uses, answers: flags(s.answers), last: last, commits: commits, requests: requests, packets: packets, ledger: s.ledger, targets: targets, protect: protect, head: s.head, records: s.records[:len(s.records):len(s.records)], changes: maps(s.changes), cleared: flags(s.cleared), defs: s.defs,
		tokens: tokens, keys: s.keys, lkeys: s.lkeys, feeds: feeds, atts: atts, glass: glass, trees: trees}, nil
}

func maps(m map[string]store.Change) map[string]store.Change {
	out := make(map[string]store.Change, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func flags(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (t *tx) view() (view, error) {
	if err := t.lock(); err != nil {
		return view{}, err
	}
	defer t.mu.Unlock()
	v, err := t.s.view()
	if err != nil {
		return v, err
	}
	v.head = t.head
	v.records = append(v.records, t.records...)
	for id, c := range t.changes {
		v.changes[id] = c
	}
	for id := range t.cleared {
		v.cleared[id] = true
	}
	if t.defs != nil {
		v.defs = *t.defs
	}
	for src, ts := range t.targets {
		v.targets[src] = ts
	}
	for c, p := range t.protect {
		v.protect[c] = p
	}
	for id, tk := range t.tokens {
		v.tokens[id] = tk
	}
	for c, f := range t.feeds {
		v.feeds[c] = f
	}
	for id, a := range t.atts {
		v.atts[id] = a
	}
	for id, pk := range t.packets {
		if _, ok := v.packets[id]; !ok {
			v.packets[id] = pk
		}
	}
	for id, b := range t.glass {
		v.glass[id] = b
	}
	for k, tp := range t.trees {
		v.trees[k] = tp
	}
	for k, l := range t.last {
		v.last[k] = l
	}
	for k, c := range t.commits {
		v.commits[k] = c
	}
	for k, d := range t.requests {
		v.requests[k] = d
	}
	for id, u := range t.uses {
		v.uses[id] = u
	}
	for c, a := range t.answers {
		v.answers[c] = a
	}
	if t.keys != nil {
		v.keys = t.keys
	}
	if t.lkeys != nil {
		v.lkeys = t.lkeys
	}
	return v, nil
}

// The Reader methods, on the committed state (Store) or the transaction's (tx).

func (s *Store) Head(ctx context.Context) (int64, string, error) {
	return withView(s.view, view.headOf)
}
func (t *tx) Head(ctx context.Context) (int64, string, error) { return withView(t.view, view.headOf) }

func withView(get func() (view, error), f func(view) (int64, string, error)) (int64, string, error) {
	v, err := get()
	if err != nil {
		return 0, "", err
	}
	return f(v)
}

func (v view) headOf() (int64, string, error) { return v.head.Count - 1, v.head.Head, nil }

func (s *Store) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.recordsFrom(from, limit)
}

func (t *tx) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.recordsFrom(from, limit)
}

func decode(b []byte) store.Record {
	v, err := canon.Parse(b)
	if err != nil {
		panic("memory: stored record does not parse: " + err.Error()) // Seal produced it
	}
	return v.(map[string]any)
}

func (v view) recordsFrom(from int64, limit int) ([]store.Record, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("store: limit %d", limit)
	}
	if from < 0 {
		from = 0
	}
	out := []store.Record{}
	for i := from; i < int64(len(v.records)) && len(out) < limit; i++ {
		out = append(out, decode(v.records[i]))
	}
	return out, nil
}

func (s *Store) EventRecord(ctx context.Context, provider, kind, source, eventID string, outside bool) (store.Record, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.eventRecord(provider, kind, source, eventID, outside)
}

func (t *tx) EventRecord(ctx context.Context, provider, kind, source, eventID string, outside bool) (store.Record, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.eventRecord(provider, kind, source, eventID, outside)
}

func (v view) eventRecord(provider, kind, source, eventID string, outside bool) (store.Record, error) {
	for _, b := range v.records {
		r := decode(b)
		src, _ := r["source"].(map[string]any)
		p, _ := r["provider"].(map[string]any)
		name, _ := src["name"].(string)
		if id, ok := src["event_id"].(string); ok && id == eventID && name == source && p["name"] == provider && r["tool"] == kind &&
			evidence.FromAnotherCluster(r) == outside {
			return r, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Store) LatestHealth(ctx context.Context, scope, source string) (store.Record, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.latestHealth(scope, source)
}

func (t *tx) LatestHealth(ctx context.Context, scope, source string) (store.Record, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.latestHealth(scope, source)
}

func (v view) latestHealth(scope, source string) (store.Record, error) {
	for i := len(v.records) - 1; i >= 0; i-- {
		r := decode(v.records[i])
		src, _ := r["source"].(map[string]any)
		if r["tool"] == "observation.health" && r["scope"] == scope && src["name"] == source {
			return r, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Store) LatestConfig(ctx context.Context, principal string) (store.Record, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.latestConfig(principal)
}

func (t *tx) LatestConfig(ctx context.Context, principal string) (store.Record, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.latestConfig(principal)
}

func (v view) latestConfig(principal string) (store.Record, error) {
	for i := len(v.records) - 1; i >= 0; i-- {
		r := decode(v.records[i])
		if r["tool"] == "deploy.config" && r["principal"] == principal {
			return r, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Store) LatestModel(ctx context.Context, app, env, cluster string, object store.ServingObject, except string) (store.Record, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.latestModel(app, env, cluster, object, except)
}

func (t *tx) LatestModel(ctx context.Context, app, env, cluster string, object store.ServingObject, except string) (store.Record, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.latestModel(app, env, cluster, object, except)
}

// latestModel mirrors the Postgres read: the target's newest store.LatestModelWindow registration records with
// serving_models are the window, and the object is matched among them only.
func (v view) latestModel(app, env, cluster string, object store.ServingObject, except string) (store.Record, error) {
	seen := 0
	for i := len(v.records) - 1; i >= 0 && seen < store.LatestModelWindow; i-- {
		r := decode(v.records[i])
		if r["tool"] != "deploy.request" && r["tool"] != "deploy.recorded" {
			continue
		}
		if _, ok := r["serving_models"]; !ok {
			continue
		}
		c, _ := r["change"].(map[string]any)
		if c["app"] != app || c["env"] != env || c["cluster"] != cluster {
			continue
		}
		seen++ // in the window, whatever else it is
		models, _ := r["serving_models"].([]any)
		if !slices.ContainsFunc(models, object.Names) {
			continue
		}
		// a pushed commit's (target repo@head; a pull request's is repo#pr@head), and not denied
		if target, _ := r["target"].(string); strings.Contains(target, "#") {
			continue
		}
		if c["state"] == "denied" || c["id"] == except {
			continue
		}
		// CF-45: a model that ran. A record-only registration always did; an enforced one only if its change was ever cleared.
		if id, _ := c["id"].(string); r["tool"] == "deploy.request" && !v.everCleared(id) {
			continue
		}
		return r, nil
	}
	return nil, store.ErrNotFound
}

// everCleared mirrors the Postgres read: a change with a row answers from the flag PutChange keeps, or its state
// cleared; one with no row (a store loaded from a chain) from the chain's deploy.clear records whose change state is cleared, as the backfill does.
func (v view) everCleared(id string) bool {
	if v.cleared[id] {
		return true
	}
	if c, ok := v.changes[id]; ok {
		return c.State == store.StateCleared
	}
	for _, raw := range v.records {
		r := decode(raw)
		if c, _ := r["change"].(map[string]any); r["tool"] == "deploy.clear" && c["id"] == id && c["state"] == store.StateCleared {
			return true
		}
	}
	return false
}

func (s *Store) HasOutcome(ctx context.Context, seq int64) (bool, error) {
	v, err := s.view()
	if err != nil {
		return false, err
	}
	return v.hasOutcome(seq), nil
}

func (t *tx) HasOutcome(ctx context.Context, seq int64) (bool, error) {
	v, err := t.view()
	if err != nil {
		return false, err
	}
	return v.hasOutcome(seq), nil
}

func (s *Store) HasCoreStatement(ctx context.Context) (bool, error) {
	v, err := s.view()
	if err != nil {
		return false, err
	}
	return v.hasCoreStatement(), nil
}

func (t *tx) HasCoreStatement(ctx context.Context) (bool, error) {
	v, err := t.view()
	if err != nil {
		return false, err
	}
	return v.hasCoreStatement(), nil
}

// hasOutcome: some record's outcome_of.seq is seq (the Postgres index compares the number's text; a seq is written without
// leading zeros, so the two agree).
func (v view) hasOutcome(seq int64) bool {
	want := strconv.FormatInt(seq, 10)
	for _, b := range v.records {
		r := decode(b)
		of, ok := r["outcome_of"].(map[string]any)
		if !ok {
			continue
		}
		switch n := of["seq"].(type) {
		case json.Number:
			if n.String() == want {
				return true
			}
		case string:
			if n == want {
				return true
			}
		}
	}
	return false
}

func (v view) hasCoreStatement() bool {
	for _, b := range v.records {
		r := decode(b)
		if r["tool"] != store.StatementIssueTool || r["boundary"] != "deployment" {
			continue
		}
		if pv, _ := r["provider"].(map[string]any); pv["name"] != evidence.CoreProviderName {
			continue
		}
		tool, stmt := false, false
		vs, _ := r["verified"].([]any)
		for _, x := range vs {
			tool = tool || x == "tool"
			stmt = stmt || x == "statement"
		}
		if tool && stmt {
			return true
		}
	}
	return false
}

func (s *Store) Receipts(ctx context.Context, repo string, pr int, tools []string) ([]store.Record, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.receipts(repo, pr, tools), nil
}

func (t *tx) Receipts(ctx context.Context, repo string, pr int, tools []string) ([]store.Record, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.receipts(repo, pr, tools), nil
}

// text is Postgres ->> on a jsonb value: a string's text, a number's literal; nil for null, objects and arrays
// (which ->> prints as JSON text; no receipt field holds one).
func text(x any) (string, bool) {
	switch v := x.(type) {
	case string:
		return v, true
	case json.Number:
		return string(v), true
	case bool:
		return strconv.FormatBool(v), true
	}
	return "", false
}

// receipts matches pg's query: record->>'tool' = ANY(tools) AND effect->>'repo' = repo AND effect->>'pr' = pr.
func (v view) receipts(repo string, pr int, tools []string) []store.Record {
	out := []store.Record{}
	want := strconv.Itoa(pr)
	for _, b := range v.records {
		r := decode(b)
		tool, ok := text(r["tool"])
		if !ok || !slices.Contains(tools, tool) {
			continue
		}
		eff, ok := r["effect"].(map[string]any)
		if !ok {
			continue
		}
		if er, ok := text(eff["repo"]); !ok || er != repo {
			continue
		}
		if ep, ok := text(eff["pr"]); !ok || ep != want {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *Store) Assurance(ctx context.Context, seq int64) (string, error) {
	v, err := s.view()
	if err != nil {
		return "", err
	}
	return v.assurance(seq)
}

func (t *tx) Assurance(ctx context.Context, seq int64) (string, error) {
	v, err := t.view()
	if err != nil {
		return "", err
	}
	return v.assurance(seq)
}

// assurance: a record under the latest witnessed checkpoint (store.PutLedgerCheckpoint) is checkpointed, every
// other is recorded-not-checkpointed (the pg default).
func (v view) assurance(seq int64) (string, error) {
	if seq < 0 || seq >= int64(len(v.records)) {
		return "", store.ErrNotFound
	}
	if v.ledger != nil && seq < v.ledger.Size {
		return store.AssuranceCheckpointed, nil
	}
	return store.AssuranceRecorded, nil
}

func (s *Store) Change(ctx context.Context, id string) (store.Change, error) {
	v, err := s.view()
	if err != nil {
		return store.Change{}, err
	}
	return v.change(id)
}

func (t *tx) Change(ctx context.Context, id string) (store.Change, error) {
	v, err := t.view()
	if err != nil {
		return store.Change{}, err
	}
	return v.change(id)
}

func (v view) change(id string) (store.Change, error) {
	c, ok := v.changes[id]
	if !ok {
		return store.Change{}, store.ErrNotFound
	}
	c.Record = bytes.Clone(c.Record)
	return c, nil
}

func (s *Store) ChangesForPR(ctx context.Context, repo string, pr int) ([]store.Change, error) {
	return s.changesWhere(func(c store.Change) bool { return c.Repo == repo && c.PR == pr })
}

func (t *tx) ChangesForPR(ctx context.Context, repo string, pr int) ([]store.Change, error) {
	return t.changesWhere(func(c store.Change) bool { return c.Repo == repo && c.PR == pr })
}

func (s *Store) ChangesForHead(ctx context.Context, repo, head string) ([]store.Change, error) {
	return s.changesWhere(func(c store.Change) bool { return c.Repo == repo && c.Head == head })
}

func (t *tx) ChangesForHead(ctx context.Context, repo, head string) ([]store.Change, error) {
	return t.changesWhere(func(c store.Change) bool { return c.Repo == repo && c.Head == head })
}

func (s *Store) ChangesCleared(ctx context.Context, app, env string) ([]store.Change, error) {
	return s.changesWhere(func(c store.Change) bool { return c.App == app && c.Env == env && c.State == "cleared" })
}

func (t *tx) ChangesCleared(ctx context.Context, app, env string) ([]store.Change, error) {
	return t.changesWhere(func(c store.Change) bool { return c.App == app && c.Env == env && c.State == "cleared" })
}

func (s *Store) ChangesApplied(ctx context.Context, cluster, env string, since, until time.Time, limit int) ([]store.Change, error) {
	rows, err := s.changesWhere(func(c store.Change) bool { return c.Env == env })
	return store.KeepApplied(rows, cluster, env, since, until, limit), err
}

func (t *tx) ChangesApplied(ctx context.Context, cluster, env string, since, until time.Time, limit int) ([]store.Change, error) {
	rows, err := t.changesWhere(func(c store.Change) bool { return c.Env == env })
	return store.KeepApplied(rows, cluster, env, since, until, limit), err
}

func (s *Store) ChangesHolding(ctx context.Context) ([]store.Change, error) {
	return s.changesWhere(func(c store.Change) bool { return c.State == "holding" })
}

func (t *tx) ChangesHolding(ctx context.Context) ([]store.Change, error) {
	return t.changesWhere(func(c store.Change) bool { return c.State == "holding" })
}

func (s *Store) CountHolding(ctx context.Context, cluster string) (int, error) {
	held, err := s.ChangesHolding(ctx)
	return countCluster(held, cluster), err
}

func (t *tx) CountHolding(ctx context.Context, cluster string) (int, error) {
	held, err := t.ChangesHolding(ctx)
	return countCluster(held, cluster), err
}

// countCluster is how many of cs name cluster in their record.
func countCluster(cs []store.Change, cluster string) int {
	n := 0
	for _, c := range cs {
		var r struct {
			Cluster string `json:"cluster"`
		}
		if json.Unmarshal(c.Record, &r) == nil && r.Cluster == cluster {
			n++
		}
	}
	return n
}

func (s *Store) ChangesUndelivered(ctx context.Context) ([]store.Change, error) {
	return s.changesWhere(store.Undelivered)
}

func (t *tx) ChangesUndelivered(ctx context.Context) ([]store.Change, error) {
	return t.changesWhere(store.Undelivered)
}

func (s *Store) changesWhere(keep func(store.Change) bool) ([]store.Change, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.changesWhere(keep), nil
}

func (t *tx) changesWhere(keep func(store.Change) bool) ([]store.Change, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.changesWhere(keep), nil
}

// changesWhere orders as pg does: by record->>'created_at' (missing last), then id for a stable tie-break.
func (v view) changesWhere(keep func(store.Change) bool) []store.Change {
	out := []store.Change{}
	for _, c := range v.changes {
		if keep(c) {
			c.Record = bytes.Clone(c.Record)
			out = append(out, c)
		}
	}
	created := func(c store.Change) (string, bool) {
		var r struct {
			CreatedAt *string `json:"created_at"`
		}
		if json.Unmarshal(c.Record, &r) != nil || r.CreatedAt == nil {
			return "", false
		}
		return *r.CreatedAt, true
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, aok := created(out[i])
		b, bok := created(out[j])
		if aok != bok {
			return aok // NULLs last, as Postgres sorts ASC
		}
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) Targets(ctx context.Context) ([]store.TargetSet, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.targetSets(), nil
}

func (t *tx) Targets(ctx context.Context) ([]store.TargetSet, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.targetSets(), nil
}

// targetSets orders by source, bytewise.
func (v view) targetSets() []store.TargetSet {
	out := make([]store.TargetSet, 0, len(v.targets))
	for _, ts := range v.targets {
		ts.Doc = bytes.Clone(ts.Doc)
		out = append(out, ts)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

func (s *Store) Protections(ctx context.Context) ([]store.ProtectionSet, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.protections(), nil
}

func (t *tx) Protections(ctx context.Context) ([]store.ProtectionSet, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.protections(), nil
}

// protections orders by cluster, bytewise.
func (v view) protections() []store.ProtectionSet {
	out := make([]store.ProtectionSet, 0, len(v.protect))
	for _, p := range v.protect {
		p.Doc = bytes.Clone(p.Doc)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cluster < out[j].Cluster })
	return out
}

func (s *Store) Definitions(ctx context.Context) ([]store.Definition, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.definitions(), nil
}

func (t *tx) Definitions(ctx context.Context) ([]store.Definition, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.definitions(), nil
}

// definitions orders as pg does: by state, then name (byte order; pg uses COLLATE "C").
func (v view) definitions() []store.Definition {
	out := make([]store.Definition, len(v.defs))
	for i, d := range v.defs {
		d.Record = bytes.Clone(d.Record)
		out[i] = d
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State < out[j].State
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (s *Store) Token(ctx context.Context, changeID string) (store.Token, error) {
	v, err := s.view()
	if err != nil {
		return store.Token{}, err
	}
	return v.token(changeID)
}

func (t *tx) Token(ctx context.Context, changeID string) (store.Token, error) {
	v, err := t.view()
	if err != nil {
		return store.Token{}, err
	}
	return v.token(changeID)
}

func (v view) token(id string) (store.Token, error) {
	tk, ok := v.tokens[id]
	if !ok {
		return store.Token{}, store.ErrNotFound
	}
	return cloneToken(tk), nil
}

func (s *Store) TokensDue(ctx context.Context, due time.Time, keyID string, limit int) ([]store.Token, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.tokensDue(due, keyID, limit), nil
}

func (t *tx) TokensDue(ctx context.Context, due time.Time, keyID string, limit int) ([]store.Token, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.tokensDue(due, keyID, limit), nil
}

func (v view) tokensDue(due time.Time, keyID string, limit int) []store.Token {
	out := []store.Token{}
	for _, tk := range v.tokens {
		if tk.RevokedAt == nil && (tk.ExpiresAt.Before(due) || tk.KeyID != keyID) {
			out = append(out, cloneToken(tk))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ExpiresAt.Before(out[j].ExpiresAt)
		}
		return out[i].ChangeID < out[j].ChangeID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Store) SigningKeys(ctx context.Context, since time.Time) ([]store.SigningKey, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.signingKeys(since), nil
}

func (t *tx) SigningKeys(ctx context.Context, since time.Time) ([]store.SigningKey, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.signingKeys(since), nil
}

func (v view) signingKeys(since time.Time) []store.SigningKey {
	out := []store.SigningKey{}
	for _, k := range v.keys {
		if k.RetiredAt == nil || k.RetiredAt.After(since) {
			k.JWK = bytes.Clone(k.JWK)
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].KeyID < out[j].KeyID
	})
	return out
}

func (s *Store) LiveTokens(ctx context.Context, cluster string, now time.Time, limit int) ([]store.Token, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.liveTokens(cluster, now, limit), nil
}

func (t *tx) LiveTokens(ctx context.Context, cluster string, now time.Time, limit int) ([]store.Token, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.liveTokens(cluster, now, limit), nil
}

func (v view) liveTokens(cluster string, now time.Time, limit int) []store.Token {
	out := []store.Token{}
	for _, tk := range v.tokens {
		if tk.Cluster == cluster && tk.RevokedAt == nil && tk.ExpiresAt.After(now) {
			out = append(out, cloneToken(tk))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ChangeID < out[j].ChangeID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Store) Feed(ctx context.Context, cluster string) (store.Feed, error) {
	v, err := s.view()
	if err != nil {
		return store.Feed{}, err
	}
	return v.feed(cluster)
}

func (t *tx) Feed(ctx context.Context, cluster string) (store.Feed, error) {
	v, err := t.view()
	if err != nil {
		return store.Feed{}, err
	}
	return v.feed(cluster)
}

func (v view) feed(cluster string) (store.Feed, error) {
	f, ok := v.feeds[cluster]
	if !ok {
		return store.Feed{}, store.ErrNotFound
	}
	return cloneFeed(f), nil
}

func (s *Store) FeedClusters(ctx context.Context) ([]string, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.feedClusters(), nil
}

func (t *tx) FeedClusters(ctx context.Context) ([]string, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.feedClusters(), nil
}

func (v view) feedClusters() []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, tk := range v.tokens {
		add(tk.Cluster)
	}
	for c := range v.feeds {
		add(c)
	}
	sort.Strings(out)
	return out
}

func (s *Store) Breakglass(ctx context.Context, id string) (store.Breakglass, error) {
	v, err := s.view()
	if err != nil {
		return store.Breakglass{}, err
	}
	return v.breakglass(id)
}

func (t *tx) Breakglass(ctx context.Context, id string) (store.Breakglass, error) {
	v, err := t.view()
	if err != nil {
		return store.Breakglass{}, err
	}
	return v.breakglass(id)
}

func (v view) breakglass(id string) (store.Breakglass, error) {
	b, ok := v.glass[id]
	if !ok {
		return store.Breakglass{}, store.ErrNotFound
	}
	b.Record = bytes.Clone(b.Record)
	return b, nil
}

func (s *Store) BreakglassOpen(ctx context.Context) ([]store.Breakglass, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.breakglassOpen(), nil
}

func (t *tx) BreakglassOpen(ctx context.Context) ([]store.Breakglass, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.breakglassOpen(), nil
}

func (v view) breakglassOpen() []store.Breakglass {
	out := []store.Breakglass{}
	for _, b := range v.glass {
		if b.State == "open" {
			b.Record = bytes.Clone(b.Record)
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ExpiresAt.Before(out[j].ExpiresAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *tx) PutAttestation(ctx context.Context, a store.Attestation) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if a.ChangeID == "" || a.Digest == "" || !json.Valid(a.Bundle) {
		return errors.New("memory: an attestation needs a change id, a digest and a JSON bundle")
	}
	t.atts[a.ChangeID] = cloneAttestation(a)
	return nil
}

func cloneAttestation(a store.Attestation) store.Attestation {
	a.Bundle = bytes.Clone(a.Bundle)
	if a.RekorLogIndex != nil {
		n := *a.RekorLogIndex
		a.RekorLogIndex = &n
	}
	return a
}

func (s *Store) Attestation(ctx context.Context, changeID string) (store.Attestation, error) {
	v, err := s.view()
	if err != nil {
		return store.Attestation{}, err
	}
	return v.attestation(changeID)
}

func (t *tx) Attestation(ctx context.Context, changeID string) (store.Attestation, error) {
	v, err := t.view()
	if err != nil {
		return store.Attestation{}, err
	}
	return v.attestation(changeID)
}

func (v view) attestation(id string) (store.Attestation, error) {
	a, ok := v.atts[id]
	if !ok {
		return store.Attestation{}, store.ErrNotFound
	}
	return cloneAttestation(a), nil
}

var _ store.Ledger = (*Store)(nil)

// LedgerCheckpoint is the latest witnessed checkpoint (store.ErrNotFound when none).
func (s *Store) LedgerCheckpoint(ctx context.Context) (store.LedgerCheckpoint, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return store.LedgerCheckpoint{}, ErrClosed
	}
	if s.ledger == nil {
		return store.LedgerCheckpoint{}, store.ErrNotFound
	}
	return *s.ledger, nil
}

// PutLedgerCheckpoint records cp as the latest witnessed checkpoint; every record under it becomes checkpointed.
func (s *Store) PutLedgerCheckpoint(ctx context.Context, cp store.LedgerCheckpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := store.CheckLedgerCheckpoint(s.ledger, cp, int64(len(s.records))); err != nil {
		return err
	}
	c := cp
	s.ledger = &c
	return nil
}

// MarkCheckpointed marks nothing: here a record's assurance follows the held checkpoint directly (view.assurance).
func (s *Store) MarkCheckpointed(ctx context.Context, below int64, batch int) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrClosed
	}
	return 0, nil
}

func (t *tx) PutPacket(ctx context.Context, p store.Packet) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if p.ID == "" || p.Digest == "" || len(p.Bundle) == 0 || !json.Valid(p.Meta) {
		return errors.New("memory: a packet needs an id, a digest, a bundle and JSON meta")
	}
	if _, ok := t.packets[p.ID]; ok {
		return nil
	}
	p.Bundle, p.Meta = bytes.Clone(p.Bundle), bytes.Clone(p.Meta)
	p.Size = int64(len(p.Bundle))
	p.CreatedAt = time.Now().UTC()
	t.packets[p.ID] = p
	return nil
}

func (s *Store) Packet(ctx context.Context, id string) (store.Packet, error) {
	v, err := s.view()
	if err != nil {
		return store.Packet{}, err
	}
	return v.packet(id)
}

func (t *tx) Packet(ctx context.Context, id string) (store.Packet, error) {
	v, err := t.view()
	if err != nil {
		return store.Packet{}, err
	}
	return v.packet(id)
}

func (v view) packet(id string) (store.Packet, error) {
	p, ok := v.packets[id]
	if !ok {
		return store.Packet{}, store.ErrNotFound
	}
	return p, nil
}

func (s *Store) TreePeople(ctx context.Context, key string) (store.TreePeople, error) {
	v, err := s.view()
	if err != nil {
		return store.TreePeople{}, err
	}
	return v.treePeople(key)
}

func (t *tx) TreePeople(ctx context.Context, key string) (store.TreePeople, error) {
	v, err := t.view()
	if err != nil {
		return store.TreePeople{}, err
	}
	return v.treePeople(key)
}

func (s *Store) TreePeopleForTarget(ctx context.Context, target string, since time.Time, limit int) ([]store.TreePeople, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.treePeopleForTarget(target, since, limit), nil
}

func (t *tx) TreePeopleForTarget(ctx context.Context, target string, since time.Time, limit int) ([]store.TreePeople, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.treePeopleForTarget(target, since, limit), nil
}

func (v view) treePeopleForTarget(target string, since time.Time, limit int) []store.TreePeople {
	var out []store.TreePeople
	for _, tp := range v.trees {
		if tp.Target == target && tp.HasSource && !tp.UpdatedAt.Before(since) {
			tp.Record = bytes.Clone(tp.Record)
			out = append(out, tp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].Key < out[j].Key
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (v view) treePeople(key string) (store.TreePeople, error) {
	tp, ok := v.trees[key]
	if !ok {
		return store.TreePeople{}, store.ErrNotFound
	}
	tp.Record = bytes.Clone(tp.Record)
	return tp, nil
}

func (t *tx) PutTreePeople(ctx context.Context, tp store.TreePeople) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if tp.Key == "" || !json.Valid(tp.Record) {
		return errors.New("memory: a tree's people need a key and a JSON record")
	}
	tp.Record = bytes.Clone(tp.Record)
	t.trees[tp.Key] = tp
	return nil
}
