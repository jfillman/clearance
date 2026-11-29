package ledger

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store"
)

// ToolKeyRotate is the chain record the core writes when a log key rotation starts (C-20).
const ToolKeyRotate = "ledger.key.rotate"

// Rotation settings: the lead a routine rotation gives the witnesses, and the range of the maximum key age.
const (
	DefaultRotationLead = 10 * time.Minute
	MinKeyMaxAge        = 24 * time.Hour
	MaxKeyMaxAge        = 8760 * time.Hour
)

// ErrRotationNeedsMinted is a rotation asked of a core whose log key is not minted: a key read from a file is rotated by
// the operator, by hand (docs/core.md).
var ErrRotationNeedsMinted = errors.New("ledger: rotating the log key needs CLEARANCE_LEDGER_KEY_SOURCE=minted; a key read from a file is rotated by hand")

// PendingError is a rotation refused because another is pending: the key it adds has not started signing yet.
type PendingError struct {
	KeyID     string
	NotBefore time.Time
}

func (e *PendingError) Error() string {
	return fmt.Sprintf("ledger: a rotation is already pending: key %s starts signing at %s", e.KeyID, e.NotBefore.UTC().Format(time.RFC3339))
}

// ErrKeyLimit is a log that already holds the most keys it may (store.LedgerKeyMax).
var ErrKeyLimit = fmt.Errorf("ledger: the log already holds %d keys, the most it may", store.LedgerKeyMax)

// RotateOptions are the rotation settings (CLEARANCE_LEDGER_KEY_ROTATION_LEAD, CLEARANCE_LEDGER_KEY_MAX_AGE).
type RotateOptions struct {
	// Lead is how far ahead of now a routine rotation's new key starts signing: the window for every witness to learn the
	// key first (zero: DefaultRotationLead).
	Lead time.Duration
	// MaxAge, when set, rotates the log's key once the key in use is older than this (zero: never).
	MaxAge time.Duration
	// Generations, when not zero, is how many key generations the core may read back from its key store: a rotation that
	// would make a later generation is refused (ErrGenerationLimit) before anything is stored.
	Generations int
}

// ErrGenerationLimit is a rotation past the key generations the core's key store grant can read back.
var ErrGenerationLimit = errors.New("ledger: the next key generation is past what the core may read back from its key store (ledger.key.generations): raise it, then rotate")

// RotateRequest is one rotation.
type RotateRequest struct {
	// Emergency starts the new key now: no lead. For a key that may have leaked.
	Emergency bool
	// Reason is recorded in the chain.
	Reason string
	// Principal, Initiator and Delegate are who asked, as the chain records them ("" and nil: the core itself, a scheduled
	// rotation). InitiatorVerified says the core checked the initiator itself (the admin signed in, no delegate).
	Principal         string
	Initiator         map[string]any
	Delegate          *string
	InitiatorVerified bool
	// Scheduled marks a rotation the core started because the key in use is older than MaxAge.
	Scheduled bool
}

// Rotation is what a rotation did.
type Rotation struct {
	KeyID         string    `json:"key_id"`
	NotBefore     time.Time `json:"-"`
	PreviousKeyID string    `json:"previous_key_id"`
	Emergency     bool      `json:"emergency"`
	// Supersedes is the pending key an emergency rotation replaced (it never signs), when there was one.
	Supersedes string `json:"supersedes,omitempty"`
	Seq        int64  `json:"-"`
	Hash       string `json:"-"`
}

// Rotator rotates a minted log key (C-20) and keeps the Keyring level with the key table. One Rotator serves a core:
// the rotate route calls Rotate, and the core's expiry loop calls Tick.
type Rotator struct {
	cfg  MintConfig
	ring *Keyring
	opt  RotateOptions

	mu sync.Mutex
}

// NewRotator is the rotator of the ring EnsureKey returned (LogKey.Ring), over the same store, key store and clock.
func NewRotator(c MintConfig, ring *Keyring, opt RotateOptions) (*Rotator, error) {
	if ring == nil {
		return nil, ErrRotationNeedsMinted
	}
	if c.Origin == "" {
		c.Origin = DefaultOrigin
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if opt.Lead <= 0 {
		opt.Lead = DefaultRotationLead
	}
	if opt.MaxAge != 0 && (opt.MaxAge < MinKeyMaxAge || opt.MaxAge > MaxKeyMaxAge) {
		return nil, fmt.Errorf("ledger: the key's maximum age is 24h to 8760h, not %s", opt.MaxAge)
	}
	if _, ok := c.Store.(store.LedgerKeyReader); !ok {
		return nil, errors.New("ledger: the store cannot hold the log's keys")
	}
	return &Rotator{cfg: c, ring: ring, opt: opt}, nil
}

// Options are the settings in force.
func (r *Rotator) Options() RotateOptions { return r.opt }

func (r *Rotator) rows(ctx context.Context) ([]store.LedgerKey, error) {
	rows, err := r.cfg.Store.(store.LedgerKeyReader).LedgerKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("ledger: reading the log's keys: %w", err)
	}
	return rows, nil
}

// pendingOf is the origin's key that has not started signing at now, if any.
func pendingOf(rows []store.LedgerKey, origin string, now time.Time) *store.LedgerKey {
	for i := range rows {
		if rows[i].Origin == origin && rows[i].NotAfter == nil && rows[i].NotBefore.After(now) { // a superseded key has a not_after
			return &rows[i]
		}
	}
	return nil
}

// currentAt is the origin's key in use at now: started, and not yet closed.
func currentAt(rows []store.LedgerKey, origin string, now time.Time) *store.LedgerKey {
	var cur *store.LedgerKey
	for i := range rows {
		r := &rows[i]
		if r.Origin == origin && !r.NotBefore.After(now) && (r.NotAfter == nil || r.NotAfter.After(now)) {
			cur = r
		}
	}
	return cur
}

// Rotate starts a rotation: it mints the next key, publishes it with its not_before ahead (Lead, or now when emergency)
// and closes the key in use at that instant, in one transaction with the chain record. The core keeps signing with the
// key in use until not_before. A rotation while another is pending is a *PendingError.
func (r *Rotator) Rotate(ctx context.Context, req RotateRequest) (Rotation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotateLocked(ctx, req)
}

// plan decides what a rotation at clock time at would do: the pending key it supersedes (an emergency over a pending one),
// the key it replaces, and the new key's not_before (whole seconds, and at least the lead after at: a rotation never gives
// the witnesses less than the lead it promised).
func (r *Rotator) plan(rows []store.LedgerKey, at time.Time, req RotateRequest) (pending, open *store.LedgerKey, notBefore time.Time, err error) {
	c := r.cfg
	now := at.UTC().Truncate(time.Second)
	pending = pendingOf(rows, c.Origin, now)
	if pending != nil && !req.Emergency {
		return nil, nil, time.Time{}, &PendingError{KeyID: pending.KeyID, NotBefore: pending.NotBefore}
	}
	// open is the key the new one replaces: the open key, or, when an emergency supersedes a pending rotation, the key in
	// use (the one closed at the pending key's not_before).
	open = openKey(rows, c.Origin)
	if open != nil && pending != nil {
		open = nil
		for i := range rows {
			if rows[i].Origin == c.Origin && rows[i].NotAfter != nil && rows[i].NotAfter.Equal(pending.NotBefore) && !rows[i].NotBefore.After(now) {
				open = &rows[i]
			}
		}
	}
	if open == nil {
		return nil, nil, time.Time{}, errors.New("ledger: the log has no key to rotate from")
	}
	if len(rows) >= store.LedgerKeyMax {
		return nil, nil, time.Time{}, ErrKeyLimit
	}
	if req.Emergency {
		notBefore = now
	} else {
		notBefore = at.UTC().Add(r.opt.Lead).Truncate(time.Second)
		if notBefore.Before(at.UTC().Add(r.opt.Lead)) {
			notBefore = notBefore.Add(time.Second) // round up: the published switch is never sooner than the lead
		}
	}
	if !notBefore.After(open.NotBefore) { // a key minted this very second: the new one starts a second after it
		notBefore = open.NotBefore.Add(time.Second)
	}
	if pending != nil && !notBefore.Before(pending.NotBefore) { // it would not start before the pending key: nothing to supersede
		return nil, nil, time.Time{}, &PendingError{KeyID: pending.KeyID, NotBefore: pending.NotBefore}
	}
	return pending, open, notBefore, nil
}

func (r *Rotator) rotateLocked(ctx context.Context, req RotateRequest) (Rotation, error) {
	c := r.cfg
	rows, err := r.rows(ctx)
	if err != nil {
		return Rotation{}, err
	}
	now := c.Clock().UTC()
	pending, open, notBefore, err := r.plan(rows, now, req)
	if err != nil {
		return Rotation{}, err
	}
	gen := nextGeneration(rows)
	if r.opt.Generations > 0 && gen > r.opt.Generations {
		return Rotation{}, ErrGenerationLimit
	}
	key, pub, err := prepareKey(ctx, c, gen)
	if err != nil {
		return Rotation{}, err
	}
	// The replacement signer and verifier are built before anything is committed: a key that cannot be loaded is refused here,
	// not found out after the old key's period has been closed.
	newSigner, _, err := f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(key.Secret)))
	if err != nil {
		return Rotation{}, fmt.Errorf("ledger: the new log key %s is not an Ed25519 signed-note secret key", key.KeyID)
	}
	newVerifier, err := note.NewVerifier(VKey(c.Origin, pub))
	if err != nil {
		return Rotation{}, fmt.Errorf("ledger: the new log key %s has no verifier: %w", key.KeyID, err)
	}
	// An emergency rotation decides, and commits, with the ring held: no signature can be made from the moment the clock is
	// read until the new key is installed, so a pending key that is not yet started when it is read cannot start signing
	// before the commit closes it (a key that did sign is never closed at its own start). If the pending key has started by
	// then, the plan is a plain emergency rotation over it, which closes it at now.
	held := false
	if req.Emergency {
		now = r.ring.hold().UTC()
		held = true
		defer func() {
			if held {
				r.ring.release()
			}
		}()
		rows2, err := r.rows(ctx)
		if err != nil {
			return Rotation{}, err
		}
		if pending, open, notBefore, err = r.plan(rows2, now, req); err != nil {
			return Rotation{}, err
		}
		if nextGeneration(rows2) != gen {
			return Rotation{}, errors.New("ledger: the log's keys changed during the rotation: try again")
		}
	}
	now = now.Truncate(time.Second)
	row := store.LedgerKey{KeyID: key.KeyID, Origin: c.Origin, Generation: gen, PublicKey: pub, NotBefore: notBefore}
	trigger, principal := "admin", req.Principal
	if req.Scheduled {
		trigger = "scheduled"
	}
	if principal == "" {
		principal = "core"
	}
	var rec store.Record
	err = c.Store.Atomic(ctx, func(tx store.Tx) error {
		w, ok := tx.(store.LedgerKeyWriter)
		if !ok {
			return errors.New("ledger: the store cannot hold the log's keys")
		}
		if pending != nil {
			err = w.SupersedeLedgerKey(ctx, row, now)
		} else {
			err = w.RotateLedgerKey(ctx, row, now)
		}
		if err != nil {
			return err
		}
		verified := maps.Clone(evidence.GatewayVerified)
		verified["ledger_key"] = true
		if req.InitiatorVerified {
			verified["initiator"] = true
		}
		wr := evidence.Core(c.Version)
		wr.Verified = verified
		var initiator any
		if req.Initiator != nil {
			initiator = req.Initiator
		}
		var delegate any
		if req.Delegate != nil {
			delegate = *req.Delegate
		}
		lkRec := map[string]any{"key_id": key.KeyID, "origin": c.Origin, "public_key": base64.StdEncoding.EncodeToString(pub),
			"not_before": pycompat.ISO(notBefore), "vkey": VKey(c.Origin, pub), "store": StoreSecret, "previous_key_id": open.KeyID,
			"previous_not_after": pycompat.ISO(notBefore), "emergency": req.Emergency, "trigger": trigger}
		if pending != nil {
			lkRec["supersedes"] = pending.KeyID
		}
		rec, err = tx.Append(ctx, store.Event{"ts": pycompat.ISO(now), "task_id": nil, "session": nil, "parent": nil,
			"principal": principal, "agent": nil, "tool": ToolKeyRotate, "tier": nil, "decision": "allow", "rule": nil,
			"target": "ledger-key:" + key.KeyID, "args_sha256": nil, "boundary": "deployment",
			"result":    fmt.Sprintf("ledger log key %s replaces %s at %s%s", key.KeyID, open.KeyID, pycompat.ISO(notBefore), reasonText(req)),
			"initiator": initiator, "delegate": delegate,
			"ledger_key": lkRec}, wr)
		return err
	})
	switch {
	case errors.Is(err, store.ErrLedgerRotationPending):
		if now, err := r.rows(ctx); err == nil { // another writer's rotation won: name its key
			if p := pendingOf(now, c.Origin, c.Clock().UTC()); p != nil {
				return Rotation{}, &PendingError{KeyID: p.KeyID, NotBefore: p.NotBefore}
			}
		}
		return Rotation{}, &PendingError{KeyID: "another rotation", NotBefore: notBefore}
	case errors.Is(err, store.ErrLedgerKeyLimit):
		return Rotation{}, ErrKeyLimit
	case err != nil:
		return Rotation{}, fmt.Errorf("ledger: recording the rotation to key %s: %w", key.KeyID, err)
	}
	out := Rotation{KeyID: key.KeyID, NotBefore: notBefore, PreviousKeyID: open.KeyID, Emergency: req.Emergency}
	if rec != nil {
		if seq, ok := seqOf(rec["seq"]); ok {
			out.Seq = seq
			out.Hash, _ = rec["hash"].(string)
		} else { // never report a hash with a made-up sequence number
			c.Log.ErrorContext(ctx, "ledger: the rotation record's sequence number is not a number", "type", fmt.Sprintf("%T", rec["seq"]))
		}
	}
	// The ring learns the new key at once, from what was built before the commit and with no read that could fail: the switch
	// needs no restart, and an emergency key signs from the next checkpoint.
	drop := ""
	if pending != nil {
		out.Supersedes, drop = pending.KeyID, pending.KeyID // the superseded key can never sign
	}
	entry := ringEntry{id: key.KeyID, notBefore: notBefore, signer: newSigner}
	if held {
		r.ring.addHeld(entry, newVerifier, drop)
		r.ring.release()
		held = false
	} else {
		r.ring.add(entry, newVerifier, drop)
	}
	c.Log.InfoContext(ctx, "ledger: log key rotation started", "key_id", key.KeyID, "replaces", open.KeyID, "not_before", pycompat.ISO(notBefore),
		"emergency", req.Emergency, "trigger", trigger)
	return out, nil
}

func reasonText(req RotateRequest) string {
	var b strings.Builder
	if req.Emergency {
		b.WriteString(" (emergency)")
	}
	if req.Reason != "" {
		b.WriteString(": " + req.Reason)
	}
	return b.String()
}

func seqOf(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number: // what the store returns
		s, err := n.Int64()
		return s, err == nil
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	}
	return 0, false
}

// Tick is the expiry loop's turn: it brings the ring level with the key table (a key another path added is loaded, so
// the switch at its not_before needs no restart) and, when MaxAge is set and the key in use is older than it with no
// rotation pending, starts a scheduled rotation. The returned Rotation is nil when none started. A failure is returned
// for the loop to log and retry on its next turn.
func (r *Rotator) Tick(ctx context.Context) (*Rotation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, err := r.rows(ctx)
	if err != nil {
		return nil, err
	}
	if err := fillRing(ctx, r.cfg, r.ring, rows); err != nil {
		return nil, err
	}
	if r.opt.MaxAge <= 0 {
		return nil, nil
	}
	now := r.cfg.Clock().UTC()
	if pendingOf(rows, r.cfg.Origin, now) != nil {
		return nil, nil
	}
	cur := currentAt(rows, r.cfg.Origin, now)
	if cur == nil || now.Sub(cur.NotBefore) <= r.opt.MaxAge {
		return nil, nil
	}
	rot, err := r.rotateLocked(ctx, RotateRequest{Scheduled: true,
		Reason: fmt.Sprintf("scheduled: key %s is older than the maximum age %s", cur.KeyID, r.opt.MaxAge)})
	if err != nil {
		return nil, err
	}
	return &rot, nil
}

// fillRing loads the keys the ring signs with from the key table and the KeyStore: the key in use at the clock's time
// and the pending one, and the verifiers of every key the log has. A private half the ring already holds is kept (the
// store is not read again for it).
func fillRing(ctx context.Context, c MintConfig, ring *Keyring, rows []store.LedgerKey) error {
	now := c.Clock()
	cur := currentAt(rows, c.Origin, now)
	if cur == nil {
		return errors.New("ledger: the log has no current key")
	}
	var entries []ringEntry
	for _, k := range []*store.LedgerKey{cur, pendingOf(rows, c.Origin, now)} {
		if k == nil {
			continue
		}
		e, err := loadEntry(ctx, c, ring, k)
		if err != nil {
			return err
		}
		entries = append(entries, e)
	}
	all := make([]note.Verifier, 0, len(rows))
	add := func(k *store.LedgerKey) error {
		v, err := note.NewVerifier(VKey(c.Origin, ed25519.PublicKey(k.PublicKey)))
		if err != nil {
			return fmt.Errorf("ledger: the recorded public key of %s: %w", k.KeyID, err)
		}
		all = append(all, v)
		return nil
	}
	if err := add(cur); err != nil { // the key in use first, then the others newest first
		return err
	}
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].Origin == c.Origin && rows[i].KeyID != cur.KeyID {
			if err := add(&rows[i]); err != nil {
				return err
			}
		}
	}
	ring.set(entries, all)
	return nil
}

// loadEntry is the signer of row k: the ring's, when it holds it, else the private half under k's generation, checked
// against the row.
func loadEntry(ctx context.Context, c MintConfig, ring *Keyring, k *store.LedgerKey) (ringEntry, error) {
	if e, ok := ring.entry(k.KeyID); ok {
		return e, nil
	}
	held, err := c.Keys.Get(ctx, k.Generation) // the private half is kept under the generation the row records
	if err != nil {
		return ringEntry{}, fmt.Errorf("ledger: the private half of log key %s: %w", k.KeyID, err)
	}
	if held.KeyID != k.KeyID {
		return ringEntry{}, fmt.Errorf("ledger: the key store holds %s where the log's key is %s", held.KeyID, k.KeyID)
	}
	signer, verifier, err := f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(held.Secret)))
	if err != nil {
		return ringEntry{}, fmt.Errorf("ledger: the stored log key %s is not an Ed25519 signed-note secret key", k.KeyID)
	}
	if pub, err := PublicOf(VKey(c.Origin, ed25519.PublicKey(k.PublicKey))); err != nil || KeyID(pub) != k.KeyID {
		return ringEntry{}, fmt.Errorf("ledger: the recorded public key of %s does not match its id", k.KeyID)
	}
	if v, err := note.NewVerifier(VKey(c.Origin, ed25519.PublicKey(k.PublicKey))); err != nil || v.KeyHash() != verifier.KeyHash() {
		return ringEntry{}, fmt.Errorf("ledger: the stored private key is not the recorded key %s", k.KeyID)
	}
	return ringEntry{id: k.KeyID, notBefore: k.NotBefore, signer: signer}, nil
}

// loadMinted builds the LogKey of a minted key: the ring that signs with the key in use (and the pending one when its
// time comes), whose verifiers are every key the table holds.
func loadMinted(ctx context.Context, c MintConfig, rows []store.LedgerKey) (LogKey, error) {
	ring := newKeyring(c.Origin, c.Clock)
	if err := fillRing(ctx, c, ring, rows); err != nil {
		return LogKey{}, err
	}
	return LogKey{Signer: ring, Verifiers: ring.Verifiers(), Ring: ring}, nil
}
