package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// LedgerKey is a public key of the evidence ledger's log: the key that signs its checkpoints (C-19). Only the public
// half is ever stored here; the private half lives behind ledger.KeyStore. A row is immutable except NotAfter, which
// is set once, when a rotation (C-20) schedules the key's retirement: at the not_before of the key that replaces it.
//
// The table's invariants, which the store enforces and no caller can step around:
//   - exactly one key has a null NotAfter (the newest: the key in use, or the pending one during a rotation);
//   - at most one key with a null NotAfter (the pending one) has a NotBefore in the future, and while it does the key in
//     use already has its NotAfter set to that same instant, so the published periods never overlap and never leave a gap;
//   - rows are immutable except NotAfter, which changes once, from null, in the transaction that adds the key replacing
//     it (RotateLedgerKey). The one exception is an emergency rotation over a pending one (SupersedeLedgerKey): the pending
//     key is closed at its own NotBefore (zero length, never used) and the key in use's NotAfter is shortened to the
//     emergency key's NotBefore. There is no other way to change or delete a row;
//   - a key id is never reused, a generation is never reused, and the log holds at most LedgerKeyMax keys.
type LedgerKey struct {
	// KeyID is "k" plus the first 16 hex of the SHA-256 of the raw public key: derived from the key, so never reused.
	KeyID string
	// Origin is the log's name, the key name of its signed notes.
	Origin string
	// Generation numbers the key in the log's life (1 for the first, then 2, ...), unique across the table: the private
	// half is kept under it, so it is looked up by this number, never by the key's place in an ordering.
	Generation int
	// PublicKey is the raw 32-byte Ed25519 key.
	PublicKey []byte
	// NotBefore is when the key starts signing; NotAfter (nil for the key in use) when it stopped.
	NotBefore time.Time
	NotAfter  *time.Time
	CreatedAt time.Time
}

// The ledger-key refusals.
var (
	// ErrLedgerKeyExists is a key id that is already recorded: a key id is never reused.
	ErrLedgerKeyExists = errors.New("store: a ledger key with this id is already recorded")
	// ErrLedgerKeyOpen is a second open key (no not_after) for one origin: at most one open key per origin.
	ErrLedgerKeyOpen = errors.New("store: the origin already has an open ledger key")
	// ErrLedgerGenerationTaken is a generation another key already has.
	ErrLedgerGenerationTaken = errors.New("store: a ledger key already has this generation")
	// ErrLedgerRotationPending is a rotation while another is pending: a key whose not_before is still ahead.
	ErrLedgerRotationPending = errors.New("store: a ledger key rotation is already pending")
	// ErrLedgerNoPending is an emergency supersede when no rotation is pending.
	ErrLedgerNoPending = errors.New("store: no ledger key rotation is pending")
	// ErrLedgerKeyLimit is a log that already holds LedgerKeyMax keys.
	ErrLedgerKeyLimit = errors.New("store: the log already holds the most keys it may")
	// ErrLedgerNoOpenKey is a rotation of a log that has no key to rotate from.
	ErrLedgerNoOpenKey = errors.New("store: the origin has no ledger key to rotate from")
	// ErrLedgerKeyInvalid is a key that is not well formed.
	ErrLedgerKeyInvalid = errors.New("store: not a valid ledger key")
)

// LedgerKeyReader reads the ledger's public keys. The in-memory store and Postgres implement it, on a store, a read-only
// reader and a transaction alike.
type LedgerKeyReader interface {
	// LedgerKeys are every key the log ever signed with, oldest first (by not_before, then key id).
	LedgerKeys(ctx context.Context) ([]LedgerKey, error)
}

// LedgerKeyMax is the most keys one log may ever hold: the hard cap on rotations.
const LedgerKeyMax = 1000

// LedgerKeyWriter writes the ledger's public keys; a Tx implements it (assert it: a Tx that does not is a store without
// minted ledger keys).
type LedgerKeyWriter interface {
	// AddLedgerKey records k as an open key: ErrLedgerKeyExists for a key id already recorded (open or closed),
	// ErrLedgerKeyOpen when the origin already has an open key, ErrLedgerKeyInvalid for a malformed key. A key with a
	// NotAfter is refused (a key is added open; a rotation closes it). It is the log's first key; every later one
	// comes in through RotateLedgerKey.
	AddLedgerKey(ctx context.Context, k LedgerKey) error
	// RotateLedgerKey records next as the pending key and, in the same transaction, sets the open key's not_after to
	// next.NotBefore (the switch instant). now is the caller's clock: a key is pending while its not_before is after it.
	// Refused, naming the rule: ErrLedgerNoOpenKey (nothing to rotate from), ErrLedgerRotationPending (a key already
	// pending), ErrLedgerKeyLimit, ErrLedgerKeyExists, ErrLedgerGenerationTaken, and ErrLedgerKeyInvalid for a malformed
	// key, a not_before before now, a not_before not after the open key's, or a generation not above the origin's highest.
	// It changes no other column of any row.
	RotateLedgerKey(ctx context.Context, next LedgerKey, now time.Time) error
	// SupersedeLedgerKey is an emergency rotation while another is pending: in one transaction the pending key's
	// not_after becomes its own not_before (a zero-length period: it never signs, and the row stays for the record), the
	// key in use's not_after is shortened from the pending key's not_before to next.NotBefore, and next is added open. This
	// is the one place a not_after that is set is ever changed, and only from the pending key's not_before to an earlier
	// instant. ErrLedgerNoPending when no key is pending, ErrLedgerRotationPending when next would not start before the
	// pending key does, and the refusals of RotateLedgerKey otherwise.
	SupersedeLedgerKey(ctx context.Context, next LedgerKey, now time.Time) error
}

var ledgerKeyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// LedgerOriginMax is the longest log name a key may carry.
const LedgerOriginMax = 128

// CheckLedgerKeyShape is the shape every implementation applies before it touches a row.
func CheckLedgerKeyShape(k LedgerKey) error {
	switch {
	case !ledgerKeyIDRe.MatchString(k.KeyID):
		return fmt.Errorf("%w: the key id is 1 to 64 of A-Z a-z 0-9 . _ -", ErrLedgerKeyInvalid)
	case k.Origin == "" || len(k.Origin) > LedgerOriginMax:
		return fmt.Errorf("%w: the origin is 1 to %d characters", ErrLedgerKeyInvalid, LedgerOriginMax)
	case k.Generation < 1:
		return fmt.Errorf("%w: the generation is 1 or more", ErrLedgerKeyInvalid)
	case len(k.PublicKey) != 32:
		return fmt.Errorf("%w: the public key is the raw 32 bytes of an Ed25519 key", ErrLedgerKeyInvalid)
	case k.NotBefore.IsZero():
		return fmt.Errorf("%w: no not_before", ErrLedgerKeyInvalid)
	case k.NotAfter != nil:
		return fmt.Errorf("%w: a key is added open; it is closed later", ErrLedgerKeyInvalid)
	}
	zero := true
	for _, b := range k.PublicKey {
		zero = zero && b == 0
	}
	if zero {
		return fmt.Errorf("%w: the public key is all zero", ErrLedgerKeyInvalid)
	}
	return nil
}

// CheckAddLedgerKey is the rule AddLedgerKey applies, for the implementations to share: existing is every key now
// recorded. A key id is never reused, and an origin has at most one open key.
func CheckAddLedgerKey(existing []LedgerKey, k LedgerKey) error {
	if err := CheckLedgerKeyShape(k); err != nil {
		return err
	}
	for _, e := range existing {
		if e.KeyID == k.KeyID {
			return ErrLedgerKeyExists
		}
	}
	for _, e := range existing {
		if e.Origin == k.Origin && e.NotAfter == nil {
			return ErrLedgerKeyOpen
		}
	}
	for _, e := range existing {
		if e.Generation == k.Generation {
			return ErrLedgerGenerationTaken
		}
	}
	if len(existing) >= LedgerKeyMax {
		return ErrLedgerKeyLimit
	}
	return nil
}

// CheckRotateLedgerKey is the rule RotateLedgerKey applies, for the implementations to share: existing is every key now
// recorded, next the pending key, now the caller's clock. It returns the open key the rotation closes (at next.NotBefore).
func CheckRotateLedgerKey(existing []LedgerKey, next LedgerKey, now time.Time) (LedgerKey, error) {
	if err := CheckLedgerKeyShape(next); err != nil {
		return LedgerKey{}, err
	}
	for _, e := range existing {
		if e.KeyID == next.KeyID {
			return LedgerKey{}, ErrLedgerKeyExists
		}
	}
	for _, e := range existing {
		if e.Generation == next.Generation {
			return LedgerKey{}, ErrLedgerGenerationTaken
		}
	}
	var open *LedgerKey
	top := 0
	for i, e := range existing {
		if e.Origin != next.Origin {
			continue
		}
		if e.NotAfter == nil {
			open = &existing[i]
		}
		top = max(top, e.Generation)
		if e.NotAfter == nil && e.NotBefore.After(now) { // a superseded key (closed at its own start) is not pending
			return LedgerKey{}, ErrLedgerRotationPending
		}
	}
	switch {
	case open == nil:
		return LedgerKey{}, ErrLedgerNoOpenKey
	case len(existing) >= LedgerKeyMax:
		return LedgerKey{}, ErrLedgerKeyLimit
	case next.NotBefore.Before(now.UTC().Truncate(time.Second)):
		return LedgerKey{}, fmt.Errorf("%w: not_before is in the past", ErrLedgerKeyInvalid)
	case !next.NotBefore.After(open.NotBefore):
		return LedgerKey{}, fmt.Errorf("%w: not_before is not after the key it replaces starts", ErrLedgerKeyInvalid)
	case next.Generation <= top:
		return LedgerKey{}, fmt.Errorf("%w: the generation is not above the log's highest (%d)", ErrLedgerKeyInvalid, top)
	}
	return *open, nil
}

// CheckSupersedeLedgerKey is the rule SupersedeLedgerKey applies: existing is every key now recorded, next the emergency
// key, now the caller's clock. It returns the pending key the rotation supersedes and the key in use whose not_after it
// shortens. The pending key is the origin's open key with a not_before after now; the key in use is the one closed at that
// not_before. next must start from now on, after the key in use started, and before the pending key would have.
func CheckSupersedeLedgerKey(existing []LedgerKey, next LedgerKey, now time.Time) (pending, inUse LedgerKey, err error) {
	if err := CheckLedgerKeyShape(next); err != nil {
		return LedgerKey{}, LedgerKey{}, err
	}
	var p, u *LedgerKey
	top := 0
	for i, e := range existing {
		if e.KeyID == next.KeyID {
			return LedgerKey{}, LedgerKey{}, ErrLedgerKeyExists
		}
		if e.Generation == next.Generation {
			return LedgerKey{}, LedgerKey{}, ErrLedgerGenerationTaken
		}
		if e.Origin != next.Origin {
			continue
		}
		top = max(top, e.Generation)
		if e.NotAfter == nil && e.NotBefore.After(now) {
			p = &existing[i]
		}
	}
	if p == nil {
		return LedgerKey{}, LedgerKey{}, ErrLedgerNoPending
	}
	for i, e := range existing {
		if e.Origin == next.Origin && e.NotAfter != nil && e.NotAfter.Equal(p.NotBefore) && !e.NotBefore.After(now) {
			u = &existing[i]
		}
	}
	switch {
	case u == nil:
		return LedgerKey{}, LedgerKey{}, ErrLedgerNoOpenKey
	case len(existing) >= LedgerKeyMax:
		return LedgerKey{}, LedgerKey{}, ErrLedgerKeyLimit
	case next.NotBefore.Before(now.UTC().Truncate(time.Second)):
		return LedgerKey{}, LedgerKey{}, fmt.Errorf("%w: not_before is in the past", ErrLedgerKeyInvalid)
	case !next.NotBefore.After(u.NotBefore):
		return LedgerKey{}, LedgerKey{}, fmt.Errorf("%w: not_before is not after the key it replaces starts", ErrLedgerKeyInvalid)
	case !next.NotBefore.Before(p.NotBefore):
		return LedgerKey{}, LedgerKey{}, ErrLedgerRotationPending // it would not start before the pending key: nothing to supersede
	case next.Generation <= top:
		return LedgerKey{}, LedgerKey{}, fmt.Errorf("%w: the generation is not above the log's highest (%d)", ErrLedgerKeyInvalid, top)
	}
	return *p, *u, nil
}
