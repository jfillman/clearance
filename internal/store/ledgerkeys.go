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
// is set once, when the key is retired.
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
	// ErrLedgerKeyClosed is closing a key that is already closed: not_after is set once.
	ErrLedgerKeyClosed = errors.New("store: the ledger key is already closed")
	// ErrLedgerKeyInvalid is a key that is not well formed.
	ErrLedgerKeyInvalid = errors.New("store: not a valid ledger key")
)

// LedgerKeyReader reads the ledger's public keys. The in-memory store and Postgres implement it, on a store, a read-only
// reader and a transaction alike.
type LedgerKeyReader interface {
	// LedgerKeys are every key the log ever signed with, oldest first (by not_before, then key id).
	LedgerKeys(ctx context.Context) ([]LedgerKey, error)
}

// LedgerKeyWriter writes the ledger's public keys; a Tx implements it (assert it: a Tx that does not is a store without
// minted ledger keys).
type LedgerKeyWriter interface {
	// AddLedgerKey records k as an open key: ErrLedgerKeyExists for a key id already recorded (open or closed),
	// ErrLedgerKeyOpen when the origin already has an open key, ErrLedgerKeyInvalid for a malformed key. A key with a
	// NotAfter is refused (a key is added open and closed later).
	AddLedgerKey(ctx context.Context, k LedgerKey) error
	// CloseLedgerKey sets the key's not_after to at, once: ErrNotFound for an unknown key, ErrLedgerKeyClosed for a key
	// that already has one, ErrLedgerKeyInvalid for an at before the key's not_before. It changes nothing else.
	CloseLedgerKey(ctx context.Context, keyID string, at time.Time) error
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
	return nil
}

// CheckCloseLedgerKey is the rule CloseLedgerKey applies: the key to close is in existing, open, and at is not before
// its not_before. It returns the key.
func CheckCloseLedgerKey(existing []LedgerKey, keyID string, at time.Time) (LedgerKey, error) {
	for _, e := range existing {
		if e.KeyID != keyID {
			continue
		}
		switch {
		case e.NotAfter != nil:
			return e, ErrLedgerKeyClosed
		case at.Before(e.NotBefore):
			return e, fmt.Errorf("%w: not_after is before not_before", ErrLedgerKeyInvalid)
		}
		return e, nil
	}
	return LedgerKey{}, ErrNotFound
}
