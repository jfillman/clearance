package ledger

import (
	"context"
	"errors"
	"fmt"
	"strings"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/store"
)

// HeldVerifiers are the log keys the core holds outside the database, to check the signed verified checkpoints the store
// starts from (FS-4): the verifiers of a key file and its retired keys, or, for a minted key, the public half of every
// generation the key store holds. The database's own key table is not used: a row there is not something the core holds.
// It is read before the store opens, so it never needs the store.
func (c Config) HeldVerifiers(ctx context.Context, ks KeyStore) ([]note.Verifier, error) {
	m := c.Minted
	if m == nil {
		return append([]note.Verifier(nil), c.Log.Key.Verifiers...), nil
	}
	if ks == nil {
		return nil, errors.New("ledger: no key store")
	}
	limit := store.LedgerKeyMax
	if m.Generations > 0 && m.Generations < limit {
		limit = m.Generations
	}
	var out []note.Verifier
	for gen := 1; gen <= limit; gen++ {
		k, err := ks.Get(ctx, gen)
		if errors.Is(err, ErrKeyStoreNotFound) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("ledger: reading the key store: %w", err)
		}
		_, v, err := f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(k.Secret)))
		if err != nil {
			return nil, fmt.Errorf("ledger: the stored log key %s is not an Ed25519 signed-note secret key", k.KeyID)
		}
		out = append(out, v)
	}
	return out, nil
}

// CheckpointSigner is the log's key (for a minted key, the ring, which signs with the key in use). Call KeyHash and then
// Sign on one goroutine, as note.Sign does, so both come from the same key.
func (s *Service) CheckpointSigner() note.Signer { return s.cfg.Log.Key.Signer }
