package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// checkpointKeys are the keys this core holds to verify a signed verified checkpoint (FS-4): its signing key
// (CLEARANCE_SIGNING_KEY_FILE) and, with the ledger on, every log key it holds outside the database.
func (cfg Config) checkpointKeys(ctx context.Context) ([]pg.CheckpointVerifier, error) {
	var out []pg.CheckpointVerifier
	if cfg.Signer != nil {
		pub := cfg.Signer.Public()
		out = append(out, pg.CheckpointVerifier{KeyID: cfg.Signer.KeyID(), Origin: cfg.Signer.KeyID(), Verify: func(msg, sig []byte) bool {
			d := sha256.Sum256(msg)
			return ecdsa.VerifyASN1(pub, d[:], sig)
		}})
	}
	if cfg.Ledger != nil {
		ks := cfg.LedgerKeys
		if m := cfg.Ledger.Minted; m != nil && ks == nil {
			sec, err := ledger.NewSecretStore(m.SecretPrefix)
			if err != nil {
				return out, fmt.Errorf("the ledger key store: %w", err)
			}
			ks = sec
		}
		vs, err := cfg.Ledger.HeldVerifiers(ctx, ks)
		if err != nil {
			return out, err
		}
		for _, v := range vs {
			out = append(out, pg.CheckpointVerifier{KeyID: noteKeyID(v.KeyHash()), Origin: v.Name(), Verify: v.Verify})
		}
	}
	return out, nil
}

func noteKeyID(h uint32) string { return fmt.Sprintf("%08x", h) }

type ledgerCheckpointSigner struct{ s note.Signer }

func (l ledgerCheckpointSigner) Origin() string { return l.s.Name() }
func (l ledgerCheckpointSigner) Sign(_ context.Context, msg []byte) (string, []byte, error) {
	id := noteKeyID(l.s.KeyHash()) // KeyHash then Sign on this goroutine: a key ring pins the key between the two
	sig, err := l.s.Sign(msg)
	return id, sig, err
}

type fileCheckpointSigner struct {
	s interface {
		KeyID() string
		Sign(ctx context.Context, digest []byte) ([]byte, error)
	}
}

func (f fileCheckpointSigner) Origin() string { return f.s.KeyID() }
func (f fileCheckpointSigner) Sign(ctx context.Context, msg []byte) (string, []byte, error) {
	d := sha256.Sum256(msg)
	sig, err := f.s.Sign(ctx, d[:])
	return f.s.KeyID(), sig, err
}

// writeStartCheckpoint records the checkpoint of the chain's verification from genesis, signed by the log key when the
// ledger is on and else by the signing key. A failure is logged and never stops the start: the next start verifies again.
func (c *Core) writeStartCheckpoint(ctx context.Context) {
	w, ok := c.Store.(interface {
		WriteStartCheckpoint(context.Context, pg.CheckpointSigner) (bool, error)
	})
	if !ok {
		return
	}
	var sg pg.CheckpointSigner
	switch {
	case c.Ledger != nil:
		sg = ledgerCheckpointSigner{c.Ledger.CheckpointSigner()}
	case c.Config.Signer != nil:
		sg = fileCheckpointSigner{c.Config.Signer}
	default:
		c.log.InfoContext(ctx, "store: no ledger log key and no signing key, so no verified checkpoint is written and the next start verifies from genesis")
		return
	}
	wrote, err := w.WriteStartCheckpoint(ctx, sg)
	switch {
	case errors.Is(err, store.ErrChainSuspect):
		c.log.ErrorContext(ctx, "store: no verified checkpoint is written: the core is in chain-suspect", "error", err)
	case errors.Is(err, pg.ErrCheckpointExists):
		c.log.WarnContext(ctx, "store: a verified checkpoint already exists at this count and was not replaced; if it is signed by a key this core no longer holds, the next start verifies from genesis again until the chain grows and a new checkpoint is written", "error", err)
	case err != nil:
		c.log.WarnContext(ctx, "store: the verified checkpoint was not written", "error", err)
	case wrote:
		c.log.InfoContext(ctx, "store: wrote a signed verified checkpoint")
	}
}

// noteKey is a signed-note Ed25519 secret key as a signer and verifier (the form the log key has).
func noteKey(secret []byte) (note.Signer, note.Verifier, error) {
	return f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(secret)))
}
