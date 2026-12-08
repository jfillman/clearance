package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/token"
)

func sign(t *testing.T, sg pg.CheckpointSigner, msg []byte) (string, []byte) {
	t.Helper()
	id, sig, err := sg.Sign(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}
	return id, sig
}

func held(t *testing.T, cfg Config, id string) pg.CheckpointVerifier {
	t.Helper()
	vs, err := cfg.checkpointKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.KeyID == id {
			return v
		}
	}
	t.Fatalf("no held key %s in %d keys", id, len(vs))
	return pg.CheckpointVerifier{}
}

// What the core signs a checkpoint with is checked by the keys the core holds, for each key kind, and no other key's.
func TestACheckpointSignedByTheSigningKeyOrTheLogKeyVerifiesWithTheHeldKeys(t *testing.T) {
	msg, err := pg.CheckpointMessage(3, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "o")
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := token.NewKeySigner(ec)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Signer: ks}
	id, sig := sign(t, fileCheckpointSigner{ks}, msg)
	if v := held(t, cfg, id); v.Origin != ks.KeyID() || !v.Verify(msg, sig) || v.Verify(append([]byte("x"), msg...), sig) {
		t.Fatal("the signing key's checkpoint")
	}

	// A minted log key: a rotation leaves the old generation's key in the store, and its checkpoints still verify.
	mem := &ledger.MemoryKeyStore{}
	var signers []pg.CheckpointSigner
	for gen := 1; gen <= 2; gen++ {
		k, err := ledger.NewKey("log-origin")
		if err != nil {
			t.Fatal(err)
		}
		if err := mem.Create(context.Background(), gen, ledger.StoredKey{KeyID: k.ID, Secret: k.Secret}); err != nil {
			t.Fatal(err)
		}
		sn, _, err := noteKey(k.Secret)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, ledgerCheckpointSigner{sn})
	}
	lcfg := Config{LedgerKeys: mem, Ledger: &ledger.Config{Minted: &ledger.Minted{Origin: "log-origin"}}}
	for i, sg := range signers {
		id, sig := sign(t, sg, msg)
		if v := held(t, lcfg, id); v.Origin != "log-origin" || !v.Verify(msg, sig) || v.Verify(append([]byte("x"), msg...), sig) {
			t.Fatalf("log key generation %d's checkpoint", i+1)
		}
	}
}
