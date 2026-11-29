package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store"
)

// Key sources (CLEARANCE_LEDGER_KEY_SOURCE).
const (
	// SourceFile is the log key read from a file the operator made (`clearance ledger keygen`): today's behaviour.
	SourceFile = "file"
	// SourceMinted is the log key the core makes itself on first start and keeps behind a KeyStore (C-19).
	SourceMinted = "minted"
)

// StoreSecret is the Kubernetes Secret key store, the only one built.
const StoreSecret = "secret"

// DefaultOrigin is the log's name when a minted key's origin is not set.
const DefaultOrigin = "clearance-ledger"

// ToolKeyMint is the chain record the core writes when it mints a log key.
const ToolKeyMint = "ledger.key.mint"

// Errors of the key stores.
var (
	// ErrKeyStoreExists: a create-only store already holds this generation. It never overwrites.
	ErrKeyStoreExists = errors.New("ledger: the key store already holds this key")
	// ErrKeyStoreNotFound: the store holds nothing for this generation.
	ErrKeyStoreNotFound = errors.New("ledger: the key store holds no such key")
)

// StoredKey is what a KeyStore holds for one generation of the log key.
type StoredKey struct {
	// KeyID names the key (KeyID of its public half); a store keeps it beside the secret so a start can tell an
	// adopted key from a stranger's.
	KeyID string
	// Secret is the signed-note Ed25519 secret key text. It is never printed or logged.
	Secret []byte
}

// KeyStore keeps the private half of the log's keys (plan section 3.2). The generation is 1 for the first key the log
// ever had, 2 for the next: a store that can only create and get by a name known before the key exists still finds a
// key written just before a crash, which is how a restart adopts it instead of minting a second one.
type KeyStore interface {
	// Create stores k as generation gen. It is create-only: ErrKeyStoreExists when gen is held, whatever it holds.
	Create(ctx context.Context, gen int, k StoredKey) error
	// Get is generation gen: ErrKeyStoreNotFound when there is none.
	Get(ctx context.Context, gen int) (StoredKey, error)
}

// KeyID is "k" plus the first 16 hex of the SHA-256 of the raw public key: derived from the key, so never reused.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "k" + hex.EncodeToString(h[:])[:16]
}

// VKey is the C2SP signed-note verifier key text of an Ed25519 public key under name.
func VKey(name string, pub ed25519.PublicKey) string {
	key := append([]byte{1}, pub...) // algorithm 1: Ed25519
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte("\n"))
	h.Write(key)
	return fmt.Sprintf("%s+%08x+%s", name, binary.BigEndian.Uint32(h.Sum(nil)), base64.StdEncoding.EncodeToString(key))
}

// PublicOf is the raw public key of a signed-note verifier key text.
func PublicOf(vkey string) (ed25519.PublicKey, error) {
	parts := strings.SplitN(vkey, "+", 3) // base64 may itself hold a "+"
	if len(parts) != 3 {
		return nil, errors.New("ledger: not a verifier key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != 1+ed25519.PublicKeySize || raw[0] != 1 {
		return nil, errors.New("ledger: not an Ed25519 verifier key")
	}
	return ed25519.PublicKey(raw[1:]), nil
}

// publicOfSecret is the public key of a signed-note Ed25519 secret key text (PRIVATE+KEY+name+hash+base64(1||seed)).
func publicOfSecret(skey string) (ed25519.PublicKey, error) {
	parts := strings.SplitN(strings.TrimSpace(skey), "+", 5)
	if len(parts) != 5 || parts[0] != "PRIVATE" || parts[1] != "KEY" {
		return nil, errors.New("ledger: not a signed-note secret key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != 1 {
		return nil, errors.New("ledger: not an Ed25519 signed-note secret key")
	}
	return ed25519.NewKeyFromSeed(raw[1:]).Public().(ed25519.PublicKey), nil
}

// MintedKey is a freshly made log key.
type MintedKey struct {
	ID     string
	Secret []byte // the signed-note secret key text: never printed
	Public ed25519.PublicKey
}

// NewKey makes an Ed25519 log key named origin with crypto/rand (the standard library's, no custom crypto).
func NewKey(origin string) (MintedKey, error) {
	skey, _, err := note.GenerateKey(nil, origin)
	if err != nil {
		return MintedKey{}, fmt.Errorf("ledger: making the log key: %w", err)
	}
	pub, err := publicOfSecret(skey)
	if err != nil {
		return MintedKey{}, err
	}
	return MintedKey{ID: KeyID(pub), Secret: []byte(skey), Public: pub}, nil
}

// MintConfig is what EnsureKey needs.
type MintConfig struct {
	Origin string
	Keys   KeyStore
	Store  store.Store
	Clock  func() time.Time
	// Version is the core's version, for the chain record's provider.
	Version string
	Log     *slog.Logger
}

var mintMu sync.Mutex

// EnsureKey is the minted key source at start. It finds the log's current key in the store's table and loads its
// private half from the KeyStore, or, when there is none, makes one: the private half is stored first, then the public
// row and the chain record commit in one transaction. A start that finds a stored private key with no row (a crash
// between the two) adopts it: the generation is the next one, and the key id is derived from the key, so it is exact.
// It must run with the writer lock held (after the store opened) so two cores never mint at once, and the KeyStore is
// create-only besides.
//
// The returned LogKey signs with the current key and verifies with every key the table holds, current first.
func EnsureKey(ctx context.Context, c MintConfig) (LogKey, error) {
	// One mint at a time in a process: the writer lock keeps a second core out, and this keeps a second caller in this one
	// from racing the read-then-create below (it would find the row the first wrote).
	mintMu.Lock()
	defer mintMu.Unlock()
	if c.Origin == "" {
		c.Origin = DefaultOrigin
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	rd, ok := c.Store.(store.LedgerKeyReader)
	if !ok {
		return LogKey{}, errors.New("ledger: the store cannot hold the log's keys")
	}
	rows, err := rd.LedgerKeys(ctx)
	if err != nil {
		return LogKey{}, fmt.Errorf("ledger: reading the log's keys: %w", err)
	}
	if cur := openKey(rows, c.Origin); cur == nil {
		if err := mintOne(ctx, c, rows); err != nil {
			return LogKey{}, err
		}
		if rows, err = rd.LedgerKeys(ctx); err != nil {
			return LogKey{}, fmt.Errorf("ledger: reading the log's keys: %w", err)
		}
	}
	return loadMinted(ctx, c, rows)
}

func openKey(rows []store.LedgerKey, origin string) *store.LedgerKey {
	for i := range rows {
		if rows[i].Origin == origin && rows[i].NotAfter == nil {
			return &rows[i]
		}
	}
	return nil
}

// mintOne makes (or adopts) the next generation's key and records it.
func mintOne(ctx context.Context, c MintConfig, rows []store.LedgerKey) error {
	gen := 1 // the next generation: one past the highest the table holds, never a place in an ordering
	for _, r := range rows {
		gen = max(gen, r.Generation+1)
	}
	var key StoredKey
	switch held, err := c.Keys.Get(ctx, gen); {
	case err == nil:
		key = held // a crash between the store and the row: adopt, never mint a second
		c.Log.InfoContext(ctx, "ledger: adopting the log key a previous start stored but did not record", "key_id", held.KeyID)
	case errors.Is(err, ErrKeyStoreNotFound):
		m, err := NewKey(c.Origin)
		if err != nil {
			return err
		}
		key = StoredKey{KeyID: m.ID, Secret: m.Secret}
		// Before anything is stored: a name the signed-note format refuses (an origin with Unicode space) would otherwise
		// leave a stored key no later start can use.
		if _, _, err := f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(key.Secret))); err != nil {
			return fmt.Errorf("ledger: the new log key %s is not a signed-note key for origin %q: fix CLEARANCE_LEDGER_ORIGIN", m.ID, c.Origin)
		}
		if err := c.Keys.Create(ctx, gen, key); err != nil {
			if errors.Is(err, ErrKeyStoreExists) {
				return fmt.Errorf("ledger: the key store gained generation %d while this core minted: another writer?", gen)
			}
			return fmt.Errorf("ledger: storing the new log key %s: %w", m.ID, err)
		}
	default:
		return fmt.Errorf("ledger: reading the key store: %w", err)
	}
	signer, _, err := f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(key.Secret)))
	if err != nil {
		return fmt.Errorf("ledger: the stored log key %s is not an Ed25519 signed-note secret key", key.KeyID)
	}
	// The key's name is its origin: a stored key named for another log is refused before a row or a record is written.
	if signer.Name() != c.Origin {
		return fmt.Errorf("ledger: the stored log key %s is named for another log than CLEARANCE_LEDGER_ORIGIN (%q): not recorded", key.KeyID, c.Origin)
	}
	pub, err := publicOfSecret(string(key.Secret))
	if err != nil {
		return err
	}
	if id := KeyID(pub); id != key.KeyID {
		return fmt.Errorf("ledger: the stored log key is recorded as %s but its key id is %s", key.KeyID, id)
	}
	now := c.Clock().UTC().Truncate(time.Second)
	row := store.LedgerKey{KeyID: key.KeyID, Origin: c.Origin, Generation: gen, PublicKey: pub, NotBefore: now}
	err = c.Store.Atomic(ctx, func(tx store.Tx) error {
		w, ok := tx.(store.LedgerKeyWriter)
		if !ok {
			return errors.New("ledger: the store cannot hold the log's keys")
		}
		if err := w.AddLedgerKey(ctx, row); err != nil {
			return err
		}
		_, err := tx.Append(ctx, store.Event{"ts": pycompat.ISO(now), "task_id": nil, "session": nil, "parent": nil,
			"principal": "core", "agent": nil, "tool": ToolKeyMint, "tier": nil, "decision": "allow", "rule": nil,
			"target": "ledger-key:" + key.KeyID, "args_sha256": nil, "boundary": "deployment",
			"result":    fmt.Sprintf("ledger log key %s minted for %s", key.KeyID, c.Origin),
			"initiator": nil, "delegate": nil,
			"ledger_key": map[string]any{"key_id": key.KeyID, "origin": c.Origin, "public_key": base64.StdEncoding.EncodeToString(pub),
				"not_before": pycompat.ISO(now), "vkey": VKey(c.Origin, pub), "store": StoreSecret}}, evidence.Core(c.Version))
		return err
	})
	if err != nil {
		return fmt.Errorf("ledger: recording the new log key %s: %w", key.KeyID, err)
	}
	c.Log.InfoContext(ctx, "ledger: minted the log key", "key_id", key.KeyID, "origin", c.Origin)
	return nil
}

// loadMinted builds the LogKey: the signer is the open key's private half, the verifiers are every key's.
func loadMinted(ctx context.Context, c MintConfig, rows []store.LedgerKey) (LogKey, error) {
	var out LogKey
	var cur *store.LedgerKey
	for i := range rows {
		if rows[i].Origin == c.Origin && rows[i].NotAfter == nil {
			cur = &rows[i]
		}
	}
	if cur == nil {
		return out, errors.New("ledger: the log has no current key")
	}
	gen := cur.Generation // the private half is kept under the generation the row records
	held, err := c.Keys.Get(ctx, gen)
	if err != nil {
		return out, fmt.Errorf("ledger: the private half of log key %s: %w", cur.KeyID, err)
	}
	if held.KeyID != cur.KeyID {
		return out, fmt.Errorf("ledger: the key store holds %s where the log's current key is %s", held.KeyID, cur.KeyID)
	}
	signer, verifier, err := f_note.NewEd25519SignerVerifier(strings.TrimSpace(string(held.Secret)))
	if err != nil {
		return out, fmt.Errorf("ledger: the stored log key %s is not an Ed25519 signed-note secret key", cur.KeyID)
	}
	if pub, err := PublicOf(VKey(c.Origin, ed25519.PublicKey(cur.PublicKey))); err != nil || KeyID(pub) != cur.KeyID {
		return out, fmt.Errorf("ledger: the recorded public key of %s does not match its id", cur.KeyID)
	}
	if v, err := note.NewVerifier(VKey(c.Origin, ed25519.PublicKey(cur.PublicKey))); err != nil || v.KeyHash() != verifier.KeyHash() {
		return out, fmt.Errorf("ledger: the stored private key is not the recorded key %s", cur.KeyID)
	}
	out = LogKey{Signer: signer, Verifiers: []note.Verifier{verifier}}
	for i := len(rows) - 1; i >= 0; i-- { // newest first, after the key in use
		if rows[i].Origin != c.Origin || rows[i].KeyID == cur.KeyID {
			continue
		}
		v, err := note.NewVerifier(VKey(c.Origin, ed25519.PublicKey(rows[i].PublicKey)))
		if err != nil {
			return LogKey{}, fmt.Errorf("ledger: the recorded public key of %s: %w", rows[i].KeyID, err)
		}
		out.Verifiers = append(out.Verifiers, v)
	}
	return out, nil
}
