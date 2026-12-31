package token

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
)

// A pin is the keys a verifier trusts, set out of band (SDK-19, docs/gate/trust-model.md): public keys it holds (a key
// file) and RFC 7638 thumbprints of keys it may take from the core's key set (GET /v1/keys). With a pin, a token or a
// feed verifies only against a pinned key, so a substituted core, or a man in the middle that serves its own
// /v1/keys, cannot clear a change.

// ErrUnpinnedKey is a token or feed signed by no pinned key: a key the verifier does not trust, whoever serves it.
var ErrUnpinnedKey = errors.New("token: not signed by a pinned key")

// Pin is a verifier's pinned keys. The zero value and nil pin nothing; use NewPin.
type Pin struct {
	held   KeySet          // the keys the verifier holds, by thumbprint
	prints map[string]bool // every pinned thumbprint, the held keys' included
}

// NewPin pins keys (held: used directly) and thumbprints (keys fetched from the core are used only when their
// recomputed thumbprint is one of these). Nothing to pin is a nil Pin and no error. A key that is not ECDSA P-256 or a
// thumbprint that is not a base64url SHA-256 is an error.
func NewPin(keys []*ecdsa.PublicKey, thumbprints []string) (*Pin, error) {
	if len(keys) == 0 && len(thumbprints) == 0 {
		return nil, nil
	}
	p := &Pin{held: KeySet{}, prints: map[string]bool{}}
	for i, k := range keys {
		kid, err := KeyID(k)
		if err != nil {
			return nil, fmt.Errorf("pinned key %d: %w", i+1, err)
		}
		p.held[kid], p.prints[kid] = k, true
	}
	for _, t := range thumbprints {
		if err := CheckThumbprint(t); err != nil {
			return nil, err
		}
		p.prints[t] = true
	}
	return p, nil
}

// CheckThumbprint says whether t has the form of an RFC 7638 SHA-256 thumbprint: 43 characters of unpadded base64url.
func CheckThumbprint(t string) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(t)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("token: %q is not an RFC 7638 thumbprint (43 characters of unpadded base64url)", t)
	}
	return nil
}

// ReadPublicKeys reads a file of pinned public keys: PEM "PUBLIC KEY" blocks or a JWKS (ParsePublicKeys). The keys
// come back in thumbprint order. A private key, an empty file or a file over MaxPublicKeyBytes is an error. An entry of a
// JWKS that is skipped is named on note, with what, the setting the file came from.
func ReadPublicKeys(path, what string, note io.Writer) ([]*ecdsa.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxPublicKeyBytes+1))
	if err != nil {
		return nil, err
	}
	ks, err := ParsePublicKeys(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	NoteSkipped(note, what, raw)
	kids := make([]string, 0, len(ks))
	for kid := range ks {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	out := make([]*ecdsa.PublicKey, 0, len(kids))
	for _, kid := range kids {
		out = append(out, ks[kid])
	}
	return out, nil
}

// Held is the keys the verifier holds, by thumbprint (a copy).
func (p *Pin) Held() KeySet {
	ks := KeySet{}
	if p != nil {
		for kid, k := range p.held {
			ks[kid] = k
		}
	}
	return ks
}

// NeedsFetch says whether a pinned thumbprint has no held key: its key can only come from the core's key set.
func (p *Pin) NeedsFetch() bool {
	if p == nil {
		return false
	}
	for t := range p.prints {
		if _, ok := p.held[t]; !ok {
			return true
		}
	}
	return false
}

// Thumbprints are the pinned thumbprints, the held keys' included, sorted.
func (p *Pin) Thumbprints() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.prints))
	for t := range p.prints {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Filter is the key set to verify with: the held keys, and each fetched key whose thumbprint, recomputed from the key
// and not read from its id, is pinned. A fetched key filed under another id is dropped.
func (p *Pin) Filter(fetched KeySet) KeySet {
	ks := p.Held()
	if p == nil {
		return ks
	}
	for kid, k := range fetched {
		t, err := KeyID(k)
		if err != nil || t != kid || !p.prints[t] {
			continue
		}
		ks[t] = k
	}
	return ks
}

// Unpinned names a verification that found no pinned key: ErrUnknownKey becomes ErrUnpinnedKey (still matching
// ErrUnknownKey with errors.Is); any other result is returned as it is.
func Unpinned(err error) error {
	if errors.Is(err, ErrUnknownKey) && !errors.Is(err, ErrUnpinnedKey) {
		return fmt.Errorf("%w (%w)", ErrUnpinnedKey, err)
	}
	return err
}
