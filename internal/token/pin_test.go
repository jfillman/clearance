package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

func pinKey(t *testing.T) (*ecdsa.PublicKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := KeyID(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey, kid
}

// A pin keeps a fetched key only under its own recomputed thumbprint, and only when that thumbprint is pinned.
func TestPinFilter(t *testing.T) {
	a, aID := pinKey(t)
	b, bID := pinKey(t)
	c, cID := pinKey(t)
	if p, err := NewPin(nil, nil); p != nil || err != nil {
		t.Fatalf("nothing to pin: %v %v", p, err)
	}
	p, err := NewPin([]*ecdsa.PublicKey{a}, []string{bID})
	if err != nil {
		t.Fatal(err)
	}
	if !p.NeedsFetch() {
		t.Fatal("a thumbprint with no held key needs the core's keys")
	}
	got := p.Filter(KeySet{bID: b, cID: c, aID: b /* filed under another id */})
	if len(got) != 2 || got[aID] != a || got[bID] != b {
		t.Fatalf("filter: %v", got)
	}
	if held, _ := NewPin([]*ecdsa.PublicKey{a}, []string{aID}); held.NeedsFetch() {
		t.Fatal("every pinned thumbprint is held")
	}
	if _, err := NewPin(nil, []string{"short"}); err == nil {
		t.Fatal("a bad thumbprint pinned")
	}
	if err := Unpinned(ErrUnknownKey); !errors.Is(err, ErrUnpinnedKey) || !errors.Is(err, ErrUnknownKey) {
		t.Fatal(err)
	}
	if err := Unpinned(ErrSignature); errors.Is(err, ErrUnpinnedKey) {
		t.Fatal(err)
	}
}
