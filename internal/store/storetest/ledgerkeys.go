package storetest

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

func lk(id, origin string, seed byte, nb time.Time) store.LedgerKey {
	return store.LedgerKey{KeyID: id, Origin: origin, Generation: int(seed), PublicKey: bytes.Repeat([]byte{seed}, 32), NotBefore: nb}
}

// testLedgerKeys: the rules of the ledger's public key table (C-19), each with its refusal.
func testLedgerKeys(t *testing.T, open Opener) {
	s := open(t, nil)
	rd, ok := s.(store.LedgerKeyReader)
	if !ok {
		t.Skip("the store keeps no ledger keys")
	}
	t0 := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	write := func(fn func(store.LedgerKeyWriter) error) error {
		return s.Atomic(bg, func(tx store.Tx) error {
			w, ok := tx.(store.LedgerKeyWriter)
			if !ok {
				t.Fatal("a store that reads ledger keys writes them")
			}
			return fn(w)
		})
	}
	read := func() []store.LedgerKey {
		t.Helper()
		ks, err := rd.LedgerKeys(bg)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	if len(read()) != 0 {
		t.Fatal("a fresh store has ledger keys")
	}
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, lk("k1", "log-a", 1, t0)) }); err != nil {
		t.Fatal(err)
	}
	ks := read()
	if len(ks) != 1 || ks[0].KeyID != "k1" || ks[0].Origin != "log-a" || ks[0].NotAfter != nil || !ks[0].NotBefore.Equal(t0) ||
		!bytes.Equal(ks[0].PublicKey, bytes.Repeat([]byte{1}, 32)) || ks[0].CreatedAt.IsZero() {
		t.Fatalf("the key as stored: %+v", ks)
	}

	// Negative: two open keys for one origin.
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.AddLedgerKey(bg, lk("k2", "log-a", 2, t0.Add(time.Hour)))
	}); !errors.Is(err, store.ErrLedgerKeyOpen) {
		t.Fatalf("a second open key for the origin: %v", err)
	}
	// Negative: a key id that is recorded.
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, lk("k1", "log-b", 9, t0)) }); !errors.Is(err, store.ErrLedgerKeyExists) {
		t.Fatalf("a reused key id: %v", err)
	}
	// Negative: a generation another key has (the private half is kept under it).
	if err := write(func(w store.LedgerKeyWriter) error {
		k := lk("k7", "log-e", 7, t0)
		k.Generation = 1
		return w.AddLedgerKey(bg, k)
	}); !errors.Is(err, store.ErrLedgerGenerationTaken) {
		t.Fatalf("a reused generation: %v", err)
	}
	// Positive: another origin has its own open key.
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, lk("k3", "log-b", 3, t0)) }); err != nil {
		t.Fatalf("an open key for another origin: %v", err)
	}
	// Negative: malformed keys.
	for name, k := range map[string]store.LedgerKey{
		// Each malformed fixture has a valid generation, so it is refused for its own defect only.
		"short key":     {KeyID: "k4", Origin: "log-c", Generation: 4, PublicKey: []byte{1, 2}, NotBefore: t0},
		"zero key":      func() store.LedgerKey { k := lk("k4", "log-c", 0, t0); k.Generation = 4; return k }(),
		"bad id":        lk("a b", "log-c", 4, t0),
		"no origin":     lk("k4", "", 4, t0),
		"no not_before": lk("k4", "log-c", 4, time.Time{}),
		"no generation": {KeyID: "k4", Origin: "log-c", PublicKey: bytes.Repeat([]byte{4}, 32), NotBefore: t0},
	} {
		if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, k) }); !errors.Is(err, store.ErrLedgerKeyInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	end := t0.Add(48 * time.Hour)
	closed := lk("k4", "log-c", 4, t0)
	closed.NotAfter = &end
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, closed) }); !errors.Is(err, store.ErrLedgerKeyInvalid) {
		t.Errorf("a key added already closed: %v", err)
	}

	// Rows are immutable except not_after: closing changes that and nothing else.
	before := read()
	if err := write(func(w store.LedgerKeyWriter) error { return w.CloseLedgerKey(bg, "k1", t0.Add(-time.Second)) }); !errors.Is(err, store.ErrLedgerKeyInvalid) {
		t.Fatalf("not_after before not_before: %v", err)
	}
	if err := write(func(w store.LedgerKeyWriter) error { return w.CloseLedgerKey(bg, "nope", t0) }); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("closing an unknown key: %v", err)
	}
	if err := write(func(w store.LedgerKeyWriter) error { return w.CloseLedgerKey(bg, "k1", t0.Add(time.Hour)) }); err != nil {
		t.Fatal(err)
	}
	after := read()
	if len(after) != len(before) {
		t.Fatalf("closing changed the number of keys: %d to %d", len(before), len(after))
	}
	for i, k := range after {
		if k.KeyID == "k1" {
			if k.NotAfter == nil || !k.NotAfter.Equal(t0.Add(time.Hour)) {
				t.Fatalf("not_after: %+v", k)
			}
			k.NotAfter = nil
		}
		if k.KeyID != before[i].KeyID || k.Origin != before[i].Origin || !bytes.Equal(k.PublicKey, before[i].PublicKey) ||
			!k.NotBefore.Equal(before[i].NotBefore) || !k.CreatedAt.Equal(before[i].CreatedAt) {
			t.Fatalf("closing changed more than not_after: %+v became %+v", before[i], k)
		}
	}
	// Negative: not_after is set once.
	if err := write(func(w store.LedgerKeyWriter) error { return w.CloseLedgerKey(bg, "k1", t0.Add(2*time.Hour)) }); !errors.Is(err, store.ErrLedgerKeyClosed) {
		t.Fatalf("closing twice: %v", err)
	}
	// Negative: a retired key's id is still never reused.
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.AddLedgerKey(bg, lk("k1", "log-a", 1, t0.Add(time.Hour)))
	}); !errors.Is(err, store.ErrLedgerKeyExists) {
		t.Fatalf("a retired key's id reused: %v", err)
	}
	// Positive: with the first closed, the origin takes a new open key, and the keys list oldest first.
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.AddLedgerKey(bg, lk("k5", "log-a", 5, t0.Add(time.Hour)))
	}); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, k := range read() {
		ids = append(ids, k.KeyID)
	}
	if got := ids; len(got) != 3 || got[0] != "k1" || got[1] != "k3" || got[2] != "k5" {
		t.Fatalf("keys oldest first: %v", got)
	}
	// A transaction that fails leaves no key behind.
	boom := errors.New("boom")
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.(store.LedgerKeyWriter).AddLedgerKey(bg, lk("k6", "log-d", 6, t0)); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if len(read()) != 3 {
		t.Fatal("a rolled-back transaction left a ledger key")
	}
}
