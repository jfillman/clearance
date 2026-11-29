package storetest

import (
	"bytes"
	"errors"
	"strconv"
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
	if len(read()) != 2 {
		t.Fatal("a rolled-back transaction left a ledger key")
	}
}

// testLedgerKeyRotation: the rotation rules (C-20). The pending key is added and the open key closed at its not_before
// in one transaction; every other change is refused, and each refusal leaves the table as it was.
func testLedgerKeyRotation(t *testing.T, open Opener) {
	s := open(t, nil)
	rd, ok := s.(store.LedgerKeyReader)
	if !ok {
		t.Skip("the store keeps no ledger keys")
	}
	t0 := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	write := func(fn func(store.LedgerKeyWriter) error) error {
		return s.Atomic(bg, func(tx store.Tx) error { return fn(tx.(store.LedgerKeyWriter)) })
	}
	rot := func(k store.LedgerKey, now time.Time) error {
		return write(func(w store.LedgerKeyWriter) error { return w.RotateLedgerKey(bg, k, now) })
	}
	read := func() []store.LedgerKey {
		t.Helper()
		ks, err := rd.LedgerKeys(bg)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	same := func(a, b []store.LedgerKey) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i].KeyID != b[i].KeyID || a[i].Origin != b[i].Origin || a[i].Generation != b[i].Generation || !bytes.Equal(a[i].PublicKey, b[i].PublicKey) ||
				!a[i].NotBefore.Equal(b[i].NotBefore) || !a[i].CreatedAt.Equal(b[i].CreatedAt) || (a[i].NotAfter == nil) != (b[i].NotAfter == nil) ||
				(a[i].NotAfter != nil && !a[i].NotAfter.Equal(*b[i].NotAfter)) {
				return false
			}
		}
		return true
	}
	refused := func(name string, want error, k store.LedgerKey, now time.Time) {
		t.Helper()
		before := read()
		if err := rot(k, now); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
		if !same(before, read()) {
			t.Errorf("%s: the refused rotation changed the table", name)
		}
	}
	nb := t0.Add(10 * time.Minute)

	// Negative: nothing to rotate from.
	refused("a log with no key", store.ErrLedgerNoOpenKey, lk("k2", "log-a", 2, nb), t0)
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, lk("k1", "log-a", 1, t0)) }); err != nil {
		t.Fatal(err)
	}
	// Negatives: a reused key id, a reused generation, a generation not above the log's highest.
	refused("a reused key id", store.ErrLedgerKeyExists, lk("k1", "log-a", 2, nb), t0)
	reused := lk("k2", "log-a", 1, nb)
	refused("a reused generation", store.ErrLedgerGenerationTaken, reused, t0)
	// Negatives: not_before in the past, not after the replaced key starts, a malformed key, a key that arrives closed.
	refused("not_before in the past", store.ErrLedgerKeyInvalid, lk("k2", "log-a", 2, t0.Add(-time.Hour)), t0)
	refused("not_before at the replaced key's start", store.ErrLedgerKeyInvalid, lk("k2", "log-a", 2, t0), t0)
	refused("a short public key", store.ErrLedgerKeyInvalid, store.LedgerKey{KeyID: "k2", Origin: "log-a", Generation: 2, PublicKey: []byte{1}, NotBefore: nb}, t0)
	closed := lk("k2", "log-a", 2, nb)
	end := nb.Add(time.Hour)
	closed.NotAfter = &end
	refused("a key that arrives closed", store.ErrLedgerKeyInvalid, closed, t0)
	// Negative: another origin's key does not make this origin's rotation possible.
	refused("an origin with no key", store.ErrLedgerNoOpenKey, lk("k2", "log-b", 2, nb), t0)

	// Positive: the pending key is added, and the open key's not_after becomes its not_before, together.
	before := read()
	if err := rot(lk("k5", "log-a", 5, nb), t0); err != nil {
		t.Fatal(err)
	}
	after := read()
	if len(after) != 2 || after[0].KeyID != "k1" || after[1].KeyID != "k5" {
		t.Fatalf("the keys after a rotation, oldest first: %+v", after)
	}
	if after[0].NotAfter == nil || !after[0].NotAfter.Equal(nb) || after[1].NotAfter != nil || !after[1].NotBefore.Equal(nb) {
		t.Fatalf("the switch instant: %+v", after)
	}
	k := after[0]
	k.NotAfter = nil
	if !same([]store.LedgerKey{k}, before) {
		t.Fatalf("the rotation changed more than not_after: %+v became %+v", before[0], after[0])
	}
	openN := 0
	for _, k := range after {
		if k.NotAfter == nil {
			openN++
		}
	}
	if openN != 1 {
		t.Fatalf("%d keys have no not_after", openN)
	}

	// Negative: a second rotation while one is pending, at any clock before the switch.
	refused("a second pending rotation", store.ErrLedgerRotationPending, lk("k6", "log-a", 6, nb.Add(time.Hour)), t0)
	refused("a second pending rotation just before the switch", store.ErrLedgerRotationPending, lk("k6", "log-a", 6, nb.Add(time.Hour)), nb.Add(-time.Second))
	// Negative: a retired key's id and generation are never reused; a lower generation is refused.
	refused("a retired key's id", store.ErrLedgerKeyExists, lk("k1", "log-a", 6, nb.Add(time.Hour)), nb)
	refused("a generation below the highest", store.ErrLedgerKeyInvalid, lk("k4", "log-a", 4, nb.Add(time.Hour)), nb)
	// Negative: Add cannot take a second open key, pending or not.
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.AddLedgerKey(bg, lk("k7", "log-a", 7, nb.Add(time.Hour)))
	}); !errors.Is(err, store.ErrLedgerKeyOpen) {
		t.Fatalf("a second open key through Add: %v", err)
	}
	// Positive: at the switch instant the pending key is the key in use, and the next rotation is allowed.
	if err := rot(lk("k6", "log-a", 6, nb.Add(time.Hour)), nb); err != nil {
		t.Fatal(err)
	}
	if ks := read(); len(ks) != 3 || ks[1].NotAfter == nil || !ks[1].NotAfter.Equal(nb.Add(time.Hour)) || ks[2].NotAfter != nil {
		t.Fatalf("the second rotation: %+v", ks)
	}

	// A rotation in a transaction that fails afterwards leaves nothing: not the key, and not the closed not_after.
	snap := read()
	boom := errors.New("boom")
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.(store.LedgerKeyWriter).RotateLedgerKey(bg, lk("k8", "log-a", 8, nb.Add(3*time.Hour)), nb.Add(time.Hour)); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if !same(snap, read()) {
		t.Fatal("a rolled-back rotation left a change")
	}
}

// testLedgerKeyLimit: a log holds at most LedgerKeyMax keys, through rotations and through Add.
func testLedgerKeyLimit(t *testing.T, open Opener) {
	s := open(t, nil)
	rd, ok := s.(store.LedgerKeyReader)
	if !ok {
		t.Skip("the store keeps no ledger keys")
	}
	t0 := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	if err := s.Atomic(bg, func(tx store.Tx) error {
		return tx.(store.LedgerKeyWriter).AddLedgerKey(bg, lk("k1", "log-a", 1, t0))
	}); err != nil {
		t.Fatal(err)
	}
	// Rotations in batches, one transaction each: a single transaction of a thousand rotations outlives the store's
	// per-transaction deadline on Postgres (each rotation reads the whole table), which is not what is under test.
	var last error
	const batch = 50
	for i := 2; i <= store.LedgerKeyMax+1 && last == nil; i += batch {
		err := s.Atomic(bg, func(tx store.Tx) error {
			w := tx.(store.LedgerKeyWriter)
			last = nil
			for j := i; j < i+batch && j <= store.LedgerKeyMax+1; j++ {
				at := t0.Add(time.Duration(j-2) * time.Second)
				k := store.LedgerKey{KeyID: "k" + strconv.Itoa(j), Origin: "log-a", Generation: j, PublicKey: bytes.Repeat([]byte{7}, 32), NotBefore: at.Add(time.Second)}
				if last = w.RotateLedgerKey(bg, k, at); last != nil {
					return nil // commit the keys made so far; the refusal is the answer
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(last, store.ErrLedgerKeyLimit) {
		t.Fatalf("the %dst key: %v, want the limit", store.LedgerKeyMax+1, last)
	}
	if ks, err := rd.LedgerKeys(bg); err != nil || len(ks) != store.LedgerKeyMax {
		t.Fatalf("%d keys, %v", len(ks), err)
	}
}
