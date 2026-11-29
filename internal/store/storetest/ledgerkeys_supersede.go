package storetest

import (
	"errors"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// testLedgerKeySupersede: an emergency rotation over a pending one (A-35) is the one place a not_after that is set changes,
// and only from the pending key's not_before to an earlier instant. Every other shortening is refused.
func testLedgerKeySupersede(t *testing.T, open Opener) {
	s := open(t, nil)
	rd, ok := s.(store.LedgerKeyReader)
	if !ok {
		t.Skip("the store keeps no ledger keys")
	}
	t0 := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	write := func(fn func(store.LedgerKeyWriter) error) error {
		return s.Atomic(bg, func(tx store.Tx) error { return fn(tx.(store.LedgerKeyWriter)) })
	}
	sup := func(k store.LedgerKey, now time.Time) error {
		return write(func(w store.LedgerKeyWriter) error { return w.SupersedeLedgerKey(bg, k, now) })
	}
	read := func() []store.LedgerKey {
		t.Helper()
		ks, err := rd.LedgerKeys(bg)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	unchanged := func(name string, want error, k store.LedgerKey, now time.Time) {
		t.Helper()
		before := read()
		if err := sup(k, now); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
		after := read()
		if len(before) != len(after) {
			t.Fatalf("%s: the refusal changed the number of keys", name)
		}
		for i := range before {
			if (before[i].NotAfter == nil) != (after[i].NotAfter == nil) || (before[i].NotAfter != nil && !before[i].NotAfter.Equal(*after[i].NotAfter)) {
				t.Errorf("%s: the refusal changed a not_after", name)
			}
		}
	}
	// Negative: nothing is pending (no key, then a key in use only).
	unchanged("no key", store.ErrLedgerNoPending, lk("k9", "log-a", 9, t0), t0)
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, lk("k1", "log-a", 1, t0)) }); err != nil {
		t.Fatal(err)
	}
	unchanged("only a key in use", store.ErrLedgerNoPending, lk("k9", "log-a", 9, t0.Add(time.Minute)), t0.Add(time.Minute))

	// A routine rotation is pending: k2 starts at t0+10m, k1 is closed then.
	pendingAt := t0.Add(10 * time.Minute)
	if err := write(func(w store.LedgerKeyWriter) error { return w.RotateLedgerKey(bg, lk("k2", "log-a", 2, pendingAt), t0) }); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(2 * time.Minute)
	// Negatives: each leaves every not_after as it was.
	unchanged("a reused key id", store.ErrLedgerKeyExists, lk("k1", "log-a", 3, now), now)
	unchanged("a reused generation", store.ErrLedgerGenerationTaken, lk("k3", "log-a", 2, now), now)
	unchanged("not_before in the past", store.ErrLedgerKeyInvalid, lk("k3", "log-a", 3, now.Add(-time.Minute)), now)
	unchanged("not_before not after the key in use started", store.ErrLedgerKeyInvalid, lk("k3", "log-a", 3, t0), t0)
	unchanged("an emergency key that would not start before the pending one", store.ErrLedgerRotationPending, lk("k3", "log-a", 3, pendingAt), now)
	unchanged("an emergency key that starts after the pending one", store.ErrLedgerRotationPending, lk("k3", "log-a", 3, pendingAt.Add(time.Hour)), now)
	unchanged("a malformed key", store.ErrLedgerKeyInvalid, store.LedgerKey{KeyID: "k3", Origin: "log-a", Generation: 3, PublicKey: []byte{1}, NotBefore: now}, now)
	unchanged("another origin's pending key", store.ErrLedgerNoPending, lk("k3", "log-b", 3, now), now)
	// Negative: the routine rotation cannot be used to shorten anything.
	if err := write(func(w store.LedgerKeyWriter) error { return w.RotateLedgerKey(bg, lk("k3", "log-a", 3, now), now) }); !errors.Is(err, store.ErrLedgerRotationPending) {
		t.Fatalf("a routine rotation over a pending one: %v", err)
	}

	// Positive: the emergency key starts now; the pending key is closed at its own start; the key in use is closed now.
	if err := sup(lk("k3", "log-a", 3, now), now); err != nil {
		t.Fatal(err)
	}
	ks := read()
	if len(ks) != 3 || ks[0].KeyID != "k1" || ks[1].KeyID != "k3" || ks[2].KeyID != "k2" {
		t.Fatalf("oldest first: %+v", ks)
	}
	if ks[0].NotAfter == nil || !ks[0].NotAfter.Equal(now) || ks[1].NotAfter != nil || !ks[1].NotBefore.Equal(now) ||
		ks[2].NotAfter == nil || !ks[2].NotAfter.Equal(pendingAt) || !ks[2].NotBefore.Equal(pendingAt) {
		t.Fatalf("the periods: %+v", ks)
	}
	// Nothing else changed: ids, generations, keys and starts are as written.
	if ks[2].Generation != 2 || ks[0].Generation != 1 || ks[1].Generation != 3 || !ks[0].NotBefore.Equal(t0) {
		t.Fatalf("a column changed: %+v", ks)
	}
	// The superseded key is not pending: nothing more to supersede, and a routine rotation may follow it.
	unchanged("a second supersede", store.ErrLedgerNoPending, lk("k4", "log-a", 4, now), now)
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.RotateLedgerKey(bg, lk("k4", "log-a", 4, now.Add(10*time.Minute)), now)
	}); err != nil {
		t.Fatalf("a routine rotation after a supersede: %v", err)
	}
	// A rolled-back supersede leaves nothing.
	snap := read()
	boom := errors.New("boom")
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.(store.LedgerKeyWriter).SupersedeLedgerKey(bg, lk("k5", "log-a", 5, now.Add(time.Minute)), now.Add(time.Minute)); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	after := read()
	if len(after) != len(snap) {
		t.Fatal("a rolled-back supersede left a key")
	}
	for i := range snap {
		if (snap[i].NotAfter == nil) != (after[i].NotAfter == nil) || (snap[i].NotAfter != nil && !snap[i].NotAfter.Equal(*after[i].NotAfter)) {
			t.Fatal("a rolled-back supersede left a not_after changed")
		}
	}
}
