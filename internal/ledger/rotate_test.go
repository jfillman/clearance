package ledger_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// rotRig is a minted log with a rotator, on an injected clock: nothing here sleeps.
type rotRig struct {
	*mintRig
	key ledger.LogKey
	rot *ledger.Rotator
}

func newRotRig(t *testing.T, opt ledger.RotateOptions) *rotRig {
	t.Helper()
	r := &rotRig{mintRig: newRig()}
	key, err := ledger.EnsureKey(context.Background(), r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	r.key = key
	if r.rot, err = ledger.NewRotator(r.cfg(), key.Ring, opt); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rotRig) records(t *testing.T, tool string) []store.Record {
	t.Helper()
	recs, err := r.st.Records(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Record
	for _, rec := range recs {
		if rec["tool"] == tool {
			out = append(out, rec)
		}
	}
	return out
}

// verifierOf is the verifier of the key with the given id.
func verifierOf(t *testing.T, k store.LedgerKey) note.Verifier {
	t.Helper()
	v, err := note.NewVerifier(ledger.VKey(k.Origin, k.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// verifiesOnlyWith says whether a note opens with v alone.
func opensWith(raw []byte, v note.Verifier) bool {
	_, err := note.Open(raw, note.VerifierList(v))
	return err == nil
}

// A rotation publishes the new key with its not_before ahead and closes the old key at that instant; the core signs with
// the old key until then and with the new one from then, by the clock alone.
func TestRotationSwitchesAtNotBefore(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	oldID := r.key.Ring.Current()

	rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{Principal: "user:admin", Reason: "routine", Initiator: map[string]any{"sub": "s", "iss": "i"}, InitiatorVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	nb := t0.Add(10 * time.Minute)
	if rot.KeyID == oldID || rot.PreviousKeyID != oldID || !rot.NotBefore.Equal(nb) || rot.Emergency || rot.Hash == "" {
		t.Fatalf("%+v", rot)
	}
	ks := r.keys(t)
	if len(ks) != 2 || ks[0].KeyID != oldID || ks[0].NotAfter == nil || !ks[0].NotAfter.Equal(nb) ||
		ks[1].KeyID != rot.KeyID || ks[1].NotAfter != nil || !ks[1].NotBefore.Equal(nb) || ks[1].Generation != 2 {
		t.Fatalf("the table after a rotation: %+v", ks)
	}
	if r.ks.Held() != 2 {
		t.Fatalf("%d private keys held", r.ks.Held())
	}
	oldV, newV := verifierOf(t, ks[0]), verifierOf(t, ks[1])

	// Before the switch: the old key signs, a second before and at the start.
	r.clk.Set(nb.Add(-time.Second))
	before := signNote(t, r.key, "before\n")
	if !opensWith(before, oldV) || opensWith(before, newV) {
		t.Fatal("a checkpoint signed just before the switch is not the old key's")
	}
	// At not_before and after: the new key signs, with no call to anything in between.
	r.clk.Set(nb)
	at := signNote(t, r.key, "at\n")
	if !opensWith(at, newV) || opensWith(at, oldV) || r.key.Ring.Current() != rot.KeyID {
		t.Fatal("a checkpoint signed at not_before is not the new key's")
	}
	// Consistency across the switch: the ring verifies the checkpoints of both keys, and each verifier only its own.
	all := r.key.Ring.Verifiers()
	for name, raw := range map[string][]byte{"before": before, "at": at} {
		if _, err := note.Open(raw, note.VerifierList(all...)); err != nil {
			t.Errorf("%s: the ring does not verify its own checkpoint: %v", name, err)
		}
	}
	// The expiry loop's turn changes nothing about who signs, and drops no verifier.
	if _, err := r.rot.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(r.key.Ring.Verifiers()); got != 2 || !opensWith(signNote(t, r.key, "after tick\n"), newV) {
		t.Fatalf("after the tick: %d verifiers", got)
	}

	// The chain record: who, what, when; and never the private key.
	recs := r.records(t, ledger.ToolKeyRotate)
	if len(recs) != 1 {
		t.Fatalf("%d rotate records", len(recs))
	}
	rec := recs[0]
	lk, _ := rec["ledger_key"].(map[string]any)
	if rec["principal"] != "user:admin" || lk["key_id"] != rot.KeyID || lk["previous_key_id"] != oldID || lk["emergency"] != false || lk["trigger"] != "admin" ||
		lk["not_before"] != "2026-11-28T10:10:00Z" || !strings.HasPrefix(lk["vkey"].(string), "test-log+") {
		t.Fatalf("the record: %v", rec)
	}
	if raw, _ := json.Marshal(rec); bytes.Contains(raw, []byte("PRIVATE+KEY")) {
		t.Fatal("the private key is in the chain record")
	}
}

// A second rotation while one is pending is refused, creates no key and writes no record; once the new key is in use, the
// next rotation goes through.
func TestASecondRotationWhilePendingIsRefused(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	first, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Duration{0, 5 * time.Minute, 10*time.Minute - time.Second} {
		r.clk.Set(t0.Add(at))
		_, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
		var pe *ledger.PendingError
		if !errors.As(err, &pe) || pe.KeyID != first.KeyID || !pe.NotBefore.Equal(first.NotBefore) {
			t.Fatalf("at +%s: %v", at, err)
		}
	}
	// An emergency rotation is not exempt: there is one pending rotation at a time.
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "x"}); err == nil {
		t.Fatal("an emergency rotation went through while one was pending")
	}
	if len(r.keys(t)) != 2 || r.ks.Held() != 2 || len(r.records(t, ledger.ToolKeyRotate)) != 1 {
		t.Fatalf("a refused rotation left %d keys, %d private keys, %d records", len(r.keys(t)), r.ks.Held(), len(r.records(t, ledger.ToolKeyRotate)))
	}
	r.clk.Set(t0.Add(10 * time.Minute))
	second, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if ks := r.keys(t); len(ks) != 3 || ks[2].KeyID != second.KeyID || ks[2].Generation != 3 || ks[1].NotAfter == nil {
		t.Fatalf("%+v", ks)
	}
	open := 0
	for _, k := range r.keys(t) {
		if k.NotAfter == nil {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("%d keys without a not_after", open)
	}
}

// An emergency rotation starts the new key now, with no lead: it signs from the next checkpoint.
func TestEmergencyRotationHasNoLead(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: time.Hour})
	r.clk.Set(t0.Add(time.Minute)) // the first key is a minute old
	rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "key exposed", Principal: "user:admin"})
	if err != nil {
		t.Fatal(err)
	}
	if !rot.Emergency || !rot.NotBefore.Equal(r.clk.Now()) {
		t.Fatalf("%+v", rot)
	}
	ks := r.keys(t)
	if ks[0].NotAfter == nil || !ks[0].NotAfter.Equal(r.clk.Now()) || !ks[1].NotBefore.Equal(r.clk.Now()) {
		t.Fatalf("%+v", ks)
	}
	if !opensWith(signNote(t, r.key, "x\n"), verifierOf(t, ks[1])) || r.key.Ring.Current() != rot.KeyID {
		t.Fatal("the emergency key does not sign at once")
	}
	lk := r.records(t, ledger.ToolKeyRotate)[0]["ledger_key"].(map[string]any)
	if lk["emergency"] != true || !strings.Contains(r.records(t, ledger.ToolKeyRotate)[0]["result"].(string), "(emergency): key exposed") {
		t.Fatalf("%v", r.records(t, ledger.ToolKeyRotate)[0])
	}
	// A key minted this very second does not make an emergency rotation overlap it: the new key starts a second later.
	r2 := newRotRig(t, ledger.RotateOptions{})
	rot2, err := r2.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "x"})
	if err != nil || !rot2.NotBefore.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v %v", rot2, err)
	}
}

// The expiry loop starts a rotation when the key in use is older than maxAge, and not before; with no maxAge, never.
func TestMaxAgeStartsARotation(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute, MaxAge: 24 * time.Hour})
	for _, at := range []time.Duration{time.Hour, 24 * time.Hour} { // not older than maxAge yet: exactly maxAge is not older
		r.clk.Set(t0.Add(at))
		if rot, err := r.rot.Tick(ctx); rot != nil || err != nil {
			t.Fatalf("at +%s: %+v %v", at, rot, err)
		}
	}
	if len(r.keys(t)) != 1 {
		t.Fatal("a key was made before maxAge")
	}
	r.clk.Set(t0.Add(24*time.Hour + time.Second))
	rot, err := r.rot.Tick(ctx)
	if err != nil || rot == nil || rot.Emergency {
		t.Fatalf("%+v %v", rot, err)
	}
	rec := r.records(t, ledger.ToolKeyRotate)
	lk := rec[0]["ledger_key"].(map[string]any)
	if len(rec) != 1 || rec[0]["principal"] != "core" || lk["trigger"] != "scheduled" || !strings.Contains(rec[0]["result"].(string), "older than the maximum age") {
		t.Fatalf("%v", rec)
	}
	// Pending: the loop does not start another, however many turns it takes.
	for i := 0; i < 5; i++ {
		r.clk.Add(time.Minute)
		if again, err := r.rot.Tick(ctx); again != nil || err != nil {
			t.Fatalf("a second scheduled rotation while one was pending: %+v %v", again, err)
		}
	}
	// The new key is the key in use and young: nothing more until it is older than maxAge too.
	r.clk.Set(rot.NotBefore.Add(time.Hour))
	if again, err := r.rot.Tick(ctx); again != nil || err != nil || len(r.keys(t)) != 2 {
		t.Fatalf("%+v %v, %d keys", again, err, len(r.keys(t)))
	}
	r.clk.Set(rot.NotBefore.Add(24*time.Hour + time.Second))
	if again, err := r.rot.Tick(ctx); again == nil || err != nil || len(r.keys(t)) != 3 {
		t.Fatalf("%+v %v, %d keys", again, err, len(r.keys(t)))
	}

	// No maxAge: never, however old the key.
	n := newRotRig(t, ledger.RotateOptions{})
	n.clk.Set(t0.Add(10 * 365 * 24 * time.Hour))
	if rot, err := n.rot.Tick(ctx); rot != nil || err != nil || len(n.keys(t)) != 1 {
		t.Fatalf("%+v %v", rot, err)
	}
}

// maxAge outside 24h to 8760h is refused; a Rotator needs a minted key's ring.
func TestRotatorRefusals(t *testing.T) {
	r := newRig()
	key, err := ledger.EnsureKey(context.Background(), r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{time.Hour, 23*time.Hour + 59*time.Minute, 8761 * time.Hour, -time.Hour} {
		if _, err := ledger.NewRotator(r.cfg(), key.Ring, ledger.RotateOptions{MaxAge: d}); err == nil {
			t.Errorf("a maximum age of %s was accepted", d)
		}
	}
	for _, d := range []time.Duration{24 * time.Hour, 8760 * time.Hour} {
		if _, err := ledger.NewRotator(r.cfg(), key.Ring, ledger.RotateOptions{MaxAge: d}); err != nil {
			t.Errorf("a maximum age of %s was refused: %v", d, err)
		}
	}
	// A key read from a file has no ring: it is rotated by hand.
	if _, err := ledger.NewRotator(r.cfg(), nil, ledger.RotateOptions{}); !errors.Is(err, ledger.ErrRotationNeedsMinted) {
		t.Fatalf("a rotator for a file key: %v", err)
	}
	file := newKey(t, "test-log")
	if logKey(file).Ring != nil {
		t.Fatal("a file key has a ring")
	}
}

// A log that already holds the most keys it may refuses another, before a key is made or stored.
func TestRotationStopsAtTheKeyLimit(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: time.Minute})
	now := t0
	err := r.st.Atomic(ctx, func(tx store.Tx) error {
		w := tx.(store.LedgerKeyWriter)
		for i := 2; i <= store.LedgerKeyMax; i++ {
			at := now.Add(time.Duration(i-1) * time.Second)
			k := store.LedgerKey{KeyID: "kfill" + hex.EncodeToString([]byte{byte(i >> 8), byte(i)}), Origin: "test-log", Generation: i,
				PublicKey: bytes.Repeat([]byte{9}, 32), NotBefore: at}
			if err := w.RotateLedgerKey(ctx, k, now.Add(time.Duration(i-2)*time.Second)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r.clk.Set(now.Add(2 * time.Hour))
	held := r.ks.Held()
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{}); !errors.Is(err, ledger.ErrKeyLimit) {
		t.Fatalf("the 1001st key: %v", err)
	}
	if len(r.keys(t)) != store.LedgerKeyMax || r.ks.Held() != held || len(r.records(t, ledger.ToolKeyRotate)) != 0 {
		t.Fatal("a refused rotation left something behind")
	}
}

// failAfterCommit is a store whose key reads fail once a transaction has committed: the rotation must not depend on a read
// after its commit.
type failAfterCommit struct {
	*memory.Store
	armed  atomic.Bool
	broken atomic.Bool
}

func (f *failAfterCommit) Atomic(ctx context.Context, fn func(store.Tx) error) error {
	err := f.Store.Atomic(ctx, fn)
	if err == nil && f.armed.Load() {
		f.broken.Store(true)
	}
	return err
}

func (f *failAfterCommit) LedgerKeys(ctx context.Context) ([]store.LedgerKey, error) {
	if f.broken.Load() {
		return nil, errors.New("the store is gone")
	}
	return f.Store.LedgerKeys(ctx)
}

// An emergency rotation whose recorded commit is followed by a store that cannot be read still signs with the new key: the
// replacement signer is built before the commit and installed without a read, so the closed key never keeps signing.
func TestEmergencyRotationSignsWithTheNewKeyEvenIfTheStoreIsUnreadableAfterward(t *testing.T) {
	ctx := context.Background()
	r := newRig()
	fs := &failAfterCommit{Store: r.st}
	cfg := r.cfg()
	cfg.Store = fs
	key, err := ledger.EnsureKey(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fs.armed.Store(true) // from here, a commit makes the store unreadable
	rot, err := ledger.NewRotator(cfg, key.Ring, ledger.RotateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oldID := key.Ring.Current()
	r.clk.Add(time.Minute)
	got, err := rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "exposed"})
	if err != nil {
		t.Fatal(err)
	}
	if !fs.broken.Load() {
		t.Fatal("the store was not broken after the commit: the test proves nothing")
	}
	if key.Ring.Current() != got.KeyID || got.KeyID == oldID {
		t.Fatalf("still signing with %s after an emergency rotation to %s", key.Ring.Current(), got.KeyID)
	}
	// Negative: a rotation the store refused installs nothing.
	r2 := newRotRig(t, ledger.RotateOptions{Lead: time.Minute})
	if _, err := r2.rot.Rotate(ctx, ledger.RotateRequest{}); err != nil {
		t.Fatal(err)
	}
	cur := r2.key.Ring.Current()
	if _, err := r2.rot.Rotate(ctx, ledger.RotateRequest{}); err == nil || r2.key.Ring.Current() != cur || len(r2.key.Ring.Verifiers()) != 2 {
		t.Fatal("a refused rotation changed the ring")
	}
}

// The hash and the signature of one note come from one key, with many signers and the loop's Tick running across the switch.
// Every note must open with the ring's verifiers (a mismatched hash and signature would not). Run under -race.
func TestConcurrentSigningAcrossTheSwitchPairsHashAndSignature(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 2 * time.Second})
	rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	verifiers := r.key.Ring.Verifiers()
	r.clk.Set(rot.NotBefore.Add(-100 * time.Millisecond))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var signed, byNew atomic.Int64
	newID := rot.KeyID
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				raw, err := note.Sign(&note.Note{Text: "checkpoint\n"}, r.key.Signer)
				if err != nil {
					t.Error(err)
					return
				}
				n, err := note.Open(raw, note.VerifierList(verifiers...))
				if err != nil {
					t.Errorf("a note whose hash and signature are from different keys: %v", err)
					return
				}
				signed.Add(1)
				if len(n.Sigs) == 1 && n.Sigs[0].Hash == r.key.Signer.KeyHash() && r.key.Ring.Current() == newID {
					byNew.Add(1)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := r.rot.Tick(ctx); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for i := 0; i < 400; i++ { // the clock walks across not_before
		r.clk.Add(time.Millisecond)
		time.Sleep(50 * time.Microsecond)
	}
	close(stop)
	wg.Wait()
	if signed.Load() == 0 || r.key.Ring.Current() != newID {
		t.Fatalf("signed %d notes, current %s", signed.Load(), r.key.Ring.Current())
	}
}

// not_before is whole seconds, so the published RFC 3339 time and the instant signing switches are the same.
func TestNotBeforeIsWholeSeconds(t *testing.T) {
	r := newRotRig(t, ledger.RotateOptions{Lead: 1500 * time.Millisecond})
	r.clk.Set(t0.Add(250 * time.Millisecond))
	rot, err := r.rot.Rotate(context.Background(), ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if rot.NotBefore.Nanosecond() != 0 || !rot.NotBefore.Equal(t0.Add(time.Second)) {
		t.Fatalf("not_before %s", rot.NotBefore.Format(time.RFC3339Nano))
	}
	if ks := r.keys(t); ks[1].NotBefore.Nanosecond() != 0 || !ks[0].NotAfter.Equal(ks[1].NotBefore) {
		t.Fatalf("%+v", ks)
	}
	r.clk.Set(t0.Add(time.Second - time.Nanosecond))
	if r.key.Ring.Current() == rot.KeyID {
		t.Fatal("the new key signs before the published not_before")
	}
	r.clk.Set(t0.Add(time.Second))
	if r.key.Ring.Current() != rot.KeyID {
		t.Fatal("the new key does not sign at the published not_before")
	}
}

// A rotation past the generations the core's key store grant can read back is refused before a key is made: the core could
// create that Secret and never read it again.
func TestRotationStopsAtTheReadableGenerations(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: time.Minute, Generations: 2})
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{}); err != nil {
		t.Fatal(err)
	}
	r.clk.Add(time.Minute)
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{}); !errors.Is(err, ledger.ErrGenerationLimit) {
		t.Fatalf("generation 3 of 2: %v", err)
	}
	if r.ks.Held() != 2 || len(r.keys(t)) != 2 || len(r.records(t, ledger.ToolKeyRotate)) != 1 {
		t.Fatal("a refused rotation left something behind")
	}
}

// A restart in the middle of a rotation loads both keys: the old one signs until not_before, and the new one after it.
func TestARestartDuringARotationKeepsTheSwitch(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	oldID := r.key.Ring.Current()
	rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	r.clk.Set(t0.Add(5 * time.Minute))
	restarted, err := ledger.EnsureKey(ctx, r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Ring.Current() != oldID || len(restarted.Verifiers) != 2 {
		t.Fatalf("after a restart before the switch: signing with %s, %d verifiers", restarted.Ring.Current(), len(restarted.Verifiers))
	}
	r.clk.Set(rot.NotBefore)
	if restarted.Ring.Current() != rot.KeyID {
		t.Fatal("the restarted core did not switch at not_before")
	}
	if r.ks.Held() != 2 || len(r.keys(t)) != 2 {
		t.Fatal("a restart minted a key")
	}
	// A restart after the switch loads the new key as the one in use, and the old verifier too.
	after, err := ledger.EnsureKey(ctx, r.cfg())
	if err != nil || after.Ring.Current() != rot.KeyID || len(after.Verifiers) != 2 {
		t.Fatalf("%v %d", err, len(after.Verifiers))
	}
}

// A crash between storing the new private key and recording the rotation adopts the stored key: no second key is made.
func TestACrashDuringARotationAdoptsTheStoredKey(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	orphan, err := ledger.NewKey("test-log")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ks.Create(ctx, 2, ledger.StoredKey{KeyID: orphan.ID, Secret: orphan.Secret}); err != nil {
		t.Fatal(err)
	}
	rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil || rot.KeyID != orphan.ID || r.ks.Held() != 2 {
		t.Fatalf("%+v %v, %d held", rot, err, r.ks.Held())
	}
}

// A key from another path (a rotation another process recorded) is loaded by the loop's turn, so the switch needs no restart.
func TestTickLoadsAKeyAnotherPathRecorded(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	next, err := ledger.NewKey("test-log")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ks.Create(ctx, 2, ledger.StoredKey{KeyID: next.ID, Secret: next.Secret}); err != nil {
		t.Fatal(err)
	}
	nb := t0.Add(10 * time.Minute)
	if err := r.st.Atomic(ctx, func(tx store.Tx) error {
		return tx.(store.LedgerKeyWriter).RotateLedgerKey(ctx, store.LedgerKey{KeyID: next.ID, Origin: "test-log", Generation: 2, PublicKey: next.Public, NotBefore: nb}, t0)
	}); err != nil {
		t.Fatal(err)
	}
	r.clk.Set(nb)
	if r.key.Ring.Current() == next.ID {
		t.Fatal("the ring knew a key it was never told")
	}
	if _, err := r.rot.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if r.key.Ring.Current() != next.ID {
		t.Fatal("the tick did not load the new key")
	}
}
