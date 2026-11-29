package ledger_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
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

// An emergency rotation over a pending routine one (A-35): the pending key is closed at its own not_before and never signs,
// the key in use is closed now, and the emergency key signs at once.
func TestEmergencyRotationSupersedesAPendingOne(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	oldID := r.key.Ring.Current()
	routine, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// A routine rotation during the pending one is still refused.
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{}); err == nil {
		t.Fatal("a routine rotation went through while one was pending")
	}
	now := t0.Add(2 * time.Minute)
	r.clk.Set(now)
	em, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "key exposed", Principal: "user:admin"})
	if err != nil {
		t.Fatal(err)
	}
	if !em.Emergency || em.Supersedes != routine.KeyID || em.PreviousKeyID != oldID || !em.NotBefore.Equal(now) {
		t.Fatalf("%+v", em)
	}
	ks := r.keys(t) // oldest first: the key in use, the emergency key, the superseded key
	if len(ks) != 3 || ks[0].KeyID != oldID || ks[1].KeyID != em.KeyID || ks[2].KeyID != routine.KeyID {
		t.Fatalf("%+v", ks)
	}
	if ks[0].NotAfter == nil || !ks[0].NotAfter.Equal(now) || ks[1].NotAfter != nil || !ks[1].NotBefore.Equal(now) ||
		ks[2].NotAfter == nil || !ks[2].NotAfter.Equal(ks[2].NotBefore) || !ks[2].NotBefore.Equal(routine.NotBefore) {
		t.Fatalf("the periods: %+v", ks)
	}
	open := 0
	for _, k := range ks {
		if k.NotAfter == nil {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("%d keys without a not_after", open)
	}
	// The emergency key signs now, and the superseded key never does, not even at its original not_before.
	oldV, emV, supV := verifierOf(t, ks[0]), verifierOf(t, ks[1]), verifierOf(t, ks[2])
	for _, at := range []time.Time{now, routine.NotBefore.Add(-time.Second), routine.NotBefore, routine.NotBefore.Add(time.Hour)} {
		r.clk.Set(at)
		raw := signNote(t, r.key, "x\n")
		if !opensWith(raw, emV) || opensWith(raw, oldV) || opensWith(raw, supV) || r.key.Ring.Current() != em.KeyID {
			t.Fatalf("at %s the ring does not sign with the emergency key alone", at)
		}
	}
	if got := len(r.key.Ring.Verifiers()); got != 3 {
		t.Fatalf("%d verifiers: the superseded key stays verifiable", got)
	}
	// The chain record says what it superseded.
	recs := r.records(t, ledger.ToolKeyRotate)
	lk := recs[len(recs)-1]["ledger_key"].(map[string]any)
	if len(recs) != 2 || lk["emergency"] != true || lk["supersedes"] != routine.KeyID || lk["previous_key_id"] != oldID || lk["key_id"] != em.KeyID {
		t.Fatalf("%v", recs)
	}
	if _, has := recs[0]["ledger_key"].(map[string]any)["supersedes"]; has {
		t.Fatal("a routine rotation's record says it supersedes something")
	}
	// A tick changes nothing: it does not bring the superseded key back.
	if _, err := r.rot.Tick(ctx); err != nil || r.key.Ring.Current() != em.KeyID {
		t.Fatalf("%v %s", err, r.key.Ring.Current())
	}
	raw := signNote(t, r.key, "after tick\n")
	if !opensWith(raw, emV) || opensWith(raw, supV) {
		t.Fatal("after a tick the superseded key signs")
	}
	// A restart in the middle of it (before the superseded key's original not_before) loads the emergency key and not the
	// superseded one.
	r.clk.Set(now.Add(time.Minute))
	restarted, err := ledger.EnsureKey(ctx, r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Ring.Current() != em.KeyID || len(restarted.Verifiers) != 3 {
		t.Fatalf("after a restart: %s, %d verifiers", restarted.Ring.Current(), len(restarted.Verifiers))
	}
	r.clk.Set(routine.NotBefore.Add(time.Minute))
	if raw := signNote(t, restarted, "y\n"); !opensWith(raw, emV) || opensWith(raw, supV) {
		t.Fatal("the restarted core signs with the superseded key")
	}
	// The superseded key is not pending: a routine rotation can follow.
	r.clk.Set(now.Add(time.Minute))
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{}); err != nil {
		t.Fatalf("a rotation after a supersede: %v", err)
	}
}

// An emergency rotation whose key would only start a second later (the key in use was minted this very second) leaves a
// pending key for that second; a second emergency in it has nothing to shorten and is refused like any pending rotation.
func TestAnEmergencyDuringAnEmergencyPending(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{})
	first, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "x"})
	if err != nil || !first.NotBefore.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v %v", first, err)
	}
	_, err = r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "again"})
	var pe *ledger.PendingError
	if !errors.As(err, &pe) || pe.KeyID != first.KeyID {
		t.Fatalf("%v", err)
	}
	if len(r.keys(t)) != 2 || r.ks.Held() != 2 {
		t.Fatal("the refused emergency left something behind")
	}
	r.clk.Add(time.Second)
	if _, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "again"}); err != nil {
		t.Fatalf("an emergency once the first has started: %v", err)
	}
}

// beforeAtomic is a store that runs a hook just before its next transaction, once armed: the clock moves, or a signer
// starts, between a rotation's decision and its commit.
type beforeAtomic struct {
	*memory.Store
	hook func()
}

func (b *beforeAtomic) Atomic(ctx context.Context, fn func(store.Tx) error) error {
	if h := b.hook; h != nil {
		b.hook = nil
		h()
	}
	return b.Store.Atomic(ctx, fn)
}

// The pending key's not_before passes between an emergency rotation's decision and its commit: a signer that wakes in that
// window is held until the rotation is installed, so the superseded key never signs, and closing it at its own start is
// true. (A pending key that had started before the decision is a plain emergency rotation, below.)
func TestEmergencyRotationHoldsSigningBetweenTheDecisionAndTheCommit(t *testing.T) {
	ctx := context.Background()
	r := newRig()
	bs := &beforeAtomic{Store: r.st}
	cfg := r.cfg()
	cfg.Store = bs
	key, err := ledger.EnsureKey(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rot, err := ledger.NewRotator(cfg, key.Ring, ledger.RotateOptions{Lead: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	routine, err := rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	r.clk.Set(routine.NotBefore.Add(-time.Second))
	type signedNote struct {
		raw []byte
		err error
	}
	signed := make(chan signedNote, 1)
	atHold := make(chan struct{}, 1)
	key.Ring.SetCutoverHooks(func() {
		select {
		case atHold <- struct{}{}:
		default:
		}
	}, nil)
	early := false
	bs.hook = func() { // between the decision (the clock was before not_before) and the commit
		r.clk.Set(routine.NotBefore.Add(time.Second))
		go func() {
			raw, err := note.Sign(&note.Note{Text: "woke in the window\n"}, key.Signer)
			signed <- signedNote{raw, err}
		}()
		select { // the signer has reached the ring and is blocked at the cutover: no sleeping, a bounded wait on the ring itself
		case <-atHold:
		case <-time.After(10 * time.Second):
			t.Error("the signer never reached the ring's cutover")
		}
		select {
		case <-signed:
			early = true
		default:
		}
	}
	em, err := rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if early {
		t.Fatal("a signer ran between the decision and the commit")
	}
	res := <-signed
	if res.err != nil {
		t.Fatal(res.err)
	}
	raw := res.raw
	ks := r.keys(t) // the in-use key, the emergency key, the superseded key
	if em.Supersedes != routine.KeyID || len(ks) != 3 || ks[2].KeyID != routine.KeyID || !ks[2].NotAfter.Equal(ks[2].NotBefore) {
		t.Fatalf("%+v %+v", em, ks)
	}
	if !opensWith(raw, verifierOf(t, ks[1])) || opensWith(raw, verifierOf(t, ks[2])) {
		t.Fatal("the signer that woke in the window did not sign with the emergency key alone")
	}
}

// pausedPair starts a goroutine that takes a KeyHash and waits to be resumed before its Sign: a pair paused before a cutover.
type pausedPair struct {
	hash   uint32
	resume chan struct{}
	done   chan struct{}
	sig    []byte
	err    error
}

func startPausedPair(ring *ledger.Keyring, msg []byte) *pausedPair {
	p := &pausedPair{resume: make(chan struct{}), done: make(chan struct{})}
	hashed := make(chan struct{})
	go func() {
		defer close(p.done)
		p.hash = ring.KeyHash()
		close(hashed)
		<-p.resume
		p.sig, p.err = ring.Sign(msg)
	}()
	<-hashed
	return p
}

// THE RULE of a cutover: a signature whose KeyHash was taken before it completes with that same key (a valid signature of the
// old key, never a mismatch), and a KeyHash after it gets the new key. The emergency rotation waits for such a pair to finish
// (the drain), here released while it waits.
func TestAPairPausedBeforeAnEmergencyCutoverCompletesWithTheOldKey(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	r.clk.Add(time.Minute)
	oldV := verifierOf(t, r.keys(t)[0])
	msg := []byte("paused before the cutover\n")
	p := startPausedPair(r.key.Ring, msg)

	draining := make(chan struct{}, 1)
	r.key.Ring.SetCutoverHooks(nil, func() {
		select {
		case draining <- struct{}{}:
		default:
		}
	})
	type result struct {
		rot ledger.Rotation
		err error
	}
	rotated := make(chan result, 1)
	go func() {
		rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "exposed"})
		rotated <- result{rot, err}
	}()
	select { // the cutover is waiting for the pair in flight
	case <-draining:
	case <-time.After(10 * time.Second):
		t.Fatal("the cutover never waited for the pair in flight")
	}
	select {
	case <-rotated:
		t.Fatal("the cutover finished while a pair was in flight")
	default:
	}
	close(p.resume)
	<-p.done
	res := <-rotated
	if res.err != nil {
		t.Fatal(res.err)
	}
	if p.err != nil || p.hash != oldV.KeyHash() || !oldV.Verify(msg, p.sig) {
		t.Fatalf("the paused pair is not the old key's, matching its hash: %v", p.err)
	}
	// After the cutover, a new KeyHash gets the new key.
	newV := verifierOf(t, r.keys(t)[1])
	raw, err := note.Sign(&note.Note{Text: "after\n"}, r.key.Signer)
	if err != nil || !opensWith(raw, newV) || opensWith(raw, oldV) || r.key.Ring.Current() != res.rot.KeyID {
		t.Fatalf("after the cutover: %v", err)
	}
}

// If the pair never finishes within the bound, the cutover commits anyway; the pair still signs with its own key later.
func TestACutoverCommitsAfterTheDrainBoundAndThePausedPairStillMatches(t *testing.T) {
	defer ledger.SetDrainBound(ledger.SetDrainBound(50 * time.Millisecond))
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	r.clk.Add(time.Minute)
	oldV := verifierOf(t, r.keys(t)[0])
	msg := []byte("paused through the cutover\n")
	p := startPausedPair(r.key.Ring, msg)
	em, err := r.rot.Rotate(context.Background(), ledger.RotateRequest{Emergency: true, Reason: "exposed"})
	if err != nil {
		t.Fatal(err)
	}
	if r.key.Ring.Current() != em.KeyID {
		t.Fatal("the cutover did not install the new key after the bound")
	}
	close(p.resume)
	<-p.done
	if p.err != nil || p.hash != oldV.KeyHash() || !oldV.Verify(msg, p.sig) {
		t.Fatalf("the pair paused through the cutover mismatched: %v", p.err)
	}
}

// A pending key that has already started when the emergency rotation decides is the key in use: the emergency rotation
// closes it at now, not at its own start, and supersedes nothing.
func TestEmergencyRotationOverAPendingKeyThatHasStartedClosesItNow(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	routine, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	now := routine.NotBefore.Add(time.Minute)
	r.clk.Set(now)
	em, err := r.rot.Rotate(ctx, ledger.RotateRequest{Emergency: true, Reason: "x"})
	if err != nil || em.Supersedes != "" || em.PreviousKeyID != routine.KeyID {
		t.Fatalf("%+v %v", em, err)
	}
	ks := r.keys(t)
	if len(ks) != 3 || ks[1].KeyID != routine.KeyID || ks[1].NotAfter == nil || !ks[1].NotAfter.Equal(now) || ks[1].NotAfter.Equal(ks[1].NotBefore) {
		t.Fatalf("the key that signed is closed at now, not at its own start: %+v", ks)
	}
}

// The response's seq is the chain record's.
func TestRotationReportsTheRecordsSequenceNumber(t *testing.T) {
	r := newRotRig(t, ledger.RotateOptions{})
	rot, err := r.rot.Rotate(context.Background(), ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	rec := r.records(t, ledger.ToolKeyRotate)[0]
	if rot.Seq <= 0 || strconv.FormatInt(rot.Seq, 10) != fmt.Sprint(rec["seq"]) || rot.Hash != rec["hash"] {
		t.Fatalf("seq %d hash %q against the record's %v %v", rot.Seq, rot.Hash, rec["seq"], rec["hash"])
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
	newHash := verifierOf(t, r.keys(t)[1]).KeyHash() // a verifier's hash is stored: asking it pairs nothing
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
				if len(n.Sigs) == 1 && n.Sigs[0].Hash == newHash {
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
	if signed.Load() == 0 || r.key.Ring.Current() != newID || byNew.Load() == 0 {
		t.Fatalf("signed %d notes (%d by the new key), current %s", signed.Load(), byNew.Load(), r.key.Ring.Current())
	}
}

// A KeyHash with no Sign after it stalls nobody, and a pair whose goroutine pauses across the switch (however long) still
// signs with the key its own KeyHash named, while other goroutines sign with the key in use.
func TestAnUnpairedOrDelayedKeyHashCannotMispairOrStall(t *testing.T) {
	ctx := context.Background()
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	rot, err := r.rot.Rotate(ctx, ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	ks := r.keys(t)
	oldV, newV := verifierOf(t, ks[0]), verifierOf(t, ks[1])
	ring := r.key.Ring

	// An unpaired KeyHash on one goroutine: other goroutines are not held up, and its own goroutine's next pair is right.
	done := make(chan struct{})
	go func() { defer close(done); _ = ring.KeyHash() }()
	<-done
	start := time.Now()
	for i := 0; i < 20; i++ {
		raw := signNote(t, r.key, "x\n")
		if !opensWith(raw, oldV) {
			t.Fatal("a note after an unpaired KeyHash is not the key in use's")
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("signing after an unpaired KeyHash took %s", d)
	}
	r.clk.Set(t0)
	pairedTwice := make(chan struct{})
	go func() {
		defer close(pairedTwice)
		_ = ring.KeyHash() // unpaired
		raw, err := note.Sign(&note.Note{Text: "same goroutine\n"}, r.key.Signer)
		if err != nil || !opensWith(raw, oldV) {
			t.Errorf("a goroutine's next pair after its own unpaired KeyHash is wrong: %v", err)
		}
	}()
	<-pairedTwice

	// A delayed pair: this goroutine reads the old key's hash, pauses across the switch while others sign with the new key,
	// then signs: the signature is the old key's, matching its hash.
	hashed, resume, finished := make(chan uint32), make(chan struct{}), make(chan struct{})
	var sig []byte
	msg := []byte("delayed\n")
	go func() {
		defer close(finished)
		h := ring.KeyHash()
		hashed <- h
		<-resume
		var err error
		if sig, err = ring.Sign(msg); err != nil {
			t.Error(err)
		}
	}()
	h := <-hashed
	r.clk.Set(rot.NotBefore.Add(time.Hour)) // far past the switch, and past any timeout a pin might have had
	for i := 0; i < 5; i++ {
		if raw := signNote(t, r.key, "other\n"); !opensWith(raw, newV) {
			t.Fatal("another goroutine did not sign with the new key")
		}
	}
	close(resume)
	<-finished
	if h != oldV.KeyHash() || !oldV.Verify(msg, sig) || newV.Verify(msg, sig) {
		t.Fatal("the delayed pair's signature is not from the key its hash named")
	}
}

// A live pin is never aged out: a pair paused while the clock runs a day on, and while hundreds of other goroutines make
// their own (some unpaired) KeyHash calls, still signs with the key its hash named.
func TestALivePinSurvivesTimeAndOtherGoroutines(t *testing.T) {
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	rot, err := r.rot.Rotate(context.Background(), ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	ks := r.keys(t)
	oldV, newV := verifierOf(t, ks[0]), verifierOf(t, ks[1])
	ring := r.key.Ring
	hashed, resume, finished := make(chan uint32), make(chan struct{}), make(chan struct{})
	var sig []byte
	msg := []byte("paused\n")
	go func() {
		defer close(finished)
		hashed <- ring.KeyHash()
		<-resume
		sig, _ = ring.Sign(msg)
	}()
	h := <-hashed
	r.clk.Set(rot.NotBefore.Add(24 * time.Hour)) // far past any age a cleanup could use
	var wg sync.WaitGroup
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = ring.KeyHash() // unpaired, from a goroutine of its own
			if i%3 == 0 {
				raw, err := note.Sign(&note.Note{Text: "other\n"}, r.key.Signer)
				if err != nil || !opensWith(raw, newV) {
					t.Errorf("another goroutine did not sign with the new key: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
	close(resume)
	<-finished
	if h != oldV.KeyHash() || !oldV.Verify(msg, sig) {
		t.Fatal("the paused pair did not sign with the key its hash named")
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
	// The clock is 250ms into a second and the lead 1.5s: the switch is the next whole second at least the lead away, so the
	// witnesses get the whole lead (1.75s becomes 2s, never 1s).
	if rot.NotBefore.Nanosecond() != 0 || !rot.NotBefore.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("not_before %s", rot.NotBefore.Format(time.RFC3339Nano))
	}
	if ks := r.keys(t); ks[1].NotBefore.Nanosecond() != 0 || !ks[0].NotAfter.Equal(ks[1].NotBefore) {
		t.Fatalf("%+v", ks)
	}
	r.clk.Set(t0.Add(2*time.Second - time.Nanosecond))
	if r.key.Ring.Current() == rot.KeyID {
		t.Fatal("the new key signs before the published not_before")
	}
	r.clk.Set(t0.Add(2 * time.Second))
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
