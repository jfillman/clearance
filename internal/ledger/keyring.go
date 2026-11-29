package ledger

import (
	"bytes"
	"errors"
	"log/slog"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// Keyring is the signer of a minted log key across a rotation (C-20): a note.Signer that signs with the key in use at
// the clock's time. It holds the private half of the key in use and of the pending key, so the switch at the pending
// key's not_before needs no restart and no read of the key store; the core's expiry loop (Rotator.Tick) loads what a
// rotation added. Its verifiers are every key the log ever signed with, so a checkpoint from before the switch verifies
// with the old key and one from after it with the new key.
//
// A Keyring is safe for concurrent use. It is the one Signer the Tessera appender is given for the life of the process.
type Keyring struct {
	name  string
	clock func() time.Time

	mu      sync.Mutex
	entries []ringEntry // oldest first
	all     []note.Verifier
	pins    map[uint64]pin // by goroutine: the key its KeyHash chose, held for its next Sign
	pinSeq  uint64

	cond *sync.Cond // on mu: signals a cutover's start, end and a pair finishing
	held bool       // a cutover (hold) is in progress
	// onBlocked and onDrain are test hooks: called, with mu held, when a goroutine starts waiting at a hold and when hold
	// starts waiting for pairs in flight. They must not block.
	onBlocked, onDrain func()
}

type pin struct {
	e   ringEntry
	seq uint64 // the order pins were made in, for the cap
}

type ringEntry struct {
	id        string
	notBefore time.Time
	signer    note.Signer
}

var _ note.Signer = (*Keyring)(nil)

// maxPins bounds the pins held at once (one per goroutine between its KeyHash and Sign). A pin is removed only by its own
// goroutine's Sign or KeyHash, never by age; past this many, the oldest is dropped with an error logged.
const maxPins = 4096

func newKeyring(name string, clock func() time.Time) *Keyring {
	if clock == nil {
		clock = time.Now
	}
	k := &Keyring{name: name, clock: clock}
	k.cond = sync.NewCond(&k.mu)
	return k
}

// set replaces the keys the ring signs with and verifies: entries are those with a private half (oldest first), all the
// verifiers (every key the log has, in the order Verifiers returns them). A KeyHash/Sign pair in flight keeps the key it
// chose: the pin holds its own copy of the entry.
func (k *Keyring) set(entries []ringEntry, all []note.Verifier) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.entries, k.all = entries, all
}

// add makes the ring know a new key (and forget the superseded pending key, when drop names one), with no read of anything: it cannot fail, so a rotation that is recorded is a
// rotation the ring signs with at not_before.
func (k *Keyring) add(e ringEntry, v note.Verifier, drop string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.addHeld(e, v, drop)
}

// drainBound is how long hold waits for the pairs in flight to finish. It is a real-time bound (a pair is a goroutine
// between two calls that take microseconds; the injected clock does not move while it waits), and it only makes the cutover
// tidy: see hold.
var drainBound = 2 * time.Second // a variable only so a test can shorten it

// hold is the cutover of an emergency rotation. THE RULE: a signature whose KeyHash was taken before the cutover completes
// with that same key (a valid signature of the old key, which stays published and verifiable; the hash and the signature of
// one note never come from different keys), and every KeyHash after the cutover gets the new key. So hold blocks new KeyHash
// (and unpinned Sign) calls, waits for the pairs in flight to finish, at most drainBound (if the bound passes it commits
// anyway, logs it, and each pair still pending signs with its own pinned key), and returns the clock's time as of then. No
// pair starts between that reading and the commit, so a pending key that had not started at the reading cannot have signed.
// The rotation's chain record marks the cutover. Every hold ends with commit or release.
func (k *Keyring) hold() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held = true
	timedOut := false
	timer := time.AfterFunc(drainBound, func() {
		k.mu.Lock()
		timedOut = true
		k.cond.Broadcast()
		k.mu.Unlock()
	})
	defer timer.Stop()
	for len(k.pins) > 0 && !timedOut {
		if k.onDrain != nil {
			k.onDrain()
		}
		k.cond.Wait()
	}
	if len(k.pins) > 0 {
		slog.Warn("ledger: the key cutover did not wait for every signature in progress; each signs with the key it chose", "pending_pairs", len(k.pins), "waited", drainBound.String())
	}
	return k.clock()
}

// release ends a hold without a new key (the rotation was refused).
func (k *Keyring) release() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held = false
	k.cond.Broadcast()
}

// commit installs the new key and ends the hold, in one step: the first KeyHash after it gets the new key.
func (k *Keyring) commit(e ringEntry, v note.Verifier, drop string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.addHeld(e, v, drop)
	k.held = false
	k.cond.Broadcast()
}

// waitHeldLocked blocks while a cutover holds the ring.
func (k *Keyring) waitHeldLocked() {
	for k.held {
		if k.onBlocked != nil {
			k.onBlocked()
		}
		k.cond.Wait()
	}
}

// addHeld is add for a caller that holds k.mu.
func (k *Keyring) addHeld(e ringEntry, v note.Verifier, drop string) {
	entries := make([]ringEntry, 0, len(k.entries)+1)
	for _, o := range k.entries {
		if drop == "" || o.id != drop { // a superseded pending key leaves the signing set (its verifier stays)
			entries = append(entries, o)
		}
	}
	entries = append(entries, e)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].notBefore.Before(entries[j].notBefore) })
	k.entries = entries
	k.all = append(append([]note.Verifier(nil), k.all...), v)
}

// pickLocked is the key in use at now: the newest entry whose not_before has come.
func (k *Keyring) pickLocked(now time.Time) (ringEntry, bool) {
	var cur *ringEntry
	for i := range k.entries {
		if !k.entries[i].notBefore.After(now) {
			cur = &k.entries[i]
		}
	}
	if cur == nil && len(k.entries) > 0 {
		cur = &k.entries[0]
	}
	if cur == nil {
		return ringEntry{}, false
	}
	return *cur, true
}

// Name is the log's name, the signed-note key name.
func (k *Keyring) Name() string { return k.name }

// gid is the calling goroutine's id, read from its stack header ("goroutine 123 [running]:"). It is how a Sign finds the key
// its own goroutine's KeyHash chose: note.Sign makes the two calls in a row on one goroutine.
func gid() uint64 {
	var buf [64]byte
	b := bytes.TrimPrefix(buf[:runtime.Stack(buf[:], false)], []byte("goroutine "))
	n, _ := strconv.ParseUint(string(b[:bytes.IndexByte(b, ' ')]), 10, 64)
	return n
}

// KeyHash is the hash of the key in use now, and it pins that key for the calling goroutine until its next Sign.
// note.Sign calls the two on a signer in a row, on one goroutine, so that the hash and the signature of one note always come
// from the same key however a switch, a Tick or another goroutine's signing falls between them, however long the pause. The
// pin is per goroutine, a copy of the entry untouched by set, so goroutines never wait for or disturb each other, and a
// KeyHash with no Sign after it is only replaced by that goroutine's next KeyHash. A pin is never aged out: only its own
// goroutine's Sign removes it (see maxPins for the cap).
func (k *Keyring) KeyHash() uint32 {
	g := gid()
	k.mu.Lock()
	defer k.mu.Unlock()
	k.waitHeldLocked() // a cutover in progress: the pair starts after it, with the new key
	e, ok := k.pickLocked(k.clock())
	if !ok {
		return 0
	}
	if k.pins == nil {
		k.pins = map[uint64]pin{}
	}
	if _, again := k.pins[g]; !again && len(k.pins) >= maxPins {
		// More goroutines hold an unpaired pin than any signer ever has: they leaked. Drop the oldest (by the order pins were
		// made, never by a clock: a pin in flight is never aged out), and say so.
		oldest, seq := uint64(0), uint64(0)
		for id, p := range k.pins {
			if seq == 0 || p.seq < seq {
				oldest, seq = id, p.seq
			}
		}
		delete(k.pins, oldest)
		slog.Error("ledger: the log key ring holds too many unpaired KeyHash calls; the oldest is dropped", "max", maxPins)
	}
	k.pinSeq++
	k.pins[g] = pin{e: e, seq: k.pinSeq}
	return e.signer.KeyHash()
}

// Sign signs with the key this goroutine's KeyHash pinned (and releases the pin), or, with none pinned, the key in use now.
func (k *Keyring) Sign(msg []byte) ([]byte, error) {
	g := gid()
	k.mu.Lock()
	var e ringEntry
	ok := false
	if p, held := k.pins[g]; held {
		e, ok = p.e, true // a pair that began before a cutover completes with its own key
		delete(k.pins, g)
		k.cond.Broadcast() // a cutover may be waiting for the pairs in flight
	} else {
		k.waitHeldLocked()
		e, ok = k.pickLocked(k.clock())
	}
	k.mu.Unlock()
	if !ok {
		return nil, errors.New("ledger: the log has no key to sign with")
	}
	return e.signer.Sign(msg)
}

// Current is the id of the key in use now ("" when the ring is empty).
func (k *Keyring) Current() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if e, ok := k.pickLocked(k.clock()); ok {
		return e.id
	}
	return ""
}

// Verifiers are every key the log ever signed with: the key in use first, then the others newest first.
func (k *Keyring) Verifiers() []note.Verifier {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]note.Verifier(nil), k.all...)
}

// has is whether the ring already holds the private half of key id.
func (k *Keyring) has(id string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, e := range k.entries {
		if e.id == id {
			return true
		}
	}
	return false
}

// entry is the ring's signer for key id, when it holds it.
func (k *Keyring) entry(id string) (ringEntry, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, e := range k.entries {
		if e.id == id {
			return e, true
		}
	}
	return ringEntry{}, false
}
