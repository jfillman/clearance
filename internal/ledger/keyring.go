package ledger

import (
	"bytes"
	"errors"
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
}

type pin struct {
	e  ringEntry
	at time.Time
}

type ringEntry struct {
	id        string
	notBefore time.Time
	signer    note.Signer
}

var _ note.Signer = (*Keyring)(nil)

// pinFor is how long a pin of a goroutine that never signed is kept before it is dropped (it only bounds memory: no other
// goroutine ever waits on or uses it).
const pinFor = time.Minute

func newKeyring(name string, clock func() time.Time) *Keyring {
	if clock == nil {
		clock = time.Now
	}
	return &Keyring{name: name, clock: clock}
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
// KeyHash with no Sign after it is only replaced by that goroutine's next KeyHash (stale pins of goroutines that never
// came back are dropped after pinFor).
func (k *Keyring) KeyHash() uint32 {
	g := gid()
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.pickLocked(k.clock())
	if !ok {
		return 0
	}
	if k.pins == nil {
		k.pins = map[uint64]pin{}
	}
	now := time.Now()
	for id, p := range k.pins {
		if now.Sub(p.at) > pinFor {
			delete(k.pins, id)
		}
	}
	k.pins[g] = pin{e: e, at: now}
	return e.signer.KeyHash()
}

// Sign signs with the key this goroutine's KeyHash pinned (and releases the pin), or, with none pinned, the key in use now.
func (k *Keyring) Sign(msg []byte) ([]byte, error) {
	g := gid()
	k.mu.Lock()
	var e ringEntry
	ok := false
	if p, held := k.pins[g]; held {
		e, ok = p.e, true
		delete(k.pins, g)
	} else {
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
