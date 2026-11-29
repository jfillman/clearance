package ledger

import (
	"errors"
	"sort"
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
	pin     *ringEntry // the key a KeyHash call chose, held for the Sign that follows it
	pinAt   time.Time
}

type ringEntry struct {
	id        string
	notBefore time.Time
	signer    note.Signer
}

var _ note.Signer = (*Keyring)(nil)

// pinFor is how long a KeyHash call's choice is held for the Sign that follows it. note.Sign asks for the hash and then the
// signature of each signer, in a row; a stale pin (a KeyHash with no Sign after it) is taken over after this.
const pinFor = 2 * time.Second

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

// add makes the ring know a new key, with no read of anything: it cannot fail, so a rotation that is recorded is a
// rotation the ring signs with at not_before.
func (k *Keyring) add(e ringEntry, v note.Verifier) {
	k.mu.Lock()
	defer k.mu.Unlock()
	entries := append(append([]ringEntry(nil), k.entries...), e)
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

// KeyHash is the hash of the key in use now, and it pins that key until the Sign that follows. note.Sign calls the two on a
// signer in a row; so that the hash and the signature of one note always come from the same key, however a switch, a Tick or
// another signing falls between them, pairs are serialized: a KeyHash waits while another pair holds the pin, and the
// pinned key is a copy, untouched by set.
func (k *Keyring) KeyHash() uint32 {
	for {
		k.mu.Lock()
		if k.pin == nil || time.Since(k.pinAt) > pinFor {
			e, ok := k.pickLocked(k.clock())
			if !ok {
				k.mu.Unlock()
				return 0
			}
			k.pin, k.pinAt = &e, time.Now()
			k.mu.Unlock()
			return e.signer.KeyHash()
		}
		k.mu.Unlock()
		time.Sleep(50 * time.Microsecond)
	}
}

// Sign signs with the key the preceding KeyHash pinned (and releases the pin), or, with none pinned, the key in use now.
func (k *Keyring) Sign(msg []byte) ([]byte, error) {
	k.mu.Lock()
	var e ringEntry
	ok := false
	if k.pin != nil {
		e, ok = *k.pin, true
		k.pin = nil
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
