package ledger

import (
	"errors"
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
	pinned  *ringEntry
	pinnedT time.Time
}

type ringEntry struct {
	id        string
	notBefore time.Time
	signer    note.Signer
}

var _ note.Signer = (*Keyring)(nil)

// pinFor is how long the hash a KeyHash call returned holds the choice for the Sign that follows it (note.Sign asks for
// the two in a row), so a switch that falls between the two calls cannot pair one key's hash with the other's signature.
const pinFor = 2 * time.Second

func newKeyring(name string, clock func() time.Time) *Keyring {
	if clock == nil {
		clock = time.Now
	}
	return &Keyring{name: name, clock: clock}
}

// set replaces the keys the ring signs with and verifies: entries are those with a private half (oldest first), all the
// verifiers (every key the log has, in the order Verifiers returns them).
func (k *Keyring) set(entries []ringEntry, all []note.Verifier) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.entries, k.all = entries, all
	k.pinned = nil
}

// pickLocked is the key in use at now: the newest entry whose not_before has come.
func (k *Keyring) pickLocked(now time.Time) *ringEntry {
	var cur *ringEntry
	for i := range k.entries {
		if !k.entries[i].notBefore.After(now) {
			cur = &k.entries[i]
		}
	}
	if cur == nil && len(k.entries) > 0 {
		cur = &k.entries[0]
	}
	return cur
}

// Name is the log's name, the signed-note key name.
func (k *Keyring) Name() string { return k.name }

// KeyHash is the hash of the key in use now.
func (k *Keyring) KeyHash() uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.pickLocked(k.clock())
	if e == nil {
		return 0
	}
	k.pinned, k.pinnedT = e, time.Now()
	return e.signer.KeyHash()
}

// Sign signs with the key whose hash the preceding KeyHash returned, or, called alone, with the key in use now.
func (k *Keyring) Sign(msg []byte) ([]byte, error) {
	k.mu.Lock()
	e := k.pinned
	if e == nil || time.Since(k.pinnedT) > pinFor {
		e = k.pickLocked(k.clock())
	}
	k.pinned = nil
	k.mu.Unlock()
	if e == nil {
		return nil, errors.New("ledger: the log has no key to sign with")
	}
	return e.signer.Sign(msg)
}

// Current is the id of the key in use now ("" when the ring is empty).
func (k *Keyring) Current() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if e := k.pickLocked(k.clock()); e != nil {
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
