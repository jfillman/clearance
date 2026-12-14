package ledger

import "time"

// Test hooks into the keyring's cutover (hold), for the external tests.

// SetCutoverHooks sets callbacks run, with the ring's lock held (they must not block), when a goroutine starts waiting at a
// cutover and when a cutover starts waiting for the signatures in flight.
func (k *Keyring) SetCutoverHooks(blocked, draining func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.onBlocked, k.onDrain = blocked, draining
}

// SetDrainBound shortens the real-time bound a cutover waits for signatures in flight; it returns the old one.
func SetDrainBound(d time.Duration) time.Duration {
	old := drainBound
	drainBound = d
	return old
}

// SetMarkPace sets how many records one marking call covers and how many calls one Step makes; it returns a func that
// restores both.
func SetMarkPace(batch, budget int) (restore func()) {
	ob, obu := markBatch, markBudget
	markBatch, markBudget = batch, budget
	return func() { markBatch, markBudget = ob, obu }
}
