package ledger

import (
	"testing"
	"time"

	f_note "github.com/transparency-dev/formats/note"
)

// Pins are bounded: past maxPins unpaired KeyHash calls from distinct goroutines the oldest is dropped, and the ring still
// works.
func TestPinsAreCapped(t *testing.T) {
	skey, _, _, err := GenerateKey("pin-test-log")
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := f_note.NewEd25519SignerVerifier(skey)
	if err != nil {
		t.Fatal(err)
	}
	k := newKeyring("pin-test-log", func() time.Time { return time.Unix(0, 0) })
	k.set([]ringEntry{{id: "k1", notBefore: time.Unix(0, 0), signer: s}}, nil)
	for i := 0; i < maxPins+50; i++ {
		done := make(chan struct{})
		go func() { defer close(done); _ = k.KeyHash() }()
		<-done
	}
	k.mu.Lock()
	n := len(k.pins)
	k.mu.Unlock()
	if n > maxPins {
		t.Fatalf("%d pins held, the cap is %d", n, maxPins)
	}
	if _, err := k.Sign([]byte("x\n")); err != nil {
		t.Fatal(err)
	}
}
