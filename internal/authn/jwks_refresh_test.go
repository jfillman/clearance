package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// refreshFixture is a JWKS over a document the test changes, at a clock the test moves, counting fetches.
type refreshFixture struct {
	*JWKS
	mu    sync.Mutex
	doc   []byte
	err   error
	gate  chan struct{} // when set, a fetch waits for it to be closed
	n     atomic.Int32
	clock atomic.Int64 // unix seconds
}

func newRefreshFixture(t *testing.T, doc []byte) *refreshFixture {
	t.Helper()
	f := &refreshFixture{doc: doc}
	f.clock.Store(1_800_000_000)
	f.JWKS = &JWKS{URL: "https://k.example/jwks", MinRefresh: time.Minute, RefreshEvery: 5 * time.Minute, MaxStale: time.Hour,
		Now: func() time.Time { return time.Unix(f.clock.Load(), 0) },
		Fetch: func(ctx context.Context, _ string) ([]byte, error) {
			f.n.Add(1)
			f.mu.Lock()
			gate, doc, err := f.gate, f.doc, f.err
			f.mu.Unlock()
			if gate != nil {
				select {
				case <-gate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return doc, err
		}}
	return f
}

func (f *refreshFixture) set(doc []byte, err error) {
	f.mu.Lock()
	f.doc, f.err = doc, err
	f.mu.Unlock()
}
func (f *refreshFixture) advance(d time.Duration) { f.clock.Add(int64(d / time.Second)) }

// idle waits for the fetch in flight, if any, to finish.
func (f *refreshFixture) idle(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		f.JWKS.mu.Lock()
		busy := f.inflight != nil
		f.JWKS.mu.Unlock()
		if !busy {
			return
		}
	}
	t.Fatal("a fetch never finished")
}

func twoKeys(t *testing.T) (a, b map[string]any, only func(...map[string]any) []byte) {
	k, other := keys(t)
	return jwkOf(&k.PublicKey, "A"), jwkOf(&other.PublicKey, "B"), jwksDoc
}

// A refresh that returns no usable key leaves the working keys alone, and a valid rotated set still replaces them.
func TestAnEmptyRefreshKeepsTheWorkingKeys(t *testing.T) {
	a, b, doc := twoKeys(t)
	f := newRefreshFixture(t, doc(a))
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	f.set([]byte(`{"keys":[]}`), nil)
	f.advance(2 * time.Minute)
	_, err := f.Key(bg, "nope") // an unknown kid asks again, and is told there is no key set worth having
	mustRefuse(t, err, "unavailable")
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatalf("the working key was wiped by an empty set: %v", err)
	}
	// an unusable-only set is no better
	f.set(jwksDoc(map[string]any{"kty": "OKP", "kid": "o", "crv": "Ed25519", "x": "AA"}), nil)
	f.advance(2 * time.Minute)
	_, _ = f.Key(bg, "nope")
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatalf("a set of unusable keys replaced the working one: %v", err)
	}
	// a valid rotated set is installed
	f.set(doc(b), nil)
	f.advance(2 * time.Minute)
	if _, err := f.Key(bg, "B"); err != nil {
		t.Fatalf("a valid rotated set is not installed: %v", err)
	}
	if _, err := f.Key(bg, "A"); err == nil {
		t.Fatal("the rotated-out key is still accepted")
	}
}

// The first fetch returning nothing usable is an unavailable key set, and a later good one is used.
func TestAnEmptyFirstFetchIsRefusedAndRetried(t *testing.T) {
	a, _, doc := twoKeys(t)
	f := newRefreshFixture(t, []byte(`{"keys":[]}`))
	_, err := f.Key(bg, "A")
	mustRefuse(t, err, "unavailable")
	f.set(doc(a), nil)
	f.advance(2 * time.Minute)
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
}

// A new kid's fetch does not hold the cache: a cached key is served at once, and waiters honour their context.
func TestAFetchHoldsNoLockAndWaitersHonourTheirContext(t *testing.T) {
	a, b, doc := twoKeys(t)
	f := newRefreshFixture(t, doc(a))
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	f.set(doc(a, b), nil)
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	f.mu.Lock()
	f.gate = gate
	f.mu.Unlock()
	f.advance(2 * time.Minute)
	// two callers for the new kid, each with a short deadline: both give up on time, neither starts a second fetch
	for i := 0; i < 2; i++ {
		var err error
		within(t, 10*time.Second, "Key for a new kid with a 50ms context", func() {
			ctx, cancel := context.WithTimeout(bg, 50*time.Millisecond)
			defer cancel()
			_, err = f.Key(ctx, "B")
		})
		mustRefuse(t, err, "unavailable")
	}
	// while that fetch runs, a cached key is served without waiting
	within(t, 10*time.Second, "Key for a cached kid during a fetch", func() {
		if _, err := f.Key(bg, "A"); err != nil {
			t.Error(err)
		}
	})
	if n := f.n.Load(); n != 2 {
		t.Fatalf("%d fetches, want the first and one shared refresh", n)
	}
	release()
	f.idle(t)
	if _, err := f.Key(bg, "B"); err != nil {
		t.Fatalf("the shared fetch's keys are not installed: %v", err)
	}
}

// Many callers needing the same new key share one fetch.
func TestConcurrentLookupsOfANewKidShareOneFetch(t *testing.T) {
	a, b, doc := twoKeys(t)
	f := newRefreshFixture(t, doc(a, b))
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.Key(bg, "B"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := f.n.Load(); n != 1 {
		t.Fatalf("%d fetches for 30 concurrent callers", n)
	}
}

// A key the issuer has retired stops being accepted within RefreshEvery plus one fetch, though its kid is cached and
// the signing key in use never changes.
func TestARetiredKeyIsDroppedWithinTheRefreshBound(t *testing.T) {
	a, b, doc := twoKeys(t)
	f := newRefreshFixture(t, doc(a, b))
	for _, kid := range []string{"A", "B"} {
		if _, err := f.Key(bg, kid); err != nil {
			t.Fatal(err)
		}
	}
	f.set(doc(b), nil) // the cluster removes A and keeps signing with B
	f.advance(4 * time.Minute)
	for _, kid := range []string{"A", "B"} {
		if _, err := f.Key(bg, kid); err != nil {
			t.Fatalf("%s refused before the refresh bound: %v", kid, err)
		}
	}
	if n := f.n.Load(); n != 1 {
		t.Fatalf("%d fetches before the bound", n)
	}
	f.advance(2 * time.Minute) // 6 minutes after the fetch: past RefreshEvery
	if _, err := f.Key(bg, "B"); err != nil {
		t.Fatalf("the key in use is refused while the refresh runs: %v", err)
	}
	f.idle(t)
	if f.n.Load() != 2 {
		t.Fatalf("%d fetches, want the refresh", f.n.Load())
	}
	if _, err := f.Key(bg, "A"); err == nil {
		t.Fatal("a retired key is still accepted after the refresh")
	}
	if _, err := f.Key(bg, "B"); err != nil {
		t.Fatal(err)
	}
}

// A failing refresh keeps the cached keys until MaxStale, then nothing is accepted until the issuer answers again.
func TestStaleKeysAreUsedOnlyUntilMaxStale(t *testing.T) {
	a, _, doc := twoKeys(t)
	f := newRefreshFixture(t, doc(a))
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	f.set(nil, errors.New("api server unreachable"))
	f.advance(10 * time.Minute)
	if _, err := f.Key(bg, "A"); err != nil { // served from cache while the refresh fails in the background
		t.Fatal(err)
	}
	f.idle(t)
	f.advance(30 * time.Minute) // 40 minutes since the last answer: still inside MaxStale
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatalf("refused inside MaxStale: %v", err)
	}
	f.idle(t)
	f.advance(30 * time.Minute) // 70 minutes: past MaxStale, and the refresh it needs fails
	_, err := f.Key(bg, "A")
	mustRefuse(t, err, "unavailable")
	f.set(doc(a), nil)
	f.advance(2 * time.Minute)
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatalf("not accepted again once the issuer answers: %v", err)
	}
}

// Without RefreshEvery and MaxStale (every other verifier) a cached key is never fetched again unless an unknown kid asks.
func TestZeroSettingsKeepTheOldBehaviour(t *testing.T) {
	a, _, doc := twoKeys(t)
	f := newRefreshFixture(t, doc(a))
	f.RefreshEvery, f.MaxStale = 0, 0
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	f.advance(1000 * time.Hour)
	if _, err := f.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	if f.n.Load() != 1 {
		t.Fatalf("%d fetches", f.n.Load())
	}
}

func TestTheLocalIssuerKeysRefreshOnABound(t *testing.T) {
	f := newLocalFixture(t)
	if f.Keys.RefreshEvery != DefaultKeyRefresh || f.Keys.MaxStale != DefaultKeyMaxStale || DefaultKeyRefresh >= DefaultKeyMaxStale {
		t.Fatalf("refresh %v, stale %v", f.Keys.RefreshEvery, f.Keys.MaxStale)
	}
}

// A set of keys that cannot verify anything is an unusable set: it never replaces the working keys or advances their clock.
func TestInvalidKeysAreNotAUsableSet(t *testing.T) {
	a, b, doc := twoKeys(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offCurve := jwkOf(&ec.PublicKey, "off")
	offCurve["y"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) // (x, 0) is not on P-256 for this x
	k, _ := keys(t)
	evenN := jwkOf(&k.PublicKey, "even")
	evenN["n"] = base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(k.N, 1).Bytes()) // 2n: even, and 2049 bits
	for name, bad := range map[string]map[string]any{
		"zero modulus":     {"kty": "RSA", "kid": "z", "n": "AA", "e": "Aw"},
		"tiny modulus":     {"kty": "RSA", "kid": "t", "n": "AQAB", "e": "AQAB"},
		"1024-bit modulus": jwkOf(&small.PublicKey, "s"),
		"even modulus":     evenN,
		"exponent 1":       {"kty": "RSA", "kid": "e1", "n": jwkOf(&k.PublicKey, "x")["n"], "e": "AQ"},
		"even exponent":    {"kty": "RSA", "kid": "e2", "n": jwkOf(&k.PublicKey, "x")["n"], "e": "Ag"},
		"point off curve":  offCurve,
	} {
		t.Run(name, func(t *testing.T) {
			f := newRefreshFixture(t, doc(a))
			if _, err := f.Key(bg, "A"); err != nil {
				t.Fatal(err)
			}
			okAt := f.okAt
			f.set(doc(bad), nil)
			f.advance(2 * time.Minute)
			_, err := f.Key(bg, bad["kid"].(string))
			mustRefuse(t, err, "unavailable")
			if _, err := f.Key(bg, "A"); err != nil {
				t.Fatalf("the working key was replaced by an invalid-only set: %v", err)
			}
			if !f.okAt.Equal(okAt) {
				t.Fatal("an invalid-only set advanced the freshness clock")
			}
			// a mixed set with a valid key succeeds, and only the valid key is kept
			f.set(doc(bad, b), nil)
			f.advance(2 * time.Minute)
			if _, err := f.Key(bg, "B"); err != nil {
				t.Fatalf("a mixed set is refused: %v", err)
			}
			if _, err := f.Key(bg, bad["kid"].(string)); err == nil {
				t.Fatal("the invalid key is usable")
			}
		})
	}
	// and the first fetch of only invalid keys is no set at all
	f := newRefreshFixture(t, doc(map[string]any{"kty": "RSA", "kid": "z", "n": "AA", "e": "Aw"}))
	_, err = f.Key(bg, "z")
	mustRefuse(t, err, "unavailable")
}

// Run refreshes the keys on a timer, with no lookup, and stops with its context.
func TestRunRefreshesWithoutLookupsAndStops(t *testing.T) {
	a, b, doc := twoKeys(t)
	var n atomic.Int32
	var mu sync.Mutex
	cur := doc(a)
	j := &JWKS{URL: "x", MinRefresh: 10 * time.Millisecond, RefreshEvery: 60 * time.Millisecond, MaxStale: time.Hour,
		Fetch: func(context.Context, string) ([]byte, error) { n.Add(1); mu.Lock(); defer mu.Unlock(); return cur, nil }}
	if _, err := j.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { j.Run(ctx); close(done) }()
	mu.Lock()
	cur = doc(b) // the issuer retires A
	mu.Unlock()
	deadline := time.Now().Add(30 * time.Second)
	for n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n.Load() < 3 {
		t.Fatalf("%d fetches with no lookups", n.Load())
	}
	// no lookup was made, yet the retired key is already gone from the set
	j.mu.Lock()
	_, stillThere := j.keys["A"]
	j.mu.Unlock()
	if stillThere {
		t.Fatal("the retired key is still cached after timer-driven refreshes")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
	after := n.Load()
	time.Sleep(150 * time.Millisecond)
	if n.Load() > after+1 { // at most one fetch that was already in flight
		t.Fatalf("fetches went on after the context ended: %d -> %d", after, n.Load())
	}
	// without RefreshEvery there is nothing to run
	idle := &JWKS{URL: "x"}
	within(t, time.Second, "Run without RefreshEvery", func() { idle.Run(bg) })
}

// A failing fetch is retried no sooner than MinRefresh by the timer. MinRefresh is measured from the start of the last attempt (the
// fetchedAt the code keeps), so the test records the attempt start the code used, not when the fetch callback ran: a delayed
// fetch goroutine would otherwise make two attempts look closer, or further apart, than they were. The gaps are measured, not
// counted in a fixed window, so a loaded machine only makes the run longer.
func TestRunRetriesAtMinRefreshAtMost(t *testing.T) {
	a, _, doc := twoKeys(t)
	var mu sync.Mutex
	var starts []time.Time
	var fail atomic.Bool
	j := &JWKS{URL: "x", MinRefresh: 80 * time.Millisecond, RefreshEvery: 20 * time.Millisecond, MaxStale: time.Hour}
	j.Fetch = func(context.Context, string) ([]byte, error) {
		if fail.Load() {
			// an attempt in flight is the only writer of fetchedAt, so this is the start the code used for this attempt
			j.mu.Lock()
			start := j.fetchedAt
			j.mu.Unlock()
			mu.Lock()
			starts = append(starts, start)
			mu.Unlock()
			return nil, errors.New("down")
		}
		return doc(a), nil
	}
	if _, err := j.Key(bg, "A"); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	go j.Run(ctx)
	enough := func() bool { mu.Lock(); defer mu.Unlock(); return len(starts) >= 4 }
	for deadline := time.Now().Add(30 * time.Second); !enough() && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
	}
	mu.Lock()
	defer mu.Unlock()
	if len(starts) < 4 {
		t.Fatalf("%d failing attempts", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < j.MinRefresh {
			t.Fatalf("attempts %d and %d started %v apart, under MinRefresh %v", i, i+1, gap, j.MinRefresh)
		}
	}
}
