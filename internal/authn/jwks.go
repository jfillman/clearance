package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// MinRSABits is the smallest RSA modulus a key set may carry; a smaller key is skipped like any unusable one.
const MinRSABits = 2048

// MaxJWKSBytes caps an issuer's JWKS response.
const MaxJWKSBytes = 1 << 20

// JWKS is an issuer's signing keys, fetched from its JWKS URL and refreshed when a token names a key not seen yet,
// at most once per MinRefresh, so a stream of bad kids can't hammer the issuer (auth.JWKS).
//
// Two optional settings bound how long a key the issuer has since retired stays trusted. With RefreshEvery set, a key set
// older than that is fetched again on the next use, even for a key already cached, and a successful fetch replaces the
// set, so a removed key stops being accepted. Until that fetch ends the cached key is still used, so a lookup never waits
// on the issuer for a key it has. With MaxStale set as well, a set whose last successful fetch is older than that is
// not used at all: the issuer being down for that long refuses its tokens rather than trusting keys it can no longer vouch
// for. A retired key is therefore accepted for at most RefreshEvery plus one fetch while the issuer answers, and for at most
// MaxStale after its last answer when it does not. Zero (the default) keeps a fetched set until an unknown kid asks again.
//
// No lock is held while the issuer is asked: one fetch runs at a time for everyone who needs it, a caller waits for it or for
// its own ctx, and a lookup of a cached key never waits. A fetch that returns no usable key, or fails, leaves the keys
// as they were.
type JWKS struct {
	URL        string
	MinRefresh time.Duration
	// RefreshEvery is how old the key set may be before the next lookup fetches it again (0: only an unknown kid fetches).
	RefreshEvery time.Duration
	// MaxStale is how old the key set may be before it is no longer used at all (0: no limit).
	MaxStale time.Duration
	// Log, when set, gets a warning each time a fetch fails while a key set is in use, at most once per MinRefresh (a fetch
	// cannot start more often), naming the set by Name and how old it is.
	Log  *slog.Logger
	Name string
	// Fetch returns the JWKS document; nil means an HTTP GET with Client.
	Fetch  func(ctx context.Context, url string) ([]byte, error)
	Client *http.Client
	Now    func() time.Time

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetched   bool
	fetchedAt time.Time // when the last fetch was started, successful or not (the MinRefresh clock)
	okAt      time.Time // when the last successful fetch was started (the RefreshEvery and MaxStale clock)
	gen       uint64    // how many key sets have been installed
	expired   bool      // the set is past MaxStale, as last observed (for the one warning per transition)
	inflight  *refresh
}

// refresh is one fetch in progress; err is set before done is closed.
type refresh struct {
	done chan struct{}
	err  error
}

// KeySetAccept is the Accept header of every key set fetch. RFC 7517 registers application/jwk-set+json for a key set, and
// a Kubernetes API server may serve /openid/v1/jwks only as that type (406 to Accept: application/json, as OpenShift
// does); application/json stays for issuers that serve the set as plain JSON.
const KeySetAccept = "application/jwk-set+json, application/json"

// NewJWKS is a JWKS over HTTP with a one-minute minimum refresh and a 10 s fetch deadline.
func NewJWKS(url string) *JWKS {
	return &JWKS{URL: url, MinRefresh: time.Minute, Client: &http.Client{Timeout: 10 * time.Second}}
}

func (j *JWKS) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *JWKS) get(ctx context.Context, url string) ([]byte, error) {
	c := j.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", KeySetAccept)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS fetch: GET %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxJWKSBytes {
		return nil, fmt.Errorf("JWKS fetch: response over %d bytes", MaxJWKSBytes)
	}
	return b, nil
}

// KeyFor is the key now cached for kid, or nil, and the key set's generation: it never fetches. The generation counts the sets
// installed so far, so two reads that see the same one saw the same keys, however many refreshes came between (a set that
// returns to an earlier key is still a new generation). The authentication cache compares the key with the one a cached principal
// was verified with, so a key a refresh removed or replaced ends the principal's cache life, and uses the generation to know
// which key a verification used.
func (j *JWKS) KeyFor(kid string) (crypto.PublicKey, uint64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.keys[kid], j.gen
}

// Key returns the signing key named kid ("" for a token without one). An unknown kid refreshes the set first when the last
// fetch is at least MinRefresh old; a failed fetch counts as a fetch (the Python sets the time first) and leaves the keys as
// they were, and is a refusal like an unknown key. See JWKS for RefreshEvery and MaxStale.
func (j *JWKS) Key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	j.observe()
	j.mu.Lock()
	now := j.now()
	k, have := j.keys[kid]
	var age time.Duration
	if !j.okAt.IsZero() {
		age = now.Sub(j.okAt)
	}
	due := j.RefreshEvery > 0 && !j.okAt.IsZero() && age >= j.RefreshEvery
	tooOld := j.MaxStale > 0 && !j.okAt.IsZero() && age >= j.MaxStale
	mayFetch := !j.fetched || now.Sub(j.fetchedAt) >= j.MinRefresh
	switch {
	case have && !due:
		j.mu.Unlock()
		return k, nil
	case have && !tooOld:
		// A cached key past RefreshEvery is used while the set is fetched again, for everyone after this.
		if j.inflight == nil && mayFetch {
			j.start(ctx, now)
		}
		j.mu.Unlock()
		return k, nil
	}
	// An unknown kid, or a key too old to trust: an answer from a fetch is needed.
	r := j.inflight
	if r == nil && mayFetch {
		r = j.start(ctx, now)
	}
	j.mu.Unlock()
	if r == nil {
		if have {
			return nil, refuse("signing keys unavailable")
		}
		return nil, refuse("unknown signing key")
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		return nil, refuse("signing keys unavailable")
	}
	if r.err != nil {
		return nil, refuse("signing keys unavailable")
	}
	j.mu.Lock()
	k, ok := j.keys[kid]
	j.mu.Unlock()
	if !ok {
		return nil, refuse("unknown signing key")
	}
	return k, nil
}

// start begins a fetch (j.mu held, none in flight). It runs on its own context, cut off after 15 s, so that a caller
// giving up does not fail it for the others.
func (j *JWKS) start(ctx context.Context, now time.Time) *refresh {
	r := &refresh{done: make(chan struct{})}
	j.inflight, j.fetched, j.fetchedAt = r, true, now
	fetch := j.Fetch
	if fetch == nil {
		fetch = j.get
	}
	go func() {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		keys, err := j.fetchKeys(fctx, fetch)
		j.mu.Lock()
		if err == nil {
			j.keys, j.okAt = keys, now
			j.gen++
		}
		inUse, since := len(j.keys) > 0, j.okAt
		j.mu.Unlock()
		if err != nil && inUse && j.Log != nil {
			// Every failed fetch passes here, and fetches are at least MinRefresh apart, so this is the rate limit.
			stale := "no limit"
			if j.MaxStale > 0 {
				stale = j.MaxStale.String()
			}
			msg := "signing key refresh failed: the last good key set is still in use"
			if j.MaxStale > 0 && now.Sub(since) >= j.MaxStale {
				msg = "signing key refresh failed: the key set is past its limit and its issuer's tokens are refused"
			}
			j.Log.Warn(msg, "keys", j.Name, "error", err.Error(),
				"key_set_age", now.Sub(since).Round(time.Second).String(), "max_stale", stale)
		}
		j.observe() // a successful fetch ends an expiry
		// The fetch is in flight until its warning and its expiry change are logged, so a caller that waits for no
		// fetch in flight (a test, a probe) sees both; a lookup meanwhile waits on r.done, which closes just after.
		j.mu.Lock()
		j.inflight = nil
		j.mu.Unlock()
		r.err = err
		close(r.done)
	}()
	return r
}

// observe logs the set's passing MaxStale (a warning: its issuer's tokens are refused until a fetch succeeds) and its
// coming back (an info line), once for each change of state however many lookups see it. Named sets only (Log and Name set).
func (j *JWKS) observe() {
	if j.Log == nil || j.Name == "" {
		return
	}
	j.mu.Lock()
	now := j.now()
	expired := j.MaxStale > 0 && !j.okAt.IsZero() && now.Sub(j.okAt) >= j.MaxStale
	changed := expired != j.expired
	j.expired = expired
	age := now.Sub(j.okAt).Round(time.Second)
	j.mu.Unlock()
	switch {
	case !changed:
	case expired:
		j.Log.Warn("signing key set expired: tokens of this issuer are refused until a fetch succeeds", "keys", j.Name,
			"key_set_age", age.String(), "max_stale", j.MaxStale.String())
	default:
		j.Log.Info("signing key set recovered: tokens of this issuer are accepted again", "keys", j.Name)
	}
}

// Fresh is nil while the key set may be used: it is not older than MaxStale. A set past RefreshEvery is fetched again in the
// background; one past MaxStale is fetched now, waiting for it (or ctx), and is an error if that fetch fails. A set that
// has not been fetched yet is not this method's business (Key fetches it).
func (j *JWKS) Fresh(ctx context.Context) error {
	j.observe()
	j.mu.Lock()
	now := j.now()
	if j.okAt.IsZero() {
		j.mu.Unlock()
		return nil
	}
	age := now.Sub(j.okAt)
	due := j.RefreshEvery > 0 && age >= j.RefreshEvery
	tooOld := j.MaxStale > 0 && age >= j.MaxStale
	mayFetch := now.Sub(j.fetchedAt) >= j.MinRefresh
	if !due {
		j.mu.Unlock()
		return nil
	}
	r := j.inflight
	if r == nil && mayFetch {
		r = j.start(ctx, now)
	}
	j.mu.Unlock()
	if !tooOld {
		return nil
	}
	if r == nil {
		return fmt.Errorf("the signing keys are %s old, past the %s limit, and cannot be fetched yet", age.Round(time.Second), j.MaxStale)
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		return fmt.Errorf("the signing keys are %s old, past the %s limit: %w", age.Round(time.Second), j.MaxStale, ctx.Err())
	}
	if r.err != nil {
		return fmt.Errorf("the signing keys are %s old, past the %s limit, and the fetch failed", age.Round(time.Second), j.MaxStale)
	}
	return nil
}

// Run keeps the key set fresh by itself until ctx ends: it fetches the set again when it is RefreshEvery old, with no lookup
// needed, so the bound on a retired key holds without traffic. After a fetch that failed it asks again once MinRefresh has
// passed. Without RefreshEvery there is nothing to do and it returns at once. It does not fetch a set that was never
// fetched: that is the first lookup's (or the readiness probe's) job.
func (j *JWKS) Run(ctx context.Context) {
	if j.RefreshEvery <= 0 {
		return
	}
	for {
		j.mu.Lock()
		now := j.now()
		wait := 5 * time.Second // never fetched yet: look again soon
		if !j.okAt.IsZero() {
			next := j.okAt.Add(j.RefreshEvery)
			if min := j.fetchedAt.Add(j.MinRefresh); next.Before(min) {
				next = min
			}
			wait = next.Sub(now)
			// Also wake when the set passes MaxStale, so its expiry is logged when it happens, with no request to see it.
			if j.MaxStale > 0 && !j.expired {
				if d := j.okAt.Add(j.MaxStale).Sub(now); d < wait {
					wait = d
				}
			}
		}
		j.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		// Past RefreshEvery this starts the fetch; past MaxStale it waits for it, which a stopped ctx ends. It also observes.
		_ = j.Fresh(ctx)
		j.observe()
	}
}

// fetchKeys fetches and parses the set; a set with no usable key is an error, so it never replaces a working one.
func (j *JWKS) fetchKeys(ctx context.Context, fetch func(context.Context, string) ([]byte, error)) (map[string]crypto.PublicKey, error) {
	raw, err := fetch(ctx, j.URL)
	if err != nil {
		return nil, err
	}
	keys, err := parseJWKS(raw)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("the key set has no usable key")
	}
	return keys, nil
}

// prime installs a key set that was fetched by someone else (the readiness probe) as if Key had fetched it, so the
// keys that established readiness are the keys in use and the refresh clocks count from that fetch.
func (j *JWKS) prime(raw []byte) error {
	keys, err := parseJWKS(raw)
	if err != nil || len(keys) == 0 {
		return fmt.Errorf("the key set has no usable key")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()
	j.keys, j.fetched, j.fetchedAt, j.okAt = keys, true, now, now
	j.gen++
	return nil
}

type jwk struct {
	Kid *string `json:"kid"`
	Kty string  `json:"kty"`
	Use *string `json:"use"`
	N   string  `json:"n"`
	E   string  `json:"e"`
	Crv string  `json:"crv"`
	X   string  `json:"x"`
	Y   string  `json:"y"`
}

// parseJWKS reads {"keys": [...]}: the signing keys (use absent or "sig") by kid. Only RSA and P-256 keys are kept,
// the two key types RS256 and ES256 verify with; a key of another type, or one that does not decode, is skipped
// (PyJWK would fail the whole refresh on a malformed key; a skipped key can never verify a token either way).
func parseJWKS(raw []byte) (map[string]crypto.PublicKey, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := map[string]crypto.PublicKey{}
	for _, r := range doc.Keys {
		var k jwk
		if json.Unmarshal(r, &k) != nil {
			continue
		}
		if k.Use != nil && *k.Use != "sig" {
			continue
		}
		pub, err := k.public()
		if err != nil {
			continue
		}
		kid := ""
		if k.Kid != nil {
			kid = *k.Kid
		}
		out[kid] = pub
	}
	return out, nil
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64(k.N)
		if err != nil || len(n) == 0 {
			return nil, fmt.Errorf("bad n")
		}
		// A modulus that cannot be an RSA key (zero, even) or is too small to trust verifies nothing safely.
		if mod := new(big.Int).SetBytes(n); mod.BitLen() < MinRSABits || mod.Bit(0) == 0 {
			return nil, fmt.Errorf("bad n")
		}
		e, err := b64(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			return nil, fmt.Errorf("bad e")
		}
		ei := new(big.Int).SetBytes(e).Int64()
		if ei < 3 || ei%2 == 0 {
			return nil, fmt.Errorf("bad e")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ei)}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported curve")
		}
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return nil, fmt.Errorf("bad point")
		}
		pt := append(append([]byte{4}, x...), y...)
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
	}
	return nil, fmt.Errorf("unsupported key type")
}
