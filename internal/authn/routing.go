package authn

import (
	"context"
	"crypto"
	"crypto/sha256"
	"sort"
	"sync"
	"time"
)

// RoutingAuthenticator chooses the verifier by the token's unverified issuer: a listed issuer's verifier, else
// Workload. The choice is not trust: the chosen verifier checks everything, the issuer included, and a token that
// names a listed issuer and fails its verifier never falls through to Workload.
type RoutingAuthenticator struct {
	ByIssuer map[string]Authenticator
	Workload Authenticator // nil: tokens of no listed issuer are refused
}

// Authenticate routes token.
func (r *RoutingAuthenticator) Authenticate(ctx context.Context, token string) (Principal, error) {
	t, err := ParseJWT(token)
	if err != nil {
		return Principal{}, err
	}
	var v Authenticator
	if iss, ok := t.Claims["iss"].(string); ok {
		v = r.ByIssuer[iss]
	}
	if v == nil {
		v = r.Workload
	}
	if v == nil {
		return Principal{}, refuse("no verifier for this token")
	}
	return v.Authenticate(ctx, token)
}

// Start runs what the workload verifier keeps up on its own (its key refresh) until ctx ends; a verifier with nothing to run is
// not started.
func (r *RoutingAuthenticator) Start(ctx context.Context) {
	if s, ok := r.Workload.(Starter); ok {
		s.Start(ctx)
	}
	for _, v := range r.ByIssuer {
		if s, ok := v.(Starter); ok {
			s.Start(ctx)
		}
	}
}

// FreshFor is nil while the verifier of tokens that name issuer (the workload verifier for an issuer none is listed for) may
// still vouch for them: its key set is within its limit. A verifier with no key set to go stale is always fresh.
func (r *RoutingAuthenticator) FreshFor(ctx context.Context, issuer string) error {
	v := r.ByIssuer[issuer]
	if v == nil {
		v = r.Workload
	}
	if f, ok := v.(KeyFreshness); ok {
		return f.KeysFresh(ctx)
	}
	return nil
}

// KeyOf is IssuerFreshness's: the key now cached for kid in the key set of the verifier of issuer.
func (r *RoutingAuthenticator) KeyOf(issuer, kid string) (crypto.PublicKey, uint64, bool) {
	v := r.ByIssuer[issuer]
	if v == nil {
		v = r.Workload
	}
	if h, ok := v.(KeySetHolder); ok && h.KeySet() != nil {
		k, gen := h.KeySet().KeyFor(kid)
		return k, gen, true
	}
	return nil, 0, false
}

// KeySets is the state of every key set a verifier reads: the workload's first, then the others by name.
func (r *RoutingAuthenticator) KeySets() []KeySetStatus {
	var out []KeySetStatus
	add := func(v Authenticator) {
		if h, ok := v.(KeySetHolder); ok && h.KeySet() != nil && h.KeySet().Name != "" {
			out = append(out, h.KeySet().Status())
		}
	}
	add(r.Workload)
	for _, v := range r.ByIssuer {
		add(v)
	}
	return sortedStatuses(out)
}

// Ready asks the workload verifier, when it can say it is not ready (the local issuer's, CLEARANCE_WORKLOAD_AUTH=jwks).
func (r *RoutingAuthenticator) Ready(ctx context.Context) error {
	if rd, ok := r.Workload.(Readier); ok {
		return rd.Ready(ctx)
	}
	return nil
}

// CachingAuthenticator remembers a verified token by its SHA-256 for TTL, never past its own exp. Failures are not
// cached. Bounded: once MaxEntries is reached the quarter of the entries that expire soonest go first.
type CachingAuthenticator struct {
	Inner      Authenticator
	TTL        time.Duration
	MaxEntries int
	Now        func() time.Time

	mu    sync.Mutex
	cache map[[32]byte]cacheEntry
}

type cacheEntry struct {
	p      Principal
	issuer string // the token's iss: whose key set vouches for the entry
	kid    string
	key    crypto.PublicKey // the key the token was verified with; nil: the verifier has no key set
	until  time.Time
}

// NewCachingAuthenticator has the Python defaults: 60 s, 4096 entries.
func NewCachingAuthenticator(inner Authenticator) *CachingAuthenticator {
	return &CachingAuthenticator{Inner: inner, TTL: 60 * time.Second, MaxEntries: 4096}
}

func (c *CachingAuthenticator) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// keyEqual reports whether two public keys are the same key.
func keyEqual(a, b crypto.PublicKey) bool {
	if e, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return e.Equal(b)
	}
	return false
}

// KeySets is Inner's, when it reads key sets.
func (c *CachingAuthenticator) KeySets() []KeySetStatus {
	if k, ok := c.Inner.(KeySetReporter); ok {
		return k.KeySets()
	}
	return nil
}

// Start starts Inner, when it has something to run.
func (c *CachingAuthenticator) Start(ctx context.Context) {
	if s, ok := c.Inner.(Starter); ok {
		s.Start(ctx)
	}
}

// Ready asks Inner, when it can say it is not ready.
func (c *CachingAuthenticator) Ready(ctx context.Context) error {
	if rd, ok := c.Inner.(Readier); ok {
		return rd.Ready(ctx)
	}
	return nil
}

// Authenticate answers from the cache or from Inner.
func (c *CachingAuthenticator) Authenticate(ctx context.Context, token string) (Principal, error) {
	key := sha256.Sum256([]byte(token))
	now := c.now()
	c.mu.Lock()
	if hit, ok := c.cache[key]; ok && hit.until.After(now) {
		c.mu.Unlock()
		// A principal is only as good as the keys that verified it: once its issuer's key set is past its limit, or a refresh
		// removed or replaced the key that verified it, the entry is not served and the token goes to the verifier, which
		// decides again. Another issuer's tokens are not affected.
		served := true
		if f, ok := c.Inner.(IssuerFreshness); ok {
			// FreshFor may wait for a refresh, so the entry's own expiry is checked again after it.
			served = f.FreshFor(ctx, hit.issuer) == nil && hit.until.After(c.now())
			if served && hit.key != nil {
				k, _, _ := f.KeyOf(hit.issuer, hit.kid)
				served = k != nil && keyEqual(k, hit.key)
			}
		}
		if served {
			return hit.p, nil
		}
	} else {
		c.mu.Unlock()
	}
	// The key that verifies the token is the issuer's key for its kid when the verifier looks, which is not known to this layer: so
	// the key set's generation is read before and after verification, and the key is recorded with the entry only when no set was
	// installed in between (a refresh in between could otherwise leave the entry holding a key the token was not verified with).
	t, perr := ParseJWT(token)
	f, guarded := c.Inner.(IssuerFreshness)
	var iss, kid string
	var before crypto.PublicKey
	var genBefore uint64
	var hasSet bool
	if perr == nil {
		iss, _ = t.Claims["iss"].(string)
		kid = t.Kid()
		if guarded {
			before, genBefore, hasSet = f.KeyOf(iss, kid)
		}
	}
	p, err := c.Inner.Authenticate(ctx, token)
	if err != nil {
		return Principal{}, err
	}
	if perr != nil {
		return Principal{}, perr
	}
	until := now.Add(c.TTL)
	if exp, ok := claimInt(t.Claims["exp"]); ok {
		if exp < float64(until.UnixNano())/1e9 {
			until = time.Unix(int64(exp), 0) // a Python exp may be a float; whole seconds suffice here
		}
	}
	max := c.MaxEntries
	if max <= 0 {
		max = 4096
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = map[[32]byte]cacheEntry{}
	}
	if len(c.cache) >= max {
		keys := make([][32]byte, 0, len(c.cache))
		for k := range c.cache {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return c.cache[keys[i]].until.Before(c.cache[keys[j]].until) })
		n := max / 4
		if n == 0 {
			n = 1
		}
		for _, k := range keys[:n] {
			delete(c.cache, k)
		}
	}
	entry := cacheEntry{p: p, issuer: iss, kid: kid, until: until}
	if guarded && hasSet {
		// No key set was installed while the verifier worked (the generation did not move, so no A to B to A either): the key it
		// used is the one read before. Otherwise the next request verifies again.
		_, genAfter, _ := f.KeyOf(iss, kid)
		if before == nil || genAfter != genBefore {
			return p, nil
		}
		entry.key = before
	}
	c.cache[key] = entry
	return p, nil
}
