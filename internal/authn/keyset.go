package authn

import (
	"context"
	"crypto"
	"fmt"
	"log/slog"
	"sort"
	"time"
)

// Every key set a verifier reads (the cluster's own workload keys, the people's OIDC issuer, GitHub Actions, another cluster)
// is kept the same way: fetched again every RefreshEvery by a timer, trusted at most MaxStale after the last successful
// fetch, and refused after that for the tokens of that issuer only. KeyPolicy is the two settings, and each set has its own.

// KeyPolicy is how long a key set is kept: RefreshEvery between fetches, MaxStale of trust after the last good one.
type KeyPolicy struct {
	RefreshEvery time.Duration
	MaxStale     time.Duration
}

// DefaultKeyPolicy is 5 minutes and 1 hour.
var DefaultKeyPolicy = KeyPolicy{RefreshEvery: DefaultKeyRefresh, MaxStale: DefaultKeyMaxStale}

// parseKeyPolicy reads PREFIX_KEY_REFRESH and PREFIX_KEY_MAX_STALE (prefix is the variables' common start): empty is the
// default; a Go duration from MinKeyRefresh to MaxKeyRefresh, and from MinKeyRefresh to MaxKeyStale, and the stale limit not
// shorter than the refresh.
func parseKeyPolicy(prefix, refresh, stale string) (KeyPolicy, error) {
	return parseKeyPolicyNamed(prefix+"_KEY_REFRESH", prefix+"_KEY_MAX_STALE", refresh, stale)
}

// parseKeyPolicyNamed is parseKeyPolicy for settings called refreshName and staleName in messages.
func parseKeyPolicyNamed(refreshName, staleName, refresh, stale string) (KeyPolicy, error) {
	p := DefaultKeyPolicy
	span := func(name, v string, min, max time.Duration, into *time.Duration) error {
		if v == "" {
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < min || d > max {
			return fmt.Errorf("%s %q is not a Go duration from %s to %s", name, v, min, max)
		}
		*into = d
		return nil
	}
	if err := span(refreshName, refresh, MinKeyRefresh, MaxKeyRefresh, &p.RefreshEvery); err != nil {
		return KeyPolicy{}, err
	}
	if err := span(staleName, stale, MinKeyRefresh, MaxKeyStale, &p.MaxStale); err != nil {
		return KeyPolicy{}, err
	}
	if p.MaxStale < p.RefreshEvery {
		return KeyPolicy{}, fmt.Errorf("%s %s is shorter than %s %s: the keys would expire before they are fetched again",
			staleName, p.MaxStale, refreshName, p.RefreshEvery)
	}
	return p, nil
}

// newKeySet is a JWKS over HTTP kept by policy and named for its warnings and /readyz.
func newKeySet(url, name string, p KeyPolicy) *JWKS {
	j := NewJWKS(url)
	j.RefreshEvery, j.MaxStale, j.Log, j.Name = p.RefreshEvery, p.MaxStale, slog.Default(), name
	return j
}

// The states of a key set in /readyz.
const (
	KeySetUnfetched = "unfetched" // not fetched yet: the first token (or probe) does
	KeySetOK        = "ok"        // younger than its refresh interval, or kept without a policy
	KeySetStale     = "stale"     // past its refresh interval and still trusted: a fetch is due or failing
	KeySetExpired   = "expired"   // past MaxStale: the tokens of this issuer are refused until a fetch succeeds
)

// KeySetStatus is one key set's state, for /readyz. It names the set (workload, people-oidc, github-actions,
// foreign-<cluster>), never its URL.
type KeySetStatus struct {
	Name            string `json:"name"`
	State           string `json:"state"`
	AgeSeconds      int64  `json:"age_seconds"`
	RefreshSeconds  int64  `json:"refresh_seconds,omitempty"`
	MaxStaleSeconds int64  `json:"max_stale_seconds,omitempty"`
}

// Status is the set's state now.
func (j *JWKS) Status() KeySetStatus {
	j.observe()
	j.mu.Lock()
	defer j.mu.Unlock()
	st := KeySetStatus{Name: j.Name, State: KeySetUnfetched, RefreshSeconds: int64(j.RefreshEvery / time.Second), MaxStaleSeconds: int64(j.MaxStale / time.Second)}
	if j.okAt.IsZero() {
		return st
	}
	age := j.now().Sub(j.okAt)
	st.AgeSeconds = int64(age / time.Second)
	switch {
	case j.MaxStale > 0 && age >= j.MaxStale:
		st.State = KeySetExpired
	case j.RefreshEvery > 0 && age >= j.RefreshEvery:
		st.State = KeySetStale
	default:
		st.State = KeySetOK
	}
	return st
}

// KeySetHolder is a verifier that reads a key set.
type KeySetHolder interface {
	KeySet() *JWKS
}

// KeyFreshness is a verifier whose tokens must not be accepted past its key set's limit: KeysFresh is nil while they may be.
// A cached principal consults it, so the cache has no exception to the fail-closed rule.
type KeyFreshness interface {
	KeysFresh(ctx context.Context) error
}

// IssuerFreshness answers KeyFreshness for the verifier of a token's issuer (the authentication cache asks it).
type IssuerFreshness interface {
	FreshFor(ctx context.Context, issuer string) error
	// KeyOf is the key now cached for kid in the key set of the verifier of issuer, with the key set's generation: hasSet is false
	// for a verifier with no key set (nothing can go stale), and key is nil when the set has no such key. It never fetches.
	KeyOf(issuer, kid string) (key crypto.PublicKey, gen uint64, hasSet bool)
}

// KeySetReporter lists the state of every key set an authenticator reads, for /readyz.
type KeySetReporter interface {
	KeySets() []KeySetStatus
}

func sortedStatuses(in []KeySetStatus) []KeySetStatus {
	sort.SliceStable(in, func(i, j int) bool {
		if (in[i].Name == "workload") != (in[j].Name == "workload") {
			return in[i].Name == "workload"
		}
		return in[i].Name < in[j].Name
	})
	return in
}
