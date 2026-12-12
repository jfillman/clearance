package authn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/pkg/issuerkeys"
)

// DefaultMaxTokenAge is the longest lifetime (exp - iat) a service-account token may have in jwks mode.
const DefaultMaxTokenAge = time.Hour

// MaxMaxTokenAge is the longest CLEARANCE_WORKLOAD_MAX_TOKEN_AGE may be set to.
const MaxMaxTokenAge = 24 * time.Hour

// The cluster's signing keys are fetched again at least every KeyRefresh (default DefaultKeyRefresh), so a key the cluster has
// retired stops being accepted within that time (plus one fetch) while the API server answers, and within KeyMaxStale (default
// DefaultKeyMaxStale) of its last answer when it does not: after that no token is accepted, and /readyz is 503, until a fetch
// succeeds. While the keys in use are older than KeyRefresh a warning is logged, at most once a minute.
const (
	DefaultKeyRefresh  = 5 * time.Minute
	DefaultKeyMaxStale = time.Hour
)

// ErrWorkloadNotReady: the local issuer has not been checked yet (discovery or its key set failed).
var ErrWorkloadNotReady = errors.New("workload authentication is not ready")

// Readier is an authenticator that can say it is not ready to authenticate: /readyz asks it.
type Readier interface {
	Ready(ctx context.Context) error
}

// LocalWorkloadAuthenticator is an in-cluster caller's projected service-account token, verified locally as a JWT against
// this cluster's own issuer keys, and no authentication API is called (CLEARANCE_WORKLOAD_AUTH=jwks). The keys come from
// the API server's issuer discovery endpoints, which every service account may read by default, fetched with the pod's
// own token and the cluster CA, so no cluster-scoped binding is needed.
//
// The checks are a federated token's: signature (RS256 or ES256), iss equal to Issuer (pinned by configuration, never
// taken from the discovery document), aud, exp, iat and nbf with Leeway, and a sub of system:serviceaccount:<ns>:<name>.
// Because the API server is not asked whether the token's pod still exists, a token with no exp, or one that lives longer
// than MaxTokenAge (exp - iat), is refused: a stolen token of a deleted pod works for at most its remaining lifetime
// plus Leeway (30 s by default), which exp is checked with.
// The principal is "<namespace>/<serviceaccount>", the one WorkloadAuthenticator gives.
type LocalWorkloadAuthenticator struct {
	Issuer      string
	Audience    string
	MaxTokenAge time.Duration
	Leeway      time.Duration
	Now         func() time.Time
	Keys        *JWKS
	// Discover returns the issuer's discovery document (the API server's /.well-known/openid-configuration).
	Discover func(ctx context.Context) ([]byte, error)
	// RetryEvery is the shortest time between two discovery attempts (default 5 s).
	RetryEvery time.Duration

	mu       sync.Mutex
	ok       bool
	lastTry  time.Time                       // when the last check finished
	lastErr  error                           // its result
	inflight chan struct{}                   // closed when the check that is running finishes; nil when none is
	probe    func(ctx context.Context) error // the key set check run with discovery
}

// NewLocalWorkloadAuthenticator verifies tokens of cfg.Issuer (the cluster's service-account issuer, exactly as its tokens
// carry it) for audience, with the keys the in-cluster API server publishes, refreshed as cfg says (zero: the defaults).
func NewLocalWorkloadAuthenticator(audience string, cfg WorkloadConfig) *LocalWorkloadAuthenticator {
	g := &clusterGetter{WorkloadAuthenticator{API: "https://kubernetes.default.svc", TokenFile: SADir + "/token", CAFile: SADir + "/ca.crt", Timeout: 10 * time.Second}}
	a := newLocal(audience, cfg.Issuer, cfg.MaxAge, g)
	if cfg.KeyRefresh > 0 {
		a.Keys.RefreshEvery = cfg.KeyRefresh
	}
	if cfg.KeyMaxStale > 0 {
		a.Keys.MaxStale = cfg.KeyMaxStale
	}
	return a
}

func newLocal(audience, issuer string, maxAge time.Duration, g *clusterGetter) *LocalWorkloadAuthenticator {
	// The key set URL comes from the one issuer-to-JWKS derivation: the API server is a kubeadm-style issuer.
	jwksURL, err := issuerkeys.Issuer{URL: g.API, Type: issuerkeys.TypeKubeadm}.KeySetURL()
	if err != nil {
		panic(err) // a constant: cannot happen
	}
	keys := &JWKS{URL: jwksURL, MinRefresh: time.Minute, RefreshEvery: DefaultKeyRefresh, MaxStale: DefaultKeyMaxStale, Fetch: g.getKeySet,
		Log: slog.Default(), Name: "workload"}
	a := &LocalWorkloadAuthenticator{Issuer: issuer, Audience: audience, MaxTokenAge: maxAge, Leeway: DefaultLeeway, Keys: keys,
		Discover: func(ctx context.Context) ([]byte, error) { return g.get(ctx, issuerkeys.DiscoveryURL(g.API)) }}
	// The key set that proves readiness is the one in use: it goes into Keys, so the first caller does not fetch it again.
	a.probe = func(ctx context.Context) error {
		raw, err := g.getKeySet(ctx, jwksURL)
		if err != nil {
			return err
		}
		return keys.prime(raw)
	}
	return a
}

// ensure is nil once the cluster's discovery document names Issuer and its key set has a usable key. Until then it checks
// again, at most once per RetryEvery, and answers the last error in between. One check runs at a time and no lock is held
// while it talks to the API server: every caller waits for it or for its own ctx, whichever ends first, so a readiness
// probe or a request deadline is honoured. The check itself is not cancelled by a caller giving up (it has its own limit).
func (a *LocalWorkloadAuthenticator) ensure(ctx context.Context) error {
	for {
		a.mu.Lock()
		if a.ok {
			a.mu.Unlock()
			return nil
		}
		if ch := a.inflight; ch != nil {
			a.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return fmt.Errorf("%w: %v", ErrWorkloadNotReady, ctx.Err())
			}
		}
		every := a.RetryEvery
		if every <= 0 {
			every = 5 * time.Second
		}
		if a.lastErr != nil && a.now().Sub(a.lastTry) < every {
			err := a.lastErr
			a.mu.Unlock()
			return err
		}
		ch := make(chan struct{})
		a.inflight = ch
		a.mu.Unlock()
		go func() {
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			err := a.check(cctx)
			a.mu.Lock()
			a.lastTry, a.lastErr, a.ok, a.inflight = a.now(), err, err == nil, nil
			a.mu.Unlock()
			close(ch)
		}()
	}
}

func (a *LocalWorkloadAuthenticator) check(ctx context.Context) error {
	// Each error names the step that failed: the issuer discovery document or the key set.
	raw, err := a.Discover(ctx)
	if err != nil {
		return fmt.Errorf("%w: the cluster's issuer discovery failed: %v", ErrWorkloadNotReady, err)
	}
	d, err := issuerkeys.ParseDiscovery(raw)
	if err != nil {
		return fmt.Errorf("%w: the cluster's issuer discovery failed: %v", ErrWorkloadNotReady, err)
	}
	if d.Issuer != a.Issuer {
		return fmt.Errorf("%w: the cluster's issuer is %q, CLEARANCE_WORKLOAD_ISSUER is %q", ErrWorkloadNotReady, d.Issuer, a.Issuer)
	}
	if a.probe != nil {
		if err := a.probe(ctx); err != nil {
			return fmt.Errorf("%w: the cluster's key set fetch failed: %v", ErrWorkloadNotReady, err)
		}
	}
	return nil
}

// Start refreshes the cluster's signing keys on their own schedule until ctx ends (JWKS.Run), so a retired key is dropped
// within KeyRefresh without a token or a readiness probe to trigger it.
func (a *LocalWorkloadAuthenticator) Start(ctx context.Context) { go a.Keys.Run(ctx) }

// KeySet is the cluster's signing keys.
func (a *LocalWorkloadAuthenticator) KeySet() *JWKS { return a.Keys }

// KeysFresh is Ready: the issuer was checked and the keys may be used.
func (a *LocalWorkloadAuthenticator) KeysFresh(ctx context.Context) error { return a.Ready(ctx) }

// Ready is nil once the issuer has been checked (see ensure) and the signing keys are not older than KeyMaxStale. A probe
// that finds them past KeyRefresh starts the fetch, and one that finds them past KeyMaxStale waits for it, so an authenticator
// that went unready comes back by itself when the API server answers, with no traffic needed.
func (a *LocalWorkloadAuthenticator) Ready(ctx context.Context) error {
	if err := a.ensure(ctx); err != nil {
		return err
	}
	if err := a.Keys.Fresh(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrWorkloadNotReady, err)
	}
	return nil
}

func (a *LocalWorkloadAuthenticator) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Authenticate verifies token. Until the issuer has been checked every token is refused.
func (a *LocalWorkloadAuthenticator) Authenticate(ctx context.Context, token string) (Principal, error) {
	if err := a.ensure(ctx); err != nil {
		return Principal{}, refuse("workload authentication is not ready")
	}
	claims, err := tokenVerifier{a.Issuer, a.Audience, a.Keys, OIDCAlgorithms, a.Leeway, a.Now}.verify(ctx, token, "workload token rejected")
	if err != nil {
		return Principal{}, err
	}
	return a.principal(claims)
}

// principal applies what the claim checks leave: the token's age bound and the service-account subject.
func (a *LocalWorkloadAuthenticator) principal(claims map[string]any) (Principal, error) {
	max := a.MaxTokenAge
	if max <= 0 {
		max = DefaultMaxTokenAge
	}
	exp, ok1 := claimInt(claims["exp"])
	iat, ok2 := claimInt(claims["iat"])
	if !ok1 || !ok2 || exp-iat > max.Seconds() {
		return Principal{}, refuse("workload token lives longer than allowed")
	}
	sub, _ := claims["sub"].(string)
	ns, sa, ok := parseSASubject(sub)
	if !ok {
		return Principal{}, refuse("not a service-account token")
	}
	return Principal{ID: ns + "/" + sa, Kind: KindServiceAccount}, nil
}

// parseSASubject splits system:serviceaccount:<namespace>:<name>: exactly those four parts, the last two not empty.
func parseSASubject(sub string) (ns, sa string, ok bool) {
	if !strings.HasPrefix(sub, SAPrefix) || strings.Count(sub, ":") != 3 {
		return "", "", false
	}
	ns, sa, _ = strings.Cut(sub[len(SAPrefix):], ":")
	return ns, sa, ns != "" && sa != ""
}

// clusterGetter GETs a URL of the in-cluster API server as the pod: its token (re-read on every call, the kubelet
// rotates it) and a client that trusts exactly the cluster CA. Do, when set, replaces the HTTPS client (tests).
type clusterGetter struct{ WorkloadAuthenticator }

// get GETs a JSON document (the issuer discovery document) with Accept: application/json.
func (g *clusterGetter) get(ctx context.Context, url string) ([]byte, error) {
	return g.fetch(ctx, url, "application/json")
}

// getKeySet GETs a key set with KeySetAccept: an API server may serve /openid/v1/jwks only as application/jwk-set+json
// and answer 406 to Accept: application/json (OpenShift does).
func (g *clusterGetter) getKeySet(ctx context.Context, url string) ([]byte, error) {
	return g.fetch(ctx, url, KeySetAccept)
}

func (g *clusterGetter) fetch(ctx context.Context, url, accept string) ([]byte, error) {
	own, err := os.ReadFile(g.TokenFile)
	if err != nil {
		return nil, err
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(own)))
	req.Header.Set("Accept", accept)
	do := g.Do
	if do == nil {
		c, err := g.httpClient()
		if err != nil {
			return nil, err
		}
		do = c.Do
	}
	resp, err := do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxJWKSBytes {
		return nil, fmt.Errorf("response over %d bytes", MaxJWKSBytes)
	}
	return b, nil
}
