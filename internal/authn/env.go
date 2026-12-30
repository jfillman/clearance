package authn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/tlsutil"
	"github.com/jfillman/clearance/pkg/issuerkeys"
)

// EnvVars are the variables FromEnv reads (autopilot serve.py's config_from_env and build_auth). An empty value is
// an unset one.
//
//	CLEARANCE_AUDIENCE              TokenReview audience for this cluster's workloads, and the audience of the
//	                                foreign cluster's tokens (default "clearance")
//	CLEARANCE_OIDC_ISSUER           people's OIDC issuer (trailing "/" dropped); with CLEARANCE_OIDC_AUDIENCE
//	CLEARANCE_OIDC_AUDIENCE         their ID tokens' audience; set together with the issuer or not at all
//	CLEARANCE_OIDC_JWKS_URL         default <issuer>/keys
//	CLEARANCE_OIDC_CA_FILE          a PEM file with the CA of the people's issuer, trusted besides the system roots for that
//	                                issuer's keys only; read at the start
//	CLEARANCE_OIDC_KEY_REFRESH, CLEARANCE_OIDC_KEY_MAX_STALE   how the people's issuer's key set is kept: fetched again every
//	                                refresh (1m to 1h, default 5m), refused for that issuer's tokens past the stale limit after
//	                                its last good fetch (refresh to 24h, default 1h); only with an issuer
//	CLEARANCE_OIDC_USER_CLAIM       default email
//	CLEARANCE_OIDC_ALLOWED_USERS    comma-separated globs on the claim; required with an issuer
//	CLEARANCE_FOREIGN_ISSUER                    another cluster's service-account issuer (trailing "/" dropped)
//	CLEARANCE_FOREIGN_CLUSTER                   that cluster's name; required with CLEARANCE_FOREIGN_ISSUER
//	CLEARANCE_FOREIGN_SERVICE_ACCOUNTS          comma-separated <namespace>/<sa> globs; required with CLEARANCE_FOREIGN_ISSUER
//	CLEARANCE_FOREIGN_JWKS_URL                  default <issuer>/jwks.json
//	CLEARANCE_FOREIGN_KEY_REFRESH, CLEARANCE_FOREIGN_KEY_MAX_STALE   the same, for that cluster's key set (only with CLEARANCE_FOREIGN_ISSUER);
//	                                an entry of CLEARANCE_FOREIGN_CLUSTERS says it with "keyRefresh" and "keyMaxStale"
//	CLEARANCE_FOREIGN_CLUSTERS                  several other clusters, as a JSON list (the CLEARANCE_PROVIDERS form):
//	                                [{"cluster":"c","issuer":"https://...","serviceAccounts":["ns/sa"],"jwksURL":"optional"}];
//	                                each needs cluster, an https issuer and serviceAccounts; no two share an issuer or a
//	                                cluster name, and none repeats the CLEARANCE_FOREIGN_ISSUER one. The single form above stays.
//	CLEARANCE_WORKLOAD_AUTH         tokenreview (default: the API server reviews each token; the service accounts need the
//	                                system:auth-delegator ClusterRole) or jwks (tokens verified locally against this cluster's
//	                                issuer keys; no cluster-scoped binding; docs/core.md, Workload authentication)
//	CLEARANCE_WORKLOAD_ISSUER       jwks only, required: this cluster's service-account issuer, exactly as its tokens carry it (https)
//	CLEARANCE_WORKLOAD_MAX_TOKEN_AGE  jwks only: the longest exp - iat a token may have (Go duration, up to 24h; default 1h)
//	CLEARANCE_WORKLOAD_KEY_REFRESH  jwks only: how often the cluster's signing keys are fetched again (Go duration, 1m to 1h; default 5m)
//	CLEARANCE_WORKLOAD_KEY_MAX_STALE  jwks only: how long after the last successful fetch the keys are still trusted, after which no
//	                                workload token is accepted until a fetch succeeds (Go duration, from the refresh up to 24h; default 1h)
//	CLEARANCE_GITHUB_OIDC_AUDIENCE  GitHub Actions tokens' audience; GitHub Actions callers are off when unset
//	CLEARANCE_GITHUB_OIDC_KEY_REFRESH, CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE   the same, for GitHub's key set (only with the audience)
//	CLEARANCE_GITHUB_OIDC_ALLOWED   comma-separated globs on the sub by name (default "repo:*")
//	CLEARANCE_CI_ISSUERS            other CI systems whose OIDC tokens are trusted (GitLab CI first), as a JSON list (the CIIssuer
//	                                type): [{"name":"gitlab","issuer":"https://...","audience":"clearance","allowed":["repo:host/acme/*"]}];
//	                                GitHub Actions is the built-in entry and keeps the CLEARANCE_GITHUB_OIDC_* settings above
var EnvVars = []string{
	"CLEARANCE_AUDIENCE",
	"CLEARANCE_OIDC_ISSUER", "CLEARANCE_OIDC_AUDIENCE", "CLEARANCE_OIDC_JWKS_URL", "CLEARANCE_OIDC_USER_CLAIM",
	"CLEARANCE_OIDC_ALLOWED_USERS", "CLEARANCE_OIDC_CA_FILE",
	"CLEARANCE_FOREIGN_ISSUER", "CLEARANCE_FOREIGN_CLUSTER", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", "CLEARANCE_FOREIGN_JWKS_URL",
	"CLEARANCE_FOREIGN_CLUSTERS",
	"CLEARANCE_WORKLOAD_AUTH", "CLEARANCE_WORKLOAD_ISSUER", "CLEARANCE_WORKLOAD_MAX_TOKEN_AGE",
	"CLEARANCE_WORKLOAD_KEY_REFRESH", "CLEARANCE_WORKLOAD_KEY_MAX_STALE",
	"CLEARANCE_OIDC_KEY_REFRESH", "CLEARANCE_OIDC_KEY_MAX_STALE", "CLEARANCE_FOREIGN_KEY_REFRESH", "CLEARANCE_FOREIGN_KEY_MAX_STALE",
	"CLEARANCE_GITHUB_OIDC_KEY_REFRESH", "CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE",
	"CLEARANCE_GITHUB_OIDC_AUDIENCE", "CLEARANCE_GITHUB_OIDC_ALLOWED", "CLEARANCE_CI_ISSUERS",
}

// splitList is serve.py's _list: comma-separated, blanks dropped.
func splitList(v string) []string {
	out := []string{}
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ForeignCluster is one entry of CLEARANCE_FOREIGN_CLUSTERS.
type ForeignCluster struct {
	Cluster         string   `json:"cluster"`
	Issuer          string   `json:"issuer"`
	ServiceAccounts []string `json:"serviceAccounts"`
	JWKSURL         string   `json:"jwksURL"`
	KeyRefresh      string   `json:"keyRefresh"`
	KeyMaxStale     string   `json:"keyMaxStale"`
}

// parseForeignClusters reads CLEARANCE_FOREIGN_CLUSTERS and refuses an entry that is incomplete, an issuer that is not
// https (a jwksURL too: keys fetched in cleartext can be swapped), an issuer another route already owns (reserved:
// issuer to what owns it), trailing text after the list, and two entries (or an entry and the single-cluster form, named by single) with the same issuer or cluster name.
// Issuers are returned without a trailing "/".
func parseForeignClusters(raw string, single *ForeignCluster, reserved map[string]string) ([]ForeignCluster, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var list []ForeignCluster
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	err := dec.Decode(&list)
	if err == nil {
		if _, e := dec.Token(); e != io.EOF {
			err = errors.New("text after the list")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("CLEARANCE_FOREIGN_CLUSTERS is not a JSON list of {cluster, issuer, serviceAccounts, jwksURL}: %w", err)
	}
	issuers, names := map[string]bool{}, map[string]bool{}
	if single != nil {
		issuers[single.Issuer], names[single.Cluster] = true, true
	}
	for i := range list {
		c := &list[i]
		c.Cluster, c.Issuer = strings.TrimSpace(c.Cluster), strings.TrimRight(strings.TrimSpace(c.Issuer), "/")
		sas := []string{}
		for _, sa := range c.ServiceAccounts {
			if sa = strings.TrimSpace(sa); sa != "" {
				sas = append(sas, sa)
			}
		}
		c.ServiceAccounts = sas
		where := fmt.Sprintf("CLEARANCE_FOREIGN_CLUSTERS[%d]", i)
		if c.Cluster == "" || c.Issuer == "" || len(c.ServiceAccounts) == 0 {
			return nil, fmt.Errorf("%s needs cluster, issuer and serviceAccounts (namespace/name globs): the issuer signs a token for every pod of that cluster", where)
		}
		if u, err := url.Parse(c.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("%s (%s): issuer %q is not an https URL", where, c.Cluster, c.Issuer)
		}
		if c.JWKSURL != "" {
			if u, err := url.Parse(c.JWKSURL); err != nil || u.Scheme != "https" || u.Host == "" {
				return nil, fmt.Errorf("%s (%s): jwksURL %q is not an https URL", where, c.Cluster, c.JWKSURL)
			}
		}
		if _, err := parseKeyPolicyNamed(where+".keyRefresh", where+".keyMaxStale", c.KeyRefresh, c.KeyMaxStale); err != nil {
			return nil, fmt.Errorf("%s (%s): %w", where, c.Cluster, err)
		}
		if what, ok := reserved[c.Issuer]; ok {
			return nil, fmt.Errorf("%s (%s): issuer %q is already the %s issuer", where, c.Cluster, c.Issuer, what)
		}
		if issuers[c.Issuer] {
			return nil, fmt.Errorf("%s (%s): issuer %q is already named by another foreign cluster", where, c.Cluster, c.Issuer)
		}
		if names[c.Cluster] {
			return nil, fmt.Errorf("%s: cluster name %q is already used by another foreign cluster", where, c.Cluster)
		}
		issuers[c.Issuer], names[c.Cluster] = true, true
	}
	return list, nil
}

// defaultKeys is an issuer's key set URL when none is configured, from the one derivation (pkg/issuerkeys): a people's
// OIDC issuer serves it at <issuer>/keys and another cluster's at <issuer>/jwks.json, as they always have. issuer is
// never empty here, and the types are known, so the derivation cannot refuse.
func defaultKeys(issuer string, issuerType issuerkeys.Type) string {
	u, err := issuerkeys.Issuer{URL: issuer, Type: issuerType}.KeySetURL()
	if err != nil {
		panic(err)
	}
	return u
}

// WorkloadConfig is CLEARANCE_WORKLOAD_AUTH and its settings.
type WorkloadConfig struct {
	JWKS        bool          // CLEARANCE_WORKLOAD_AUTH=jwks
	Issuer      string        // CLEARANCE_WORKLOAD_ISSUER
	MaxAge      time.Duration // CLEARANCE_WORKLOAD_MAX_TOKEN_AGE
	KeyRefresh  time.Duration // CLEARANCE_WORKLOAD_KEY_REFRESH
	KeyMaxStale time.Duration // CLEARANCE_WORKLOAD_KEY_MAX_STALE
}

// The bounds of the signing key settings: a refresh no more often than the one-minute floor the key cache keeps between
// fetches, nor less often than hourly; keys trusted past their last fetch for at least one refresh and at most a day.
const (
	MinKeyRefresh = time.Minute
	MaxKeyRefresh = time.Hour
	MaxKeyStale   = 24 * time.Hour
)

// parseWorkload reads the CLEARANCE_WORKLOAD_* variables. jwks needs an https issuer, which is not trimmed (a
// token's iss must equal it byte for byte); the issuer and the other settings mean nothing without jwks and are refused
// then, so a setting is never silently ignored.
func parseWorkload(mode, issuer, maxAge, keyRefresh, keyMaxStale string) (WorkloadConfig, error) {
	switch mode {
	case "", "tokenreview":
		if issuer != "" || maxAge != "" || keyRefresh != "" || keyMaxStale != "" {
			return WorkloadConfig{}, errors.New("CLEARANCE_WORKLOAD_ISSUER, _MAX_TOKEN_AGE, _KEY_REFRESH and _KEY_MAX_STALE need CLEARANCE_WORKLOAD_AUTH=jwks")
		}
		return WorkloadConfig{}, nil
	case "jwks":
	default:
		return WorkloadConfig{}, fmt.Errorf("CLEARANCE_WORKLOAD_AUTH is tokenreview or jwks, not %q", mode)
	}
	if issuer == "" {
		return WorkloadConfig{}, errors.New("CLEARANCE_WORKLOAD_AUTH=jwks needs CLEARANCE_WORKLOAD_ISSUER: a cluster that shares its issuer with another would accept the other's tokens")
	}
	if u, err := url.Parse(issuer); err != nil || u.Scheme != "https" || u.Host == "" || issuer != strings.TrimSpace(issuer) {
		return WorkloadConfig{}, fmt.Errorf("CLEARANCE_WORKLOAD_ISSUER %q is not an https URL", issuer)
	}
	// A service-account issuer is a URL without a query or fragment, so a discovery document never carries one that matches.
	if strings.ContainsAny(issuer, "?#") {
		return WorkloadConfig{}, fmt.Errorf("CLEARANCE_WORKLOAD_ISSUER %q has a query or fragment: an issuer URL has neither", issuer)
	}
	cfg := WorkloadConfig{JWKS: true, Issuer: issuer, MaxAge: DefaultMaxTokenAge}
	if maxAge != "" {
		d, err := time.ParseDuration(maxAge)
		if err != nil || d <= 0 || d > MaxMaxTokenAge {
			return WorkloadConfig{}, fmt.Errorf("CLEARANCE_WORKLOAD_MAX_TOKEN_AGE %q is not a Go duration from %s to %s", maxAge, time.Nanosecond, MaxMaxTokenAge)
		}
		cfg.MaxAge = d
	}
	p, err := parseKeyPolicy("CLEARANCE_WORKLOAD", keyRefresh, keyMaxStale)
	if err != nil {
		return WorkloadConfig{}, err
	}
	cfg.KeyRefresh, cfg.KeyMaxStale = p.RefreshEvery, p.MaxStale
	return cfg, nil
}

// FromEnv builds the authenticator serve.py's build_auth builds: a CachingAuthenticator over a
// RoutingAuthenticator whose issuers are the people's OIDC issuer, the foreign cluster's issuer and GitHub Actions
// (each only when configured, a later one replacing an earlier one with the same issuer), falling back to
// TokenReview for this cluster's workloads. The errors are config_from_env's for these variables.
func FromEnv(getenv func(string) string) (Authenticator, error) {
	get := func(k, def string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return def
	}
	audience := get("CLEARANCE_AUDIENCE", "clearance")
	issuer, oidcAud := get("CLEARANCE_OIDC_ISSUER", ""), get("CLEARANCE_OIDC_AUDIENCE", "")
	if (issuer != "") != (oidcAud != "") {
		return nil, errors.New("CLEARANCE_OIDC_ISSUER and CLEARANCE_OIDC_AUDIENCE are set together or not at all")
	}
	issuer = strings.TrimRight(issuer, "/")
	allowed := splitList(get("CLEARANCE_OIDC_ALLOWED_USERS", ""))
	if issuer != "" && len(allowed) == 0 {
		return nil, errors.New("CLEARANCE_OIDC_ISSUER needs CLEARANCE_OIDC_ALLOWED_USERS: an issuer that federates GitHub " +
			"signs in anyone with a GitHub account")
	}
	singleIssuer := strings.TrimRight(get("CLEARANCE_FOREIGN_ISSUER", ""), "/")
	singleCluster, singleSAs := get("CLEARANCE_FOREIGN_CLUSTER", ""), splitList(get("CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", ""))
	if singleIssuer != "" && (singleCluster == "" || len(singleSAs) == 0) {
		return nil, errors.New("CLEARANCE_FOREIGN_ISSUER needs CLEARANCE_FOREIGN_CLUSTER and CLEARANCE_FOREIGN_SERVICE_ACCOUNTS (namespace/name globs): the " +
			"issuer signs a token for every pod of that cluster")
	}
	var single *ForeignCluster
	if singleIssuer != "" {
		single = &ForeignCluster{Cluster: singleCluster, Issuer: singleIssuer}
	}
	wl, err := parseWorkload(getenv("CLEARANCE_WORKLOAD_AUTH"), getenv("CLEARANCE_WORKLOAD_ISSUER"), getenv("CLEARANCE_WORKLOAD_MAX_TOKEN_AGE"),
		getenv("CLEARANCE_WORKLOAD_KEY_REFRESH"), getenv("CLEARANCE_WORKLOAD_KEY_MAX_STALE"))
	if err != nil {
		return nil, err
	}
	reserved := map[string]string{GitHubActionsIssuer: "GitHub Actions"}
	if issuer != "" {
		reserved[issuer] = "CLEARANCE_OIDC_ISSUER"
	}
	if wl.JWKS {
		// Two issuers of one name cannot be told apart by their tokens: a sub carries no cluster.
		key := strings.TrimRight(wl.Issuer, "/")
		if what, ok := reserved[key]; ok {
			return nil, fmt.Errorf("CLEARANCE_WORKLOAD_ISSUER %q is already the %s issuer: a shared issuer is not supported", wl.Issuer, what)
		}
		if single != nil && key == single.Issuer {
			return nil, fmt.Errorf("CLEARANCE_WORKLOAD_ISSUER %q is already the CLEARANCE_FOREIGN_ISSUER: a shared issuer is not supported", wl.Issuer)
		}
		reserved[key] = "CLEARANCE_WORKLOAD_ISSUER"
	}
	foreign, err := parseForeignClusters(getenv("CLEARANCE_FOREIGN_CLUSTERS"), single, reserved)
	if err != nil {
		return nil, err
	}
	for _, c := range foreign {
		reserved[c.Issuer] = "CLEARANCE_FOREIGN_CLUSTERS"
	}
	if single != nil {
		reserved[single.Issuer] = "CLEARANCE_FOREIGN_ISSUER"
	}
	ciIssuers, err := parseCIIssuers(getenv("CLEARANCE_CI_ISSUERS"), reserved)
	if err != nil {
		return nil, err
	}
	// Each key set has its own policy, set only where its issuer is: a setting for an issuer that is not there is refused.
	policy := func(prefix string, on bool, what string) (KeyPolicy, error) {
		r, s := getenv(prefix+"_KEY_REFRESH"), getenv(prefix+"_KEY_MAX_STALE")
		if !on {
			if r != "" || s != "" {
				return KeyPolicy{}, fmt.Errorf("%s_KEY_REFRESH and %s_KEY_MAX_STALE need %s", prefix, prefix, what)
			}
			return DefaultKeyPolicy, nil
		}
		return parseKeyPolicy(prefix, r, s)
	}
	oidcPolicy, err := policy("CLEARANCE_OIDC", issuer != "", "CLEARANCE_OIDC_ISSUER")
	if err != nil {
		return nil, err
	}
	foreignPolicy, err := policy("CLEARANCE_FOREIGN", singleIssuer != "", "CLEARANCE_FOREIGN_ISSUER")
	if err != nil {
		return nil, err
	}
	githubPolicy, err := policy("CLEARANCE_GITHUB_OIDC", get("CLEARANCE_GITHUB_OIDC_AUDIENCE", "") != "", "CLEARANCE_GITHUB_OIDC_AUDIENCE")
	if err != nil {
		return nil, err
	}
	oidcCA := getenv(tlsutil.OIDCCAFileEnv)
	if oidcCA != "" && issuer == "" {
		return nil, errors.New("CLEARANCE_OIDC_CA_FILE needs CLEARANCE_OIDC_ISSUER")
	}
	byIssuer := map[string]Authenticator{}
	if issuer != "" {
		keys := newKeySet(get("CLEARANCE_OIDC_JWKS_URL", defaultKeys(issuer, issuerkeys.TypeKeys)), "people-oidc", oidcPolicy)
		if err := tlsutil.TrustCA(keys.Client, oidcCA); err != nil {
			return nil, fmt.Errorf("CLEARANCE_OIDC_CA_FILE: %w", err)
		}
		o := NewOIDCAuthenticator(issuer, oidcAud, keys, allowed)
		o.UserClaim = get("CLEARANCE_OIDC_USER_CLAIM", "email")
		byIssuer[issuer] = o
	}
	if singleIssuer != "" {
		byIssuer[singleIssuer] = NewForeignWorkloadAuthenticator(singleCluster, singleIssuer, audience,
			newKeySet(get("CLEARANCE_FOREIGN_JWKS_URL", defaultKeys(singleIssuer, issuerkeys.TypePublished)), "foreign-"+singleCluster, foreignPolicy), singleSAs)
	}
	for _, c := range foreign {
		jwks := c.JWKSURL
		if jwks == "" {
			jwks = defaultKeys(c.Issuer, issuerkeys.TypePublished)
		}
		p, _ := parseKeyPolicyNamed("keyRefresh", "keyMaxStale", c.KeyRefresh, c.KeyMaxStale) // validated by parseForeignClusters
		byIssuer[c.Issuer] = NewForeignWorkloadAuthenticator(c.Cluster, c.Issuer, audience, newKeySet(jwks, "foreign-"+c.Cluster, p), c.ServiceAccounts)
	}
	if ghAud := get("CLEARANCE_GITHUB_OIDC_AUDIENCE", ""); ghAud != "" {
		byIssuer[GitHubActionsIssuer] = NewGitHubActionsAuthenticator(ghAud, newKeySet(GitHubActionsJWKS, "github-actions", githubPolicy),
			splitList(get("CLEARANCE_GITHUB_OIDC_ALLOWED", "repo:*")))
	}
	for _, c := range ciIssuers {
		p, _ := parseKeyPolicyNamed("keyRefresh", "keyMaxStale", c.KeyRefresh, c.KeyMaxStale) // validated by parseCIIssuers
		a, err := NewCIIssuerAuthenticator(c, ciKeySet(c, p))
		if err != nil {
			return nil, err
		}
		byIssuer[c.Issuer] = a
	}
	var workload Authenticator = NewWorkloadAuthenticator(audience)
	if wl.JWKS {
		workload = NewLocalWorkloadAuthenticator(audience, wl)
	}
	return NewCachingAuthenticator(&RoutingAuthenticator{ByIssuer: byIssuer, Workload: workload}), nil
}
