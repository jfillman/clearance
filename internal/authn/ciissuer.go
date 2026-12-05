package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/pkg/issuerkeys"
)

// KindCIIdentity is a caller that proved itself with a CI system's OIDC ID token from a trusted CI issuer other than
// GitHub Actions (GitLab CI, GitHub Enterprise Server, any issuer that names the repository in a claim).
const KindCIIdentity = "ci-identity"

// CIIssuer is one entry of CLEARANCE_CI_ISSUERS: a CI system whose OIDC ID tokens Clearance trusts as a repository
// identity (`clearance register` in that CI). GitHub Actions is the first built-in entry and keeps its own settings
// (CLEARANCE_GITHUB_OIDC_*); every other CI issuer is an entry here.
//
//	name             the short name of the entry (lower case): the prefix of its principals, so verifier globs read
//	                 <name>:repo:<host>/<path>. Not "github", "user" or "system"; unique.
//	issuer           the token's iss, exactly (https). The host of the issuer is the <host> of its principals, so two CI
//	                 hosts cannot collide.
//	audience         the token's aud; required
//	jwksURL          the issuer's key set; empty: the jwks_uri of <issuer>/.well-known/openid-configuration
//	repositoryClaim  the claim that names the repository or project (default project_path, GitLab's; GitHub Actions and
//	                 GitHub Enterprise Server say repository)
//	refClaim         the claim that names the ref (default ref); carried as Claims["ref"]
//	pipelineClaim    the claim that names the pipeline or run (default pipeline_id); carried as Claims["pipeline"]
//	allowed          globs on "repo:<host>/<path>" (lower case); required, and an empty list is refused. A * matches any
//	                 characters, slashes included, so repo:gitlab.example.com/acme/* covers every subgroup of acme
//	keyRefresh, keyMaxStale   how the entry's signing keys are kept, as for CLEARANCE_OIDC_KEY_*
type CIIssuer struct {
	Name            string   `json:"name"`
	Issuer          string   `json:"issuer"`
	Audience        string   `json:"audience"`
	JWKSURL         string   `json:"jwksURL"`
	RepositoryClaim string   `json:"repositoryClaim"`
	RefClaim        string   `json:"refClaim"`
	PipelineClaim   string   `json:"pipelineClaim"`
	Allowed         []string `json:"allowed"`
	KeyRefresh      string   `json:"keyRefresh"`
	KeyMaxStale     string   `json:"keyMaxStale"`
}

var (
	ciName    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	ciHost    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?$`)
	ciProject = regexp.MustCompile(`^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$`)
	// reservedCINames are principal prefixes another authenticator owns.
	reservedCINames = []string{"github", "user", "system"}
)

// parseCIIssuers reads CLEARANCE_CI_ISSUERS and refuses what would trust too much or be ambiguous: an incomplete entry, an
// issuer that is not https (a jwksURL too), no allowed globs, a name or issuer used twice, an issuer another route already
// owns (reserved: issuer to what owns it), unknown fields and trailing text.
func parseCIIssuers(raw string, reserved map[string]string) ([]CIIssuer, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var list []CIIssuer
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	err := dec.Decode(&list)
	if err == nil {
		if _, e := dec.Token(); e != io.EOF {
			err = errors.New("text after the list")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("CLEARANCE_CI_ISSUERS is not a JSON list of {name, issuer, audience, allowed, ...}: %w", err)
	}
	names, issuers := map[string]bool{}, map[string]bool{}
	for i := range list {
		c := &list[i]
		c.Name, c.Issuer, c.Audience = strings.TrimSpace(c.Name), strings.TrimSpace(c.Issuer), strings.TrimSpace(c.Audience)
		c.JWKSURL = strings.TrimSpace(c.JWKSURL)
		if c.RepositoryClaim = strings.TrimSpace(c.RepositoryClaim); c.RepositoryClaim == "" {
			c.RepositoryClaim = "project_path"
		}
		if c.RefClaim = strings.TrimSpace(c.RefClaim); c.RefClaim == "" {
			c.RefClaim = "ref"
		}
		if c.PipelineClaim = strings.TrimSpace(c.PipelineClaim); c.PipelineClaim == "" {
			c.PipelineClaim = "pipeline_id"
		}
		allowed := []string{}
		for _, g := range c.Allowed {
			if g = strings.TrimSpace(g); g != "" {
				allowed = append(allowed, g)
			}
		}
		c.Allowed = allowed
		where := fmt.Sprintf("CLEARANCE_CI_ISSUERS[%d]", i)
		if !ciName.MatchString(c.Name) {
			return nil, fmt.Errorf("%s: name %q is not a short lower-case name (letters, digits, hyphens)", where, c.Name)
		}
		for _, r := range reservedCINames {
			if c.Name == r {
				return nil, fmt.Errorf("%s: name %q is reserved: another kind of caller uses it as its principal prefix", where, c.Name)
			}
		}
		if c.Audience == "" {
			return nil, fmt.Errorf("%s (%s): audience is required", where, c.Name)
		}
		if len(c.Allowed) == 0 {
			return nil, fmt.Errorf("%s (%s): allowed needs at least one glob on repo:<host>/<path>: an issuer signs a token for every project on its host", where, c.Name)
		}
		if _, err := ciIssuerHost(c.Issuer); err != nil {
			return nil, fmt.Errorf("%s (%s): %w", where, c.Name, err)
		}
		if c.JWKSURL != "" {
			if u, err := url.Parse(c.JWKSURL); err != nil || u.Scheme != "https" || u.Host == "" {
				return nil, fmt.Errorf("%s (%s): jwksURL %q is not an https URL", where, c.Name, c.JWKSURL)
			}
		}
		if _, err := parseKeyPolicyNamed(where+".keyRefresh", where+".keyMaxStale", c.KeyRefresh, c.KeyMaxStale); err != nil {
			return nil, fmt.Errorf("%s (%s): %w", where, c.Name, err)
		}
		if what, ok := reserved[c.Issuer]; ok {
			return nil, fmt.Errorf("%s (%s): issuer %q is already the %s issuer", where, c.Name, c.Issuer, what)
		}
		if names[c.Name] {
			return nil, fmt.Errorf("%s: name %q is already used by another CI issuer", where, c.Name)
		}
		if issuers[c.Issuer] {
			return nil, fmt.Errorf("%s (%s): issuer %q is already named by another CI issuer", where, c.Name, c.Issuer)
		}
		names[c.Name], issuers[c.Issuer] = true, true
	}
	return list, nil
}

// ciIssuerHost is the lower-case host (with a port, if any) of an https issuer URL without a query or fragment.
func ciIssuerHost(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(issuer, "?#") || issuer != strings.TrimSpace(issuer) {
		return "", fmt.Errorf("issuer %q is not an https URL without credentials, query or fragment", issuer)
	}
	host := strings.ToLower(u.Host)
	if !ciHost.MatchString(host) {
		return "", fmt.Errorf("issuer %q has a host that cannot be a principal prefix", issuer)
	}
	return host, nil
}

// CIAlgorithms are the algorithms a CI issuer's tokens may use.
var CIAlgorithms = []string{"RS256", "ES256"}

// CIIssuerAuthenticator is a CI system's OIDC ID token (a GitLab CI job's id_tokens, for example): signed by the
// issuer, for this audience, not expired. The principal is "<name>:repo:<host>/<path>" (gitlab:repo:gitlab.example.com/acme/shop),
// KindCIIdentity, with Claims["repository"] = "<host>/<path>" lower-cased, which the gate's DG-REPO binds the caller to,
// so a verifier or the gate's repository binding works as it does for a GitHub Actions token. <host> comes from the
// configured issuer, never from a claim. Allowed (globs on "repo:<host>/<path>") narrows which projects get in at all.
type CIIssuerAuthenticator struct {
	CIIssuer
	Host    string
	Keys    *JWKS
	Leeway  time.Duration
	Now     func() time.Time
	allowed []string
}

// NewCIIssuerAuthenticator builds the authenticator of a validated entry (parseCIIssuers). Its key set is fetched from
// c.JWKSURL, or, with none, from the jwks_uri of the issuer's discovery document.
func NewCIIssuerAuthenticator(c CIIssuer, keys *JWKS) (*CIIssuerAuthenticator, error) {
	host, err := ciIssuerHost(c.Issuer)
	if err != nil {
		return nil, err
	}
	return &CIIssuerAuthenticator{CIIssuer: c, Host: host, Keys: keys, Leeway: DefaultLeeway, allowed: c.Allowed}, nil
}

// ciKeySet is an entry's key set: the configured URL, or discovery on each fetch.
func ciKeySet(c CIIssuer, p KeyPolicy) *JWKS {
	name := "ci-" + c.Name
	if c.JWKSURL != "" {
		return newKeySet(c.JWKSURL, name, p)
	}
	j := newKeySet(issuerkeys.DiscoveryURL(c.Issuer), name, p)
	j.Fetch = func(ctx context.Context, _ string) ([]byte, error) {
		u, err := issuerkeys.Issuer{URL: c.Issuer, Type: issuerkeys.TypeOIDC}.Resolve(ctx, j.get)
		if err != nil {
			return nil, err
		}
		if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" {
			return nil, fmt.Errorf("discovery of %s names a jwks_uri that is not https", c.Issuer)
		}
		return j.get(ctx, u)
	}
	return j
}

// Authenticate verifies a CI job's token.
func (a *CIIssuerAuthenticator) Authenticate(ctx context.Context, token string) (Principal, error) {
	claims, err := tokenVerifier{a.Issuer, a.Audience, a.Keys, CIAlgorithms, a.Leeway, a.Now}.verify(ctx, token, "CI token rejected")
	if err != nil {
		return Principal{}, err
	}
	path, _ := claims[a.RepositoryClaim].(string)
	if !ciProject.MatchString(path) {
		return Principal{}, refuse("not a CI repository token")
	}
	repo := a.Host + "/" + strings.ToLower(path)
	if !pycompat.MatchAny("repo:"+repo, a.allowed) {
		return Principal{}, refuse("this project may not call this Clearance")
	}
	sub, _ := claims["sub"].(string)
	attrs := map[string]any{"repository": repo, "sub": sub, "issuer": a.Issuer}
	if s, ok := claims[a.RefClaim].(string); ok {
		attrs["ref"] = s
	}
	if s, ok := claims[a.PipelineClaim].(string); ok {
		attrs["pipeline"] = s
	}
	return Principal{ID: a.Name + ":repo:" + repo, Kind: KindCIIdentity, Claims: attrs}, nil
}

// KeySet is the issuer's signing keys.
func (a *CIIssuerAuthenticator) KeySet() *JWKS { return a.Keys }

// KeysFresh is nil while the keys may be used (JWKS.Fresh).
func (a *CIIssuerAuthenticator) KeysFresh(ctx context.Context) error { return a.Keys.Fresh(ctx) }

// Start keeps the keys fresh on a timer until ctx ends (JWKS.Run).
func (a *CIIssuerAuthenticator) Start(ctx context.Context) { go a.Keys.Run(ctx) }
