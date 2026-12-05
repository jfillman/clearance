package authn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// OS-9: CI identities beyond GitHub. The host below is a placeholder; the keys are a test JWKS.
const (
	glIssuer = "https://gitlab.example.test"
	glAud    = "clearance"
	glHost   = "gitlab.example.test"
)

const glConfig = `[{"name":"gitlab","issuer":"` + glIssuer + `","audience":"` + glAud + `","allowed":["repo:` + glHost + `/acme/*"]}]`

func glToken(t testing.TB, signer any, over map[string]any) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": glIssuer, "aud": glAud, "iat": now, "exp": now + 300,
		"sub": "project_path:Acme/Shop:ref_type:branch:ref:main", "project_path": "Acme/Shop", "namespace_path": "Acme",
		"ref": "main", "ref_type": "branch", "pipeline_id": "4242", "sha": head}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return sign(t, c, signer, map[string]any{"kid": "k1"})
}

// glRouter is FromEnv with the GitLab entry, its key set replaced by a test JWKS.
func glRouter(t *testing.T, config string) *RoutingAuthenticator {
	t.Helper()
	k, _ := keys(t)
	a, err := FromEnv(env(map[string]string{"CLEARANCE_CI_ISSUERS": config}))
	if err != nil {
		t.Fatal(err)
	}
	r := a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator)
	for _, v := range r.ByIssuer {
		v.(*CIIssuerAuthenticator).Keys = staticJWKS(nil, jwksDoc(jwkOf(&k.PublicKey, "k1")))
	}
	return r
}

// A GitLab-shaped token signed by a test JWKS is a repository principal for its project, host-qualified.
func TestAGitLabTokenIsARepositoryPrincipalForItsProject(t *testing.T) {
	r := glRouter(t, glConfig)
	k, _ := keys(t)
	p, err := r.Authenticate(bg, glToken(t, k, nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "gitlab:repo:"+glHost+"/acme/shop" || p.Kind != KindCIIdentity {
		t.Fatalf("got %+v", p)
	}
	if p.Claims["repository"] != glHost+"/acme/shop" || p.Claims["ref"] != "main" || p.Claims["pipeline"] != "4242" {
		t.Fatalf("claims %v", p.Claims)
	}
	// A subgroup project is covered by the glob, and the host is part of the principal.
	p, err = r.Authenticate(bg, glToken(t, k, map[string]any{"project_path": "acme/team/shop"}))
	if err != nil || p.Claims["repository"] != glHost+"/acme/team/shop" {
		t.Fatalf("subgroup: %+v %v", p, err)
	}
}

// A token from an issuer not on the list is refused (it falls to the workload verifier, which refuses it).
func TestATokenFromAnUnlistedIssuerIsRefused(t *testing.T) {
	r := glRouter(t, glConfig)
	k, _ := keys(t)
	_, err := r.Authenticate(bg, glToken(t, k, map[string]any{"iss": "https://other-gitlab.example.test"}))
	if err == nil || !IsRefusal(err) {
		t.Fatalf("accepted or not a refusal: %v", err)
	}
}

// A project path outside the allowed globs is refused, as are a wrong audience, a wrong key and a missing claim.
func TestAGitLabTokenOutsideTheAllowedGlobsOrBadlySignedIsRefused(t *testing.T) {
	r := glRouter(t, glConfig)
	k, other := keys(t)
	_, err := r.Authenticate(bg, glToken(t, k, map[string]any{"project_path": "rivals/shop"}))
	mustRefuse(t, err, "may not call")
	_, err = r.Authenticate(bg, glToken(t, k, map[string]any{"aud": "someone-else"}))
	mustRefuse(t, err, "CI token rejected")
	_, err = r.Authenticate(bg, glToken(t, other, nil))
	mustRefuse(t, err, "CI token rejected")
	_, err = r.Authenticate(bg, glToken(t, k, map[string]any{"project_path": nil}))
	mustRefuse(t, err, "not a CI repository token")
	_, err = r.Authenticate(bg, glToken(t, k, map[string]any{"project_path": "no-group"}))
	mustRefuse(t, err, "not a CI repository token")
	_, err = r.Authenticate(bg, glToken(t, k, map[string]any{"exp": time.Now().Unix() - 3600, "iat": time.Now().Unix() - 7200}))
	mustRefuse(t, err, "CI token rejected")
}

// The configuration is strict: nothing that would trust a whole host by accident is accepted.
func TestCIIssuerConfigurationIsRefusedWhenItWouldTrustTooMuch(t *testing.T) {
	for name, c := range map[string]struct{ cfg, want string }{
		"no allowed":    {`[{"name":"gitlab","issuer":"` + glIssuer + `","audience":"a"}]`, "allowed needs at least one glob"},
		"http issuer":   {`[{"name":"gitlab","issuer":"http://gitlab.example.test","audience":"a","allowed":["repo:*"]}]`, "not an https URL"},
		"no audience":   {`[{"name":"gitlab","issuer":"` + glIssuer + `","allowed":["repo:*"]}]`, "audience is required"},
		"reserved":      {`[{"name":"github","issuer":"` + glIssuer + `","audience":"a","allowed":["repo:*"]}]`, "reserved"},
		"github issuer": {`[{"name":"gh","issuer":"` + GitHubActionsIssuer + `","audience":"a","allowed":["repo:*"]}]`, "already the GitHub Actions issuer"},
		"duplicate":     {`[{"name":"a","issuer":"` + glIssuer + `","audience":"a","allowed":["x"]},{"name":"b","issuer":"` + glIssuer + `","audience":"a","allowed":["x"]}]`, "already named"},
		"unknown field": {`[{"name":"gitlab","issuer":"` + glIssuer + `","audience":"a","allowed":["x"],"trustAll":true}]`, "not a JSON list"},
		"http jwks":     {`[{"name":"gitlab","issuer":"` + glIssuer + `","audience":"a","allowed":["x"],"jwksURL":"http://x/keys"}]`, "jwksURL"},
		"stale policy":  {`[{"name":"gitlab","issuer":"` + glIssuer + `","audience":"a","allowed":["x"],"keyRefresh":"1s"}]`, "keyRefresh"},
	} {
		_, err := FromEnv(env(map[string]string{"CLEARANCE_CI_ISSUERS": c.cfg}))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	// An issuer the people's OIDC route already owns is refused.
	_, err := FromEnv(env(map[string]string{"CLEARANCE_CI_ISSUERS": glConfig, "CLEARANCE_OIDC_ISSUER": glIssuer,
		"CLEARANCE_OIDC_AUDIENCE": "a", "CLEARANCE_OIDC_ALLOWED_USERS": "*@example.com"}))
	if err == nil || !strings.Contains(err.Error(), "CLEARANCE_OIDC_ISSUER") {
		t.Errorf("shared issuer: %v", err)
	}
}

// Two CI hosts that share a project path are different principals, and a self-managed host with a port is kept apart.
func TestTwoCIHostsDoNotCollide(t *testing.T) {
	cfg := `[{"name":"gl-a","issuer":"https://a.example.test","audience":"c","allowed":["repo:*"]},
	         {"name":"gl-b","issuer":"https://b.example.test:8443","audience":"c","allowed":["repo:*"]}]`
	r := glRouter(t, cfg)
	k, _ := keys(t)
	a, err := r.Authenticate(bg, glToken(t, k, map[string]any{"iss": "https://a.example.test", "aud": "c"}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Authenticate(bg, glToken(t, k, map[string]any{"iss": "https://b.example.test:8443", "aud": "c"}))
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "gl-a:repo:a.example.test/acme/shop" || b.ID != "gl-b:repo:b.example.test:8443/acme/shop" || a.Claims["repository"] == b.Claims["repository"] {
		t.Fatalf("a %+v b %+v", a, b)
	}
}

// With no jwksURL the key set comes from the issuer's discovery document, and only an https jwks_uri is followed.
func TestCIIssuerKeysComeFromDiscovery(t *testing.T) {
	k, _ := keys(t)
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","jwks_uri":"` + srv.URL + `/oauth/discovery/keys"}`))
		case "/oauth/discovery/keys":
			_, _ = w.Write(jwksDoc(jwkOf(&k.PublicKey, "k1")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := CIIssuer{Name: "gitlab", Issuer: srv.URL, Audience: glAud, RepositoryClaim: "project_path", RefClaim: "ref", PipelineClaim: "pipeline_id",
		Allowed: []string{"repo:*"}}
	keysets := ciKeySet(c, DefaultKeyPolicy)
	keysets.Client = srv.Client()
	a, err := NewCIIssuerAuthenticator(c, keysets)
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Authenticate(context.Background(), glToken(t, k, map[string]any{"iss": srv.URL}))
	if err != nil || !strings.HasSuffix(p.ID, "/acme/shop") {
		t.Fatalf("%+v %v", p, err)
	}
}

// GitHub Actions is the built-in entry: today's CLEARANCE_GITHUB_OIDC_* settings authenticate exactly as before, with or
// without a CI issuer beside them. The principal id, kind and claims are the ones the GitHub tests above pin.
func TestGitHubConfigurationAuthenticatesExactlyAsBefore(t *testing.T) {
	k, _ := keys(t)
	for _, tc := range []struct {
		name   string
		env    map[string]string
		token  map[string]any
		wantID string // "" means refused
	}{
		{"default allowed", map[string]string{"CLEARANCE_GITHUB_OIDC_AUDIENCE": "clearance"}, nil, "github:repo:" + repo + ":environment:prod"},
		{"allowed glob matches", map[string]string{"CLEARANCE_GITHUB_OIDC_AUDIENCE": "clearance", "CLEARANCE_GITHUB_OIDC_ALLOWED": "repo:jfillman/*"}, nil, "github:repo:" + repo + ":environment:prod"},
		{"allowed glob excludes", map[string]string{"CLEARANCE_GITHUB_OIDC_AUDIENCE": "clearance", "CLEARANCE_GITHUB_OIDC_ALLOWED": "repo:acme/*"}, nil, ""},
		{"wrong audience", map[string]string{"CLEARANCE_GITHUB_OIDC_AUDIENCE": "other"}, nil, ""},
		{"immutable sub by name", map[string]string{"CLEARANCE_GITHUB_OIDC_AUDIENCE": "clearance"}, map[string]any{"sub": "repo:jfillman@1/clearance-deploy-scratch@2:ref:refs/heads/main"}, "github:repo:" + repo + ":ref:refs/heads/main"},
		{"beside a CI issuer", map[string]string{"CLEARANCE_GITHUB_OIDC_AUDIENCE": "clearance", "CLEARANCE_CI_ISSUERS": glConfig}, nil, "github:repo:" + repo + ":environment:prod"},
		{"off without audience", map[string]string{}, nil, ""},
	} {
		a, err := FromEnv(env(tc.env))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		r := a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator)
		if g, ok := r.ByIssuer[GitHubActionsIssuer].(*GitHubActionsAuthenticator); ok {
			g.Keys = staticJWKS(nil, jwksDoc(jwkOf(&k.PublicKey, "k1")))
			if g.Keys == nil || len(tc.env["CLEARANCE_GITHUB_OIDC_AUDIENCE"]) == 0 {
				t.Fatalf("%s: github on without an audience", tc.name)
			}
		}
		p, err := r.Authenticate(bg, ghToken(t, k, tc.token))
		if tc.wantID == "" {
			if err == nil {
				t.Errorf("%s: accepted %+v", tc.name, p)
			}
			continue
		}
		if err != nil || p.ID != tc.wantID || p.Kind != KindGitHubActions || p.Claims["repository"] != repo {
			t.Errorf("%s: %+v %v", tc.name, p, err)
		}
	}
}
