package authn

import (
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// jwkSetOnlyServer is an API server that serves its key set only as application/jwk-set+json, as OpenShift's does: a
// key set request whose Accept does not admit that type gets 406. The discovery document is plain application/json.
// Every key set Accept header it saw is recorded.
func jwkSetOnlyServer(t *testing.T, issuer string, jwks []byte, refuseKeys bool) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/openid/v1/jwks"}`))
		case "/openid/v1/jwks":
			seen = append(seen, r.Header.Get("Accept"))
			if refuseKeys || !admitsJWKSet(r.Header.Get("Accept")) {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/jwk-set+json")
			_, _ = w.Write(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// admitsJWKSet is whether an Accept header admits application/jwk-set+json.
func admitsJWKSet(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		if mt == "application/jwk-set+json" || mt == "application/*" || mt == "*/*" {
			return true
		}
	}
	return false
}

func localAgainst(t *testing.T, srv *httptest.Server) *LocalWorkloadAuthenticator {
	t.Helper()
	g := &clusterGetter{WorkloadAuthenticator{API: srv.URL, TokenFile: filepath.Join(t.TempDir(), "token")}}
	if err := os.WriteFile(g.TokenFile, []byte("own-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.Do = srv.Client().Do
	a := newLocal(localAud, localIss, time.Hour, g)
	a.Now = func() time.Time { return localNow }
	a.Keys.Now = a.Now
	return a
}

// The local workload authenticator becomes ready against an API server that serves the key set only as
// application/jwk-set+json, and verifies a token signed with the served key.
func TestTheLocalKeySetIsFetchedAsAJWKSet(t *testing.T) {
	k, _ := keys(t)
	srv, seen := jwkSetOnlyServer(t, localIss, jwksDoc(jwkOf(&k.PublicKey, "k1")), false)
	a := localAgainst(t, srv)
	if err := a.Ready(bg); err != nil {
		t.Fatalf("Ready = %v (key set Accept headers sent: %q)", err, *seen)
	}
	p, err := a.Authenticate(bg, localToken(t, k, "k1", nil))
	if err != nil || p.ID != "team-a/caller" {
		t.Fatalf("Authenticate = %+v, %v", p, err)
	}
}

// A foreign cluster's key set served only as application/jwk-set+json is fetched and used.
func TestAForeignKeySetIsFetchedAsAJWKSet(t *testing.T) {
	ka, _ := keys(t)
	srv, seen := jwkSetOnlyServer(t, issA, jwksDoc(jwkOf(&ka.PublicKey, "k1")), false)
	a, err := FromEnv(env(map[string]string{
		"CLEARANCE_FOREIGN_CLUSTERS": `[{"cluster":"eks-a","issuer":"` + issA + `","serviceAccounts":["clearance-system/clearance-argocd-agent"],"jwksURL":"` + srv.URL + `/openid/v1/jwks"}]`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	fa := a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).ByIssuer[issA].(*ForeignWorkloadAuthenticator)
	fa.Keys.Client = srv.Client()
	tok := idToken(t, ka, "k1", map[string]any{"iss": issA, "sub": "system:serviceaccount:clearance-system:clearance-argocd-agent",
		"email": nil, "email_verified": nil})
	p, err := fa.Authenticate(bg, tok)
	if err != nil || p.ID != "eks-a/clearance-system/clearance-argocd-agent" {
		t.Fatalf("Authenticate = %+v, %v (key set Accept headers sent: %q)", p, err, *seen)
	}
}

// A key set fetch refused with 406 makes the readiness error name the key set step, its URL and the status.
func TestAKeySetRefusalNamesTheURLAndStatus(t *testing.T) {
	k, _ := keys(t)
	srv, _ := jwkSetOnlyServer(t, localIss, jwksDoc(jwkOf(&k.PublicKey, "k1")), true)
	a := localAgainst(t, srv)
	err := a.Ready(bg)
	if err == nil {
		t.Fatal("ready while the key set is refused")
	}
	msg := err.Error()
	for _, want := range []string{"key set", srv.URL + "/openid/v1/jwks", "HTTP 406"} {
		if !strings.Contains(msg, want) {
			t.Errorf("readiness error %q does not name %q", msg, want)
		}
	}
	if strings.Contains(msg, "discovery") {
		t.Errorf("readiness error %q blames discovery for a key set failure", msg)
	}
}
