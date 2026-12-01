package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	localIss = "https://kubernetes.default.svc.cluster.local"
	localAud = "clearance"
)

var localNow = time.Unix(1_800_000_000, 0)

// localFixture is a LocalWorkloadAuthenticator at a fixed clock whose discovery document and key set are served from
// memory, and the number of times each was asked for.
type localFixture struct {
	*LocalWorkloadAuthenticator
	mu        sync.Mutex
	discovery []byte
	discErr   error
	jwks      []byte
	discoverN int
	jwksN     int
	block     chan struct{} // when set, a discovery request waits for it to be closed
	jwksErr   error
}

func newLocalFixture(t *testing.T) *localFixture {
	t.Helper()
	k, _ := keys(t)
	f := &localFixture{
		discovery: []byte(`{"issuer":"` + localIss + `","jwks_uri":"https://elsewhere.example/keys"}`),
		jwks:      jwksDoc(jwkOf(&k.PublicKey, "k1")),
	}
	g := &clusterGetter{WorkloadAuthenticator{API: "https://kubernetes.default.svc", TokenFile: filepath.Join(t.TempDir(), "token")}}
	if err := os.WriteFile(g.TokenFile, []byte("own-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.Do = func(r *http.Request) (*http.Response, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer own-token" {
			return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
		}
		var body []byte
		switch r.URL.String() {
		case "https://kubernetes.default.svc/.well-known/openid-configuration":
			f.discoverN++
			if f.block != nil {
				ch := f.block
				f.mu.Unlock()
				<-ch
				f.mu.Lock()
			}
			if f.discErr != nil {
				return nil, f.discErr
			}
			body = f.discovery
		case "https://kubernetes.default.svc/openid/v1/jwks":
			f.jwksN++
			if f.jwksErr != nil {
				return nil, f.jwksErr
			}
			body = f.jwks
		default:
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body))), Header: http.Header{}}, nil
	}
	f.LocalWorkloadAuthenticator = newLocal(localAud, localIss, time.Hour, g)
	f.Now = func() time.Time { return localNow }
	f.Keys.Now = f.Now
	return f
}

func localClaims(over map[string]any) map[string]any {
	now := localNow.Unix()
	c := map[string]any{"iss": localIss, "aud": []any{localAud}, "sub": "system:serviceaccount:team-a:caller",
		"iat": now - 10, "exp": now + 3590, "nbf": now - 10}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func localToken(t testing.TB, signer any, kid string, over map[string]any) string {
	return sign(t, localClaims(over), signer, map[string]any{"kid": kid})
}

func TestTheLocalIssuerKeysComeFromTheOneDerivation(t *testing.T) {
	f := newLocalFixture(t)
	if f.Keys.URL != "https://kubernetes.default.svc/openid/v1/jwks" {
		t.Fatalf("key set URL %q", f.Keys.URL)
	}
	k, _ := keys(t)
	p, err := f.Authenticate(bg, localToken(t, k, "k1", nil))
	if err != nil || p.ID != "team-a/caller" || p.Kind != KindServiceAccount {
		t.Fatalf("%+v, %v", p, err)
	}
	if _, err := f.Authenticate(bg, localToken(t, k, "k1", nil)); err != nil {
		t.Fatal(err)
	}
	if f.discoverN != 1 {
		t.Fatalf("discovery asked %d times, want once", f.discoverN)
	}
}

// The refusals of the verifier's table; each is a token the tokenreview mode could not authenticate either.
func TestLocalWorkloadRefusals(t *testing.T) {
	k, other := keys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := localNow.Unix()
	for name, tok := range map[string]string{
		"wrong iss":                  localToken(t, k, "k1", map[string]any{"iss": "https://dex.example/dex"}),
		"another cluster's issuer":   localToken(t, k, "k1", map[string]any{"iss": "https://oidc.eks.region-a.amazonaws.com/id/ABC"}),
		"wrong aud":                  localToken(t, k, "k1", map[string]any{"aud": []any{"https://kubernetes.default.svc"}}),
		"aud as a string, wrong":     localToken(t, k, "k1", map[string]any{"aud": "other"}),
		"no aud":                     localToken(t, k, "k1", map[string]any{"aud": nil}),
		"expired":                    localToken(t, k, "k1", map[string]any{"iat": now - 7200, "exp": now - 3600}),
		"just past leeway":           localToken(t, k, "k1", map[string]any{"iat": now - 3600, "exp": now - 31}),
		"nbf in the future":          localToken(t, k, "k1", map[string]any{"nbf": now + 3600}),
		"iat in the future":          localToken(t, k, "k1", map[string]any{"iat": now + 3600, "exp": now + 7000}),
		"no exp":                     localToken(t, k, "k1", map[string]any{"exp": nil}),
		"no iat":                     localToken(t, k, "k1", map[string]any{"iat": nil}),
		"over the age bound":         localToken(t, k, "k1", map[string]any{"iat": now, "exp": now + 7200}),
		"a year":                     localToken(t, k, "k1", map[string]any{"iat": now, "exp": now + 31536000}),
		"one second over the bound":  localToken(t, k, "k1", map[string]any{"iat": now, "exp": now + 3601}),
		"wrong key":                  localToken(t, other, "k1", nil),
		"none algorithm":             sign(t, localClaims(nil), nil, map[string]any{"kid": "k1"}),
		"HS256 with a public key":    sign(t, localClaims(nil), []byte("secret"), map[string]any{"kid": "k1"}),
		"a key rotated out (no kid)": localToken(t, k, "k0", nil),
		"ES256 by an unknown key":    localToken(t, ec, "k1", nil),
		"not a service account":      localToken(t, k, "k1", map[string]any{"sub": "alice"}),
		"a node":                     localToken(t, k, "k1", map[string]any{"sub": "system:node:n1"}),
		"too many parts":             localToken(t, k, "k1", map[string]any{"sub": "system:serviceaccount:a:b:c"}),
		"too few parts":              localToken(t, k, "k1", map[string]any{"sub": "system:serviceaccount:a"}),
		"empty namespace":            localToken(t, k, "k1", map[string]any{"sub": "system:serviceaccount::b"}),
		"empty name":                 localToken(t, k, "k1", map[string]any{"sub": "system:serviceaccount:a:"}),
		"sub not a string":           localToken(t, k, "k1", map[string]any{"sub": 7}),
		"not a JWT":                  "caller-token",
		"empty":                      "",
	} {
		t.Run(name, func(t *testing.T) {
			f := newLocalFixture(t)
			p, err := f.Authenticate(bg, tok)
			if err == nil {
				t.Fatalf("accepted as %+v", p)
			}
			mustRefuse(t, err, "")
			if !IsRefusal(err) {
				t.Fatalf("not a refusal: %v", err)
			}
		})
	}
}

func TestLocalWorkloadAcceptsWhatTheBoundsAllow(t *testing.T) {
	k, _ := keys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := localNow.Unix()
	f := newLocalFixture(t)
	f.jwks = jwksDoc(jwkOf(&k.PublicKey, "k1"), jwkOf(&ec.PublicKey, "e1"))
	for name, tok := range map[string]string{
		"exactly the age bound": localToken(t, k, "k1", map[string]any{"iat": now, "exp": now + 3600}),
		"within the leeway":     localToken(t, k, "k1", map[string]any{"iat": now - 3600, "exp": now - 20}),
		"nbf within the leeway": localToken(t, k, "k1", map[string]any{"nbf": now + 20}),
		"no nbf":                localToken(t, k, "k1", map[string]any{"nbf": nil}),
		"audience as a string":  localToken(t, k, "k1", map[string]any{"aud": "clearance"}),
		"two audiences":         localToken(t, k, "k1", map[string]any{"aud": []any{"x", "clearance"}}),
		"ES256":                 localToken(t, ec, "e1", nil),
	} {
		p, err := f.Authenticate(bg, tok)
		if err != nil || p.ID != "team-a/caller" {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
}

func TestTheAgeBoundIsConfigurable(t *testing.T) {
	k, _ := keys(t)
	now := localNow.Unix()
	f := newLocalFixture(t)
	long := localToken(t, k, "k1", map[string]any{"iat": now, "exp": now + 7200})
	if _, err := f.Authenticate(bg, long); err == nil {
		t.Fatal("two hours accepted under the default hour")
	}
	f.MaxTokenAge = 2 * time.Hour
	if _, err := f.Authenticate(bg, long); err != nil {
		t.Fatal(err)
	}
	f.MaxTokenAge = 0 // unset means the default, never unbounded
	if _, err := f.Authenticate(bg, long); err == nil {
		t.Fatal("a zero bound means no bound")
	}
}

// The same table of subjects through TokenReview and through jwks: both give the same principal, or both refuse.
func TestLocalPrincipalEqualsTheTokenReviewPrincipal(t *testing.T) {
	k, _ := keys(t)
	for _, sub := range []string{
		"system:serviceaccount:team-a:caller", "system:serviceaccount:a:b", "system:serviceaccount:kube-system:coredns",
		"system:serviceaccount:a-b.c:d-e", "system:serviceaccount:a:b:c", "system:serviceaccount::b", "system:serviceaccount:a:",
		"alice", "system:node:n", "system:anonymous", "",
	} {
		t.Run(sub, func(t *testing.T) {
			o := &opener{status: map[string]any{"authenticated": true, "audiences": []string{"clearance"}, "user": map[string]any{"username": sub}}}
			tr, trErr := workload(t, o).Authenticate(bg, "caller-token")
			f := newLocalFixture(t)
			lp, lErr := f.Authenticate(bg, localToken(t, k, "k1", map[string]any{"sub": sub}))
			// TokenReview alone lets an empty namespace or name through ("system:serviceaccount::b"); jwks does not, and the
			// API server never issues such a subject. Every subject it can issue maps alike.
			if trErr == nil && lErr == nil && (tr.ID != lp.ID || tr.Kind != lp.Kind) {
				t.Fatalf("tokenreview %+v, jwks %+v", tr, lp)
			}
			if lErr == nil && trErr != nil {
				t.Fatalf("jwks accepted %q, which TokenReview refuses: %+v", sub, lp)
			}
		})
	}
}

func TestAnUnknownKidRefreshesAtMostOncePerMinute(t *testing.T) {
	k, _ := keys(t)
	f := newLocalFixture(t)
	if _, err := f.Authenticate(bg, localToken(t, k, "k1", nil)); err != nil {
		t.Fatal(err)
	}
	n := f.jwksN
	for i := 0; i < 5; i++ {
		if _, err := f.Authenticate(bg, localToken(t, k, fmt.Sprint("new-", i), nil)); err == nil {
			t.Fatal("an unknown kid accepted")
		}
	}
	if f.jwksN != n {
		t.Fatalf("key set fetched %d times for unknown kids inside the minute", f.jwksN-n)
	}
	// a rotation: the new key is published, and the next unknown kid after the minute finds it
	f.jwks = jwksDoc(jwkOf(&k.PublicKey, "k1"), jwkOf(&k.PublicKey, "new-9"))
	f.Keys.Now = func() time.Time { return localNow.Add(time.Minute) }
	if _, err := f.Authenticate(bg, localToken(t, k, "new-9", nil)); err != nil {
		t.Fatal(err)
	}
	if f.jwksN != n+1 {
		t.Fatalf("fetched %d times", f.jwksN-n)
	}
}

func TestDiscoveryFailureIsNotReadyAndNeverOpen(t *testing.T) {
	k, _ := keys(t)
	good := localToken(t, k, "k1", nil)
	for name, set := range map[string]func(f *localFixture){
		"unreachable":         func(f *localFixture) { f.discErr = errors.New("connection refused") },
		"not JSON":            func(f *localFixture) { f.discovery = []byte("<html>") },
		"another issuer":      func(f *localFixture) { f.discovery = []byte(`{"issuer":"https://other.example"}`) },
		"issuer differs by /": func(f *localFixture) { f.discovery = []byte(`{"issuer":"` + localIss + `/"}`) },
		"no issuer":           func(f *localFixture) { f.discovery = []byte(`{"jwks_uri":"https://x.example/k"}`) },
		"no usable key":       func(f *localFixture) { f.jwks = jwksDoc() },
		"key set not JSON":    func(f *localFixture) { f.jwks = []byte("nope") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLocalFixture(t)
			set(f)
			err := f.Ready(bg)
			if err == nil || !errors.Is(err, ErrWorkloadNotReady) {
				t.Fatalf("Ready = %v", err)
			}
			p, err := f.Authenticate(bg, good)
			if err == nil {
				t.Fatalf("a valid token accepted while not ready: %+v", p)
			}
			mustRefuse(t, err, "not ready")
		})
	}
}

func TestDiscoveryIsRetriedAndThenRemembered(t *testing.T) {
	k, _ := keys(t)
	good := localToken(t, k, "k1", nil)
	f := newLocalFixture(t)
	f.discErr = errors.New("api server starting")
	now := localNow
	f.LocalWorkloadAuthenticator.Now = func() time.Time { return now }
	if f.Ready(bg) == nil {
		t.Fatal("ready")
	}
	for i := 0; i < 10; i++ { // a burst of callers asks the API server once
		_, _ = f.Authenticate(bg, good)
	}
	if f.discoverN != 1 {
		t.Fatalf("discovery asked %d times inside the retry interval", f.discoverN)
	}
	f.discErr = nil
	now = now.Add(6 * time.Second)
	if err := f.Ready(bg); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Authenticate(bg, good); err != nil {
		t.Fatal(err)
	}
	n := f.discoverN
	_ = f.Ready(bg)
	if f.discoverN != n {
		t.Fatal("a ready authenticator asks again")
	}
}

func TestTheClusterGetterSendsThePodsOwnToken(t *testing.T) {
	f := newLocalFixture(t)
	if err := f.Ready(bg); err != nil {
		t.Fatalf("a 401 for a wrong token means the own token was not sent: %v", err)
	}
	dir := t.TempDir()
	g := &clusterGetter{WorkloadAuthenticator{API: "https://kubernetes.default.svc", TokenFile: filepath.Join(dir, "missing")}}
	g.Do = func(*http.Request) (*http.Response, error) { t.Fatal("called without a token"); return nil, nil }
	if _, err := g.get(bg, "https://kubernetes.default.svc/openid/v1/jwks"); err == nil {
		t.Fatal("no token file, no request")
	}
	// the answer is capped, and only a 200 counts
	g.TokenFile = filepath.Join(dir, "token")
	if err := os.WriteFile(g.TokenFile, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		code int
		body string
	}{"too large": {200, strings.Repeat("a", MaxJWKSBytes+1)}, "403": {403, "{}"}, "201": {201, "{}"}} {
		g.Do = func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: c.code, Body: io.NopCloser(strings.NewReader(c.body)), Header: http.Header{}}, nil
		}
		if _, err := g.get(bg, "https://kubernetes.default.svc/x"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestReadyReachesTheWorkloadVerifier(t *testing.T) {
	f := newLocalFixture(t)
	f.discErr = errors.New("down")
	var a Authenticator = NewCachingAuthenticator(&RoutingAuthenticator{Workload: f.LocalWorkloadAuthenticator})
	rd, ok := a.(Readier)
	if !ok || rd.Ready(bg) == nil {
		t.Fatalf("a not-ready workload verifier is invisible to /readyz (%v)", ok)
	}
	// tokenreview mode and no workload verifier have nothing to wait for
	for _, a := range []Authenticator{NewCachingAuthenticator(&RoutingAuthenticator{Workload: NewWorkloadAuthenticator("c")}),
		NewCachingAuthenticator(&RoutingAuthenticator{})} {
		if err := a.(Readier).Ready(bg); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWorkloadFromEnv(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	workloadOf := func(a Authenticator) Authenticator {
		return a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).Workload
	}
	// the default and the explicit default are TokenReview
	for _, e := range []func(string) string{env(), env("CLEARANCE_WORKLOAD_AUTH", "tokenreview")} {
		a, err := FromEnv(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := workloadOf(a).(*WorkloadAuthenticator); !ok {
			t.Fatalf("default workload verifier is %T", workloadOf(a))
		}
	}
	a, err := FromEnv(env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_AUDIENCE", "aud-x"))
	if err != nil {
		t.Fatal(err)
	}
	l, ok := workloadOf(a).(*LocalWorkloadAuthenticator)
	if !ok || l.Issuer != localIss || l.Audience != "aud-x" || l.MaxTokenAge != time.Hour {
		t.Fatalf("%T %+v", workloadOf(a), l)
	}
	a, err = FromEnv(env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_MAX_TOKEN_AGE", "30m"))
	if err != nil || workloadOf(a).(*LocalWorkloadAuthenticator).MaxTokenAge != 30*time.Minute {
		t.Fatalf("%v", err)
	}
	for name, c := range map[string]struct {
		e    func(string) string
		want string
	}{
		"jwks without an issuer":                {env("CLEARANCE_WORKLOAD_AUTH", "jwks"), "needs CLEARANCE_WORKLOAD_ISSUER"},
		"an http issuer":                        {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "http://k.example"), "not an https URL"},
		"an issuer with a blank":                {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "https://k.example "), "not an https URL"},
		"not a URL":                             {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "kubernetes"), "not an https URL"},
		"an issuer with a query":                {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "https://k.example/cluster?region=west"), "query or fragment"},
		"an issuer with a fragment":             {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "https://k.example/cluster#a"), "query or fragment"},
		"an issuer with an empty query":         {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "https://k.example/cluster?"), "query or fragment"},
		"an issuer with an empty fragment":      {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", "https://k.example/cluster#"), "query or fragment"},
		"another mode":                          {env("CLEARANCE_WORKLOAD_AUTH", "jwt"), "tokenreview or jwks"},
		"an issuer without jwks":                {env("CLEARANCE_WORKLOAD_ISSUER", localIss), "need CLEARANCE_WORKLOAD_AUTH=jwks"},
		"an age without jwks":                   {env("CLEARANCE_WORKLOAD_MAX_TOKEN_AGE", "1h"), "need CLEARANCE_WORKLOAD_AUTH=jwks"},
		"an age that is no span":                {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_MAX_TOKEN_AGE", "soon"), "Go duration"},
		"a zero age":                            {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_MAX_TOKEN_AGE", "0s"), "Go duration"},
		"a negative age":                        {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_MAX_TOKEN_AGE", "-1h"), "Go duration"},
		"a refresh without jwks":                {env("CLEARANCE_WORKLOAD_KEY_REFRESH", "5m"), "need CLEARANCE_WORKLOAD_AUTH=jwks"},
		"a max stale without jwks":              {env("CLEARANCE_WORKLOAD_KEY_MAX_STALE", "1h"), "need CLEARANCE_WORKLOAD_AUTH=jwks"},
		"a refresh under a minute":              {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_REFRESH", "59s"), "KEY_REFRESH"},
		"a refresh over an hour":                {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_REFRESH", "61m", "CLEARANCE_WORKLOAD_KEY_MAX_STALE", "2h"), "KEY_REFRESH"},
		"a refresh that is no span":             {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_REFRESH", "often"), "KEY_REFRESH"},
		"a negative refresh":                    {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_REFRESH", "-5m"), "KEY_REFRESH"},
		"a max stale over a day":                {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_MAX_STALE", "25h"), "KEY_MAX_STALE"},
		"a max stale under a minute":            {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_MAX_STALE", "30s"), "KEY_MAX_STALE"},
		"a max stale below the refresh":         {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_REFRESH", "10m", "CLEARANCE_WORKLOAD_KEY_MAX_STALE", "5m"), "shorter than"},
		"a default refresh above the max stale": {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_KEY_MAX_STALE", "2m"), "shorter than"},
		"an age over a day":                     {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_WORKLOAD_MAX_TOKEN_AGE", "25h"), "Go duration"},
		"the people's issuer":                   {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_OIDC_ISSUER", localIss+"/", "CLEARANCE_OIDC_AUDIENCE", "a", "CLEARANCE_OIDC_ALLOWED_USERS", "*"), "shared issuer"},
		"the foreign issuer":                    {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_FOREIGN_ISSUER", localIss, "CLEARANCE_FOREIGN_CLUSTER", "c", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", "*/*"), "shared issuer"},
		"a listed foreign issuer":               {env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss, "CLEARANCE_FOREIGN_CLUSTERS", `[{"cluster":"c","issuer":"`+localIss+`","serviceAccounts":["*/*"]}]`), "already the CLEARANCE_WORKLOAD_ISSUER"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := FromEnv(c.e)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	// a different foreign issuer sits beside it, and a token of that issuer never reaches the local verifier
	if _, err := FromEnv(env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss,
		"CLEARANCE_FOREIGN_ISSUER", "https://other.example", "CLEARANCE_FOREIGN_CLUSTER", "c", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", "*/*")); err != nil {
		t.Fatal(err)
	}
}

func FuzzLocalWorkload(f *testing.F) {
	k, _ := keys(f)
	f.Add(localToken(f, k, "k1", nil))
	f.Add(localToken(f, k, "k1", map[string]any{"sub": "system:serviceaccount:a:b:c"}))
	f.Add(localToken(f, k, "k1", map[string]any{"exp": nil}))
	f.Add(sign(f, localClaims(nil), nil, nil))
	f.Add("a.b.c")
	f.Add("")
	a := newLocalForFuzz(f, k)
	f.Fuzz(func(t *testing.T, tok string) {
		p, err := a.Authenticate(context.Background(), tok)
		if err != nil {
			return
		}
		if ns, sa, ok := strings.Cut(p.ID, "/"); !ok || ns == "" || sa == "" || strings.ContainsAny(p.ID, ":") || p.Kind != KindServiceAccount {
			t.Fatalf("accepted %q as %+v", tok, p)
		}
	})
}

func newLocalForFuzz(f *testing.F, _ any) *LocalWorkloadAuthenticator {
	rk, _ := keys(f)
	a := newLocal(localAud, localIss, time.Hour, &clusterGetter{WorkloadAuthenticator{API: "https://kubernetes.default.svc"}})
	a.Now = func() time.Time { return localNow }
	a.Keys.Now = a.Now
	a.Keys.Fetch = func(context.Context, string) ([]byte, error) { return jwksDoc(jwkOf(&rk.PublicKey, "k1")), nil }
	a.Discover = func(context.Context) ([]byte, error) { return []byte(`{"issuer":"` + localIss + `"}`), nil }
	a.probe = nil
	return a
}

func FuzzParseSASubject(f *testing.F) {
	for _, s := range []string{"system:serviceaccount:a:b", "system:serviceaccount::b", "system:serviceaccount:a:b:c", "", "alice"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sub string) {
		ns, sa, ok := parseSASubject(sub)
		if ok && (ns == "" || sa == "" || strings.Contains(ns, ":") || strings.Contains(sa, ":") || sub != SAPrefix+ns+":"+sa) {
			t.Fatalf("%q parsed as %q %q", sub, ns, sa)
		}
	})
}

func FuzzParseWorkload(f *testing.F) {
	f.Add("jwks", localIss, "1h", "", "")
	f.Add("", "", "", "", "")
	f.Add("tokenreview", "x", "y", "", "")
	f.Add("jwks", "http://a", "-5s", "", "")
	f.Add("jwks", "HTTPS://k.example", "1h", "", "")
	f.Add("jwks", "https://k.example/c?x=1", "1h", "", "")
	f.Add("jwks", "https://k.example/c#x", "1h", "", "")
	f.Add("jwks", localIss, "1h", "5m", "1h")
	f.Add("jwks", localIss, "", "30s", "")
	f.Add("jwks", localIss, "", "1h", "30m")
	f.Add("tokenreview", "", "", "5m", "")
	f.Fuzz(func(t *testing.T, mode, issuer, age, refresh, stale string) {
		c, err := parseWorkload(mode, issuer, age, refresh, stale)
		if err != nil {
			return
		}
		// The scheme is the parsed one (url.Parse folds HTTPS to https); the issuer itself stays exactly as given.
		if u, perr := url.Parse(c.Issuer); c.JWKS && (perr != nil || u.Scheme != "https" || u.Host == "" || c.Issuer != issuer || strings.ContainsAny(c.Issuer, "?#") || c.MaxAge <= 0 || c.MaxAge > MaxMaxTokenAge ||
			c.KeyRefresh < MinKeyRefresh || c.KeyRefresh > MaxKeyRefresh || c.KeyMaxStale < c.KeyRefresh || c.KeyMaxStale > MaxKeyStale) {
			t.Fatalf("accepted %q %q %q %q %q as %+v", mode, issuer, age, refresh, stale, c)
		}
		if !c.JWKS && (issuer != "" || age != "" || refresh != "" || stale != "") {
			t.Fatalf("ignored a setting: %q %q %q %q %q", mode, issuer, age, refresh, stale)
		}
	})
}

// within runs fn in a goroutine and fails the test, instead of hanging it, if fn has not returned after d.
func within(t *testing.T, d time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return within %v", what, d)
	}
}

// A caller waiting on a discovery check that is slow gives up with its own context, and the check goes on for the others.
func TestWaitersHonourTheirContextWhileDiscoveryRuns(t *testing.T) {
	k, _ := keys(t)
	f := newLocalFixture(t)
	f.block = make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(f.block) }) }
	t.Cleanup(release) // a failure must not leave the stub's request waiting
	for i := 0; i < 3; i++ {
		var err error
		within(t, 10*time.Second, "Ready with a 50ms context", func() {
			ctx, cancel := context.WithTimeout(bg, 50*time.Millisecond)
			defer cancel()
			err = f.Ready(ctx)
		})
		if !errors.Is(err, ErrWorkloadNotReady) {
			t.Fatalf("Ready = %v", err)
		}
	}
	// a request deadline is honoured the same way
	var err error
	within(t, 10*time.Second, "Authenticate with a 50ms context", func() {
		ctx, cancel := context.WithTimeout(bg, 50*time.Millisecond)
		defer cancel()
		_, err = f.Authenticate(ctx, localToken(t, k, "k1", nil))
	})
	if err == nil {
		t.Fatal("accepted while discovery is still running")
	}
	f.mu.Lock()
	n := f.discoverN
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d discovery requests for callers that waited on one", n)
	}
	release()
	ready := false
	for deadline := time.Now().Add(30 * time.Second); !ready && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		within(t, 10*time.Second, "Ready after discovery answered", func() {
			ctx, cancel := context.WithTimeout(bg, time.Second)
			defer cancel()
			ready = f.Ready(ctx) == nil
		})
	}
	if !ready {
		t.Fatal("never became ready after discovery answered")
	}
	within(t, 10*time.Second, "Authenticate once ready", func() {
		_, err = f.Authenticate(bg, localToken(t, k, "k1", nil))
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Many callers at once start discovery once.
func TestConcurrentCallersShareOneDiscovery(t *testing.T) {
	k, _ := keys(t)
	f := newLocalFixture(t)
	tok := localToken(t, k, "k1", nil)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.Authenticate(bg, tok); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.discoverN != 1 || f.jwksN != 1 {
		t.Fatalf("discovery %d, key set %d: want one each", f.discoverN, f.jwksN)
	}
}

// The key set that made the authenticator ready is the one callers use: a later failure to fetch does not refuse them.
func TestTheProbedKeysAreKept(t *testing.T) {
	k, _ := keys(t)
	f := newLocalFixture(t)
	if err := f.Ready(bg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.jwksErr = errors.New("api server unreachable")
	n := f.jwksN
	f.mu.Unlock()
	if _, err := f.Authenticate(bg, localToken(t, k, "k1", nil)); err != nil {
		t.Fatalf("a caller is refused after readiness: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.jwksN != n {
		t.Fatalf("the key set was fetched again (%d -> %d)", n, f.jwksN)
	}
}

// The default key set URLs of the issuers a core already knows are what they were before they came from pkg/issuerkeys.
func TestDefaultKeySetURLsAreUnchanged(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	oidc := func(a Authenticator, iss string) string {
		return a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).ByIssuer[iss].(*OIDCAuthenticator).Keys.URL
	}
	foreign := func(a Authenticator, iss string) string {
		return a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).ByIssuer[iss].(*ForeignWorkloadAuthenticator).Keys.URL
	}
	people := func(extra ...string) func(string) string {
		return env(append([]string{"CLEARANCE_OIDC_ISSUER", "", "CLEARANCE_OIDC_AUDIENCE", "a", "CLEARANCE_OIDC_ALLOWED_USERS", "*"}, extra...)...)
	}
	for _, c := range []struct{ issuer, want string }{
		{"https://dex.example/dex", "https://dex.example/dex/keys"},
		{"https://dex.example/dex/", "https://dex.example/dex/keys"},
		{"https://dex.example///", "https://dex.example/keys"},
		{"https://oidc.eks.region-a.amazonaws.com/id/ABCDEF", "https://oidc.eks.region-a.amazonaws.com/id/ABCDEF/keys"},
		{"http://10.0.0.1:5556", "http://10.0.0.1:5556/keys"},
	} {
		e := people("CLEARANCE_OIDC_ISSUER", c.issuer)
		a, err := FromEnv(func(k string) string {
			if k == "CLEARANCE_OIDC_ISSUER" {
				return c.issuer
			}
			return e(k)
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := oidc(a, strings.TrimRight(c.issuer, "/")); got != c.want {
			t.Errorf("OIDC issuer %q: key set %q, was %q", c.issuer, got, c.want)
		}
	}
	// an explicit URL is used as given, even one the derivation would not accept
	a, err := FromEnv(env("CLEARANCE_OIDC_ISSUER", "https://dex.example/dex", "CLEARANCE_OIDC_AUDIENCE", "a", "CLEARANCE_OIDC_ALLOWED_USERS", "*",
		"CLEARANCE_OIDC_JWKS_URL", "https://dex.example/other"))
	if err != nil || oidc(a, "https://dex.example/dex") != "https://dex.example/other" {
		t.Fatalf("explicit OIDC URL: %v", err)
	}
	// another cluster's issuer: the single form, then the list form with and without a jwksURL
	for _, c := range []struct{ issuer, want string }{
		{"https://c.example", "https://c.example/jwks.json"},
		{"https://c.example/oidc/lab/", "https://c.example/oidc/lab/jwks.json"},
		{"https://oidc.eks.region-a.amazonaws.com/id/ABCDEF", "https://oidc.eks.region-a.amazonaws.com/id/ABCDEF/jwks.json"},
	} {
		a, err := FromEnv(env("CLEARANCE_FOREIGN_ISSUER", c.issuer, "CLEARANCE_FOREIGN_CLUSTER", "c", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", "*/*"))
		if err != nil {
			t.Fatal(err)
		}
		if got := foreign(a, strings.TrimRight(c.issuer, "/")); got != c.want {
			t.Errorf("foreign issuer %q: key set %q, was %q", c.issuer, got, c.want)
		}
		a, err = FromEnv(env("CLEARANCE_FOREIGN_CLUSTERS", `[{"cluster":"c","issuer":"`+c.issuer+`","serviceAccounts":["*/*"]},`+
			`{"cluster":"d","issuer":"https://d.example","serviceAccounts":["*/*"],"jwksURL":"https://d.example/custom"}]`))
		if err != nil {
			t.Fatal(err)
		}
		if got := foreign(a, strings.TrimRight(c.issuer, "/")); got != c.want {
			t.Errorf("listed foreign issuer %q: key set %q, was %q", c.issuer, got, c.want)
		}
		if got := foreign(a, "https://d.example"); got != "https://d.example/custom" {
			t.Errorf("listed foreign issuer with a jwksURL: %q", got)
		}
	}
	a, err = FromEnv(env("CLEARANCE_FOREIGN_ISSUER", "https://c.example", "CLEARANCE_FOREIGN_CLUSTER", "c", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS", "*/*",
		"CLEARANCE_FOREIGN_JWKS_URL", "https://c.example/x"))
	if err != nil || foreign(a, "https://c.example") != "https://c.example/x" {
		t.Fatalf("explicit foreign URL: %v", err)
	}
}

func TestTheKeySettingsReachTheKeyCache(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	local := func(a Authenticator) *LocalWorkloadAuthenticator {
		return a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).Workload.(*LocalWorkloadAuthenticator)
	}
	a, err := FromEnv(env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss))
	if err != nil {
		t.Fatal(err)
	}
	if k := local(a).Keys; k.RefreshEvery != 5*time.Minute || k.MaxStale != time.Hour {
		t.Fatalf("defaults: refresh %v, max stale %v", k.RefreshEvery, k.MaxStale)
	}
	a, err = FromEnv(env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss,
		"CLEARANCE_WORKLOAD_KEY_REFRESH", "2m", "CLEARANCE_WORKLOAD_KEY_MAX_STALE", "30m"))
	if err != nil {
		t.Fatal(err)
	}
	if k := local(a).Keys; k.RefreshEvery != 2*time.Minute || k.MaxStale != 30*time.Minute {
		t.Fatalf("set: refresh %v, max stale %v", k.RefreshEvery, k.MaxStale)
	}
	// the boundaries are accepted
	for _, kv := range [][2]string{{"1m", "1m"}, {"1h", "1h"}, {"1h", "24h"}, {"5m", "5m"}} {
		if _, err := FromEnv(env("CLEARANCE_WORKLOAD_AUTH", "jwks", "CLEARANCE_WORKLOAD_ISSUER", localIss,
			"CLEARANCE_WORKLOAD_KEY_REFRESH", kv[0], "CLEARANCE_WORKLOAD_KEY_MAX_STALE", kv[1])); err != nil {
			t.Errorf("%v: %v", kv, err)
		}
	}
}

// lockedLog is a slog handler's destination that can be read while it is written.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedLog) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, s := range strings.Split(l.b.String(), "\n") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// The signing keys fail closed: stale keys are used, and warned about, for KeyMaxStale after the last good fetch; then no
// workload token is accepted and /readyz is not ready, until a fetch succeeds, which a readiness probe starts by itself.
func TestWorkloadKeysFailClosedAfterMaxStale(t *testing.T) {
	k, _ := keys(t)
	f := newLocalFixture(t)
	var clock atomic.Int64
	clock.Store(localNow.Unix())
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	f.Now, f.Keys.Now = now, now
	logs := &lockedLog{}
	f.Keys.Log = slog.New(slog.NewTextHandler(logs, nil))
	token := func() string {
		n := clock.Load()
		return localToken(t, k, "k1", map[string]any{"iat": n - 10, "exp": n + 3590, "nbf": n - 10})
	}
	advance := func(d time.Duration) { clock.Add(int64(d / time.Second)) }
	idle := func() {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
			f.Keys.mu.Lock()
			busy := f.Keys.inflight != nil
			f.Keys.mu.Unlock()
			if !busy {
				return
			}
		}
		t.Fatal("a key fetch never finished")
	}
	fetches := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.jwksN }

	if _, err := f.Authenticate(bg, token()); err != nil {
		t.Fatal(err)
	}
	if err := f.Ready(bg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.jwksErr = errors.New("api server unreachable")
	f.mu.Unlock()
	before := fetches()

	// 10 minutes on: the refresh is due and fails; the keys in use are 10 minutes old and still trusted, ready, and warned about
	advance(10 * time.Minute)
	for i := 0; i < 100; i++ { // a burst of requests starts one fetch and logs one warning, not 100
		if _, err := f.Authenticate(bg, token()); err != nil {
			t.Fatalf("a caller is refused with keys inside the limit: %v", err)
		}
	}
	idle()
	if err := f.Ready(bg); err != nil {
		t.Fatalf("not ready inside the limit: %v", err)
	}
	if n := fetches() - before; n != 1 {
		t.Fatalf("%d fetches for the burst", n)
	}
	warned := logs.lines()
	if len(warned) != 1 || !strings.Contains(warned[0], "level=WARN") || !strings.Contains(warned[0], "still in use") || !strings.Contains(warned[0], "max_stale=1h0m0s") {
		t.Fatalf("log lines %q", warned)
	}

	// 50 minutes after the last good fetch: still inside the hour; each failed attempt (a minute apart at most) is one warning
	advance(40 * time.Minute)
	if _, err := f.Authenticate(bg, token()); err != nil {
		t.Fatal(err)
	}
	idle()
	if n := len(logs.lines()); n != 2 {
		t.Fatalf("%d warnings after two failed fetches: %q", n, logs.lines())
	}

	// past the hour: fail closed for tokens and for /readyz
	advance(11 * time.Minute)
	_, err := f.Authenticate(bg, token())
	mustRefuse(t, err, "unavailable")
	idle()
	advance(2 * time.Minute)
	if err := f.Ready(bg); !errors.Is(err, ErrWorkloadNotReady) {
		t.Fatalf("Ready = %v with keys older than the limit", err)
	}
	if _, err := f.Authenticate(bg, token()); err == nil {
		t.Fatal("a workload token is accepted with keys older than the limit")
	}

	// the API server answers again: a readiness probe alone brings it back, and tokens follow
	f.mu.Lock()
	f.jwksErr = nil
	f.mu.Unlock()
	advance(2 * time.Minute)
	if err := f.Ready(bg); err != nil {
		t.Fatalf("not ready after the API server answered: %v", err)
	}
	if _, err := f.Authenticate(bg, token()); err != nil {
		t.Fatalf("still refused after a successful fetch: %v", err)
	}
}

func TestTheConfiguredKeyBoundIsUsed(t *testing.T) {
	a := NewLocalWorkloadAuthenticator("clearance", WorkloadConfig{Issuer: localIss, MaxAge: time.Hour, KeyRefresh: 2 * time.Minute, KeyMaxStale: 10 * time.Minute})
	if a.Keys.RefreshEvery != 2*time.Minute || a.Keys.MaxStale != 10*time.Minute || a.Keys.Log == nil {
		t.Fatalf("%+v", a.Keys)
	}
	a = NewLocalWorkloadAuthenticator("clearance", WorkloadConfig{Issuer: localIss})
	if a.Keys.RefreshEvery != DefaultKeyRefresh || a.Keys.MaxStale != DefaultKeyMaxStale {
		t.Fatalf("zero config: %+v", a.Keys)
	}
}

// A principal the cache holds is not served once the verifier's keys are past their limit: it goes to the verifier, which
// refuses it, however much of its cache time is left.
func TestACachedWorkloadPrincipalHonoursFailClosed(t *testing.T) {
	k, _ := keys(t)
	f := newLocalFixture(t)
	var clock atomic.Int64
	clock.Store(localNow.Unix())
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	f.Now, f.Keys.Now = now, now
	f.Keys.RefreshEvery, f.Keys.MaxStale = 5*time.Minute, 10*time.Minute
	cache := NewCachingAuthenticator(&RoutingAuthenticator{Workload: f.LocalWorkloadAuthenticator})
	cache.Now = now
	token := func() string {
		n := clock.Load()
		return localToken(t, k, "k1", map[string]any{"iat": n - 10, "exp": n + 3590, "nbf": n - 10, "jti": fmt.Sprint(n)})
	}
	advance := func(d time.Duration) { clock.Add(int64(d / time.Second)) }
	if _, err := cache.Authenticate(bg, token()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.jwksErr = errors.New("api server unreachable")
	f.mu.Unlock()
	advance(9*time.Minute + 50*time.Second) // inside the limit, the refresh fails
	tok := token()
	if _, err := cache.Authenticate(bg, tok); err != nil {
		t.Fatalf("refused inside the limit: %v", err)
	}
	// still cached for 60s; a hit inside the limit is served from the cache
	advance(5 * time.Second)
	if _, err := cache.Authenticate(bg, tok); err != nil {
		t.Fatalf("a cached principal inside the limit is refused: %v", err)
	}
	// 30 s later the keys are past the limit and the cache entry has ~25 s left: it must not be served
	advance(30 * time.Second)
	if _, err := cache.Authenticate(bg, tok); err == nil {
		t.Fatal("a cached workload principal was served after the keys went past the limit")
	}
	if err := cache.Ready(bg); !errors.Is(err, ErrWorkloadNotReady) {
		t.Fatalf("Ready = %v", err)
	}
	// once a fetch succeeds the same token is accepted again
	f.mu.Lock()
	f.jwksErr = nil
	f.mu.Unlock()
	advance(2 * time.Minute)
	tok = token()
	if _, err := cache.Authenticate(bg, tok); err != nil {
		t.Fatalf("not accepted after a successful fetch: %v", err)
	}
}

// Other principals are cached as before, and tokenreview mode (no readiness to consult) too.
func TestTheCacheStillServesOtherPrincipals(t *testing.T) {
	var calls atomic.Int32
	inner := AuthenticatorFunc(func(context.Context, string) (Principal, error) {
		calls.Add(1)
		return Principal{ID: "user:a", Kind: KindPerson}, nil
	})
	k, _ := keys(t)
	tok := localToken(t, k, "k1", map[string]any{"iat": time.Now().Unix(), "exp": time.Now().Unix() + 600})
	c := NewCachingAuthenticator(&RoutingAuthenticator{Workload: inner})
	for i := 0; i < 3; i++ {
		if _, err := c.Authenticate(bg, tok); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d verifier calls for 3 cached lookups", calls.Load())
	}
	o := &opener{status: map[string]any{"authenticated": true, "audiences": []string{"clearance"}, "user": map[string]any{"username": "system:serviceaccount:a:b"}}}
	tr := NewCachingAuthenticator(&RoutingAuthenticator{Workload: workload(t, o)})
	for i := 0; i < 3; i++ {
		if _, err := tr.Authenticate(bg, tok); err != nil {
			t.Fatal(err)
		}
	}
	if len(o.calls) != 1 {
		t.Fatalf("%d token reviews for 3 cached lookups", len(o.calls))
	}
}

// Start runs the key refresh through the cache and the router, and a context ends it.
func TestStartReachesTheKeyRefresh(t *testing.T) {
	f := newLocalFixture(t)
	if err := f.Ready(bg); err != nil {
		t.Fatal(err)
	}
	// The timer is set from the key set's clocks when it starts, so they are set first: the set is older than RefreshEvery on the
	// real clock the timer uses. (Setting them after Start races the timer's first read of them, which is the flake this replaces.)
	f.Keys.RefreshEvery, f.Keys.MinRefresh = 40*time.Millisecond, 5*time.Millisecond
	f.Keys.Now = time.Now
	f.Keys.mu.Lock()
	f.Keys.okAt = time.Now().Add(-time.Second)
	f.Keys.fetchedAt = f.Keys.okAt
	f.Keys.mu.Unlock()
	// a fetch is announced on a channel the test waits on, not polled for
	fetched := make(chan struct{}, 16)
	inner := f.Keys.Fetch
	f.Keys.Fetch = func(ctx context.Context, url string) ([]byte, error) {
		select {
		case fetched <- struct{}{}:
		default:
		}
		return inner(ctx, url)
	}
	var a Authenticator = NewCachingAuthenticator(&RoutingAuthenticator{Workload: f.LocalWorkloadAuthenticator})
	s, ok := a.(Starter)
	if !ok {
		t.Fatal("the cache is not a Starter")
	}
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	s.Start(ctx)
	select {
	case <-fetched:
	case <-time.After(time.Minute): // a failure signal only: a machine too slow for this is not a passing run
		t.Fatal("Start did not refresh the keys")
	}
	cancel()
	// nothing to start in tokenreview mode
	NewCachingAuthenticator(&RoutingAuthenticator{Workload: NewWorkloadAuthenticator("c")}).Start(bg)
}
