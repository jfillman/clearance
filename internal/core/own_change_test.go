package core

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/vocab"
)

// The check docs/gate/people.md asks of every operator, through the core's API with a signed ID token: Dana proposes a
// change (CI names the proposer by Git login, user:dana) and tries to clear it. By default the sign-in name is the email address,
// so the names do not match, the clear goes through and is counted not-comparable. With an approver alias, or with the
// login as the sign-in name, it is refused.
func TestTheAuthorSignsInAndTriesToClear(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(jwks) }))
	defer idp.Close()
	now := time.Now()
	head, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	claims, _ := json.Marshal(map[string]any{"iss": "https://idp.example", "aud": "clearance", "sub": "00u7", "email": "dana@example.com",
		"email_verified": true, "preferred_username": "dana", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	in := b64(head) + "." + b64(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	dana := in + "." + b64(sig)

	for name, c := range map[string]struct {
		set     map[string]string
		refused bool
		clears  string
	}{
		"an email address and no alias": {nil, false, `{names="not-comparable"} 1`},
		"an approver alias":             {map[string]string{"CLEARANCE_APPROVER_ALIASES": "dana@example.com=dana"}, true, `{names="not-comparable"} 0`},
		"the login as the sign-in name": {map[string]string{"CLEARANCE_OIDC_USER_CLAIM": "preferred_username"}, true, `{names="not-comparable"} 0`},
	} {
		t.Run(name, func(t *testing.T) {
			before := vocab.Get()
			t.Cleanup(func() { vocab.Set(before) })
			dir := filepath.Join(t.TempDir(), "directory.yaml")
			writeDir(t, dir, strings.Replace(dirDoc, "[user:alice]", "[user:dana@example.com, user:dana]", 1))
			set := map[string]string{"CLEARANCE_DIRECTORY_FILE": dir, "CLEARANCE_VERIFIERS": "glidepath-system/verifier",
				"CLEARANCE_OIDC_ISSUER": "https://idp.example", "CLEARANCE_OIDC_JWKS_URL": idp.URL, "CLEARANCE_OIDC_AUDIENCE": "clearance",
				"CLEARANCE_OIDC_ALLOWED_USERS": "*"}
			for k, v := range c.set {
				set[k] = v
			}
			people, err := authn.FromEnv(env(set))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := FromEnv(env(set))
			if err != nil {
				t.Fatal(err)
			}
			// The ID token is checked as in a deployment; the pipeline that registers has no cluster here, so it is a dev principal.
			dev := DevAuthenticator()
			cfg.Memory, cfg.Auth = true, authn.AuthenticatorFunc(func(ctx context.Context, token string) (authn.Principal, error) {
				if strings.Count(token, ".") == 2 {
					return people.Authenticate(ctx, token)
				}
				return dev.Authenticate(ctx, token)
			})
			g := &gateFixture{t: t, now: now}
			core, err := Build(context.Background(), cfg, g.clock, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(core.Close)
			g.core = httptest.NewServer(core.Server.Handler())
			t.Cleanup(g.core.Close)

			id := g.register(1) // proposer user:dana
			status, out := g.post(dana, "/v1/clearances/"+id+"/clear", map[string]any{})
			if c.refused && (status != 403 || out["rule"] != "DG-PROPOSER") || !c.refused && (status != 200 || out["state"] != "cleared") {
				t.Fatalf("%d %v", status, out)
			}
			var m strings.Builder
			if err := core.Gate.WriteMetrics(&m); err != nil || !strings.Contains(m.String(), "clearance_gate_clears_total"+c.clears+"\n") {
				t.Errorf("want %s: %v\n%s", c.clears, err, m.String())
			}
		})
	}
}

// The start and each change of the directory file say how many people have an email address and no login, never who.
func TestTheLogCountsPeopleWithoutALogin(t *testing.T) {
	before := vocab.Get()
	t.Cleanup(func() { vocab.Set(before) })
	path := filepath.Join(t.TempDir(), "directory.yaml")
	writeDir(t, path, strings.Replace(dirDoc, "[user:alice]", "[user:alice@example.com]", 1))
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DIRECTORY_FILE": path, "CLEARANCE_VERIFIERS": "glidepath-system/verifier",
		"CLEARANCE_APPROVER_ALIASES": "carol@example.com=carol"}))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth = true, DevAuthenticator()
	var logged lockedBuffer
	c, err := Build(context.Background(), cfg, time.Now, slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	said := func(want ...string) {
		t.Helper()
		var got []string
		for _, l := range strings.Split(logged.String(), "\n") {
			if _, n, ok := strings.Cut(l, "names them\" "); ok {
				got = append(got, n)
			}
		}
		if strings.Join(got, "; ") != strings.Join(want, "; ") || strings.Contains(logged.String(), "@example.com") {
			t.Errorf("want %v, got %v:\n%s", want, got, logged.String())
		}
	}
	said("people=1 of=2")
	writeDir(t, path, strings.Replace(dirDoc, "[user:alice]", "[user:alice@example.com, user:dana@example.com, user:carol@example.com]", 1))
	c.Directory.Poll(context.Background())
	said("people=1 of=2", "people=2 of=4")
	c.Directory.Poll(context.Background()) // the same file: nothing new
	said("people=1 of=2", "people=2 of=4")
}
