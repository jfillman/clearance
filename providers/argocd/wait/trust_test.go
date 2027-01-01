package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
)

func signer(t *testing.T) *token.KeySigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func view(t *testing.T, s *token.KeySigner, c token.Claims) *client.TokenView {
	t.Helper()
	tok, err := token.Issue(context.Background(), s, c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(tok.Envelope)
	v := &client.TokenView{KeyID: tok.KeyID}
	if err := json.Unmarshal(b, &v.DSSE); err != nil {
		t.Fatal(err)
	}
	return v
}

// statement is a genuine render statement for want, where a token belongs.
func statement(t *testing.T, s *token.KeySigner, want trust.Want) *client.TokenView {
	t.Helper()
	now := time.Now()
	env, err := token.SignRender(context.Background(), s, token.Render{Issuer: "clearance", ChangeID: want.ID, TreeRoot: want.Root, App: want.App,
		Env: want.Env, Cluster: want.Cluster, Repo: want.Repo, Tier: 2, IssuedAt: now.Unix(), Expires: now.Add(15 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(env)
	v := &client.TokenView{KeyID: s.KeyID()}
	if err := json.Unmarshal(b, &v.DSSE); err != nil {
		t.Fatal(err)
	}
	return v
}

func keySet(t *testing.T, ks ...*token.KeySigner) func(context.Context) (*client.JWKS, error) {
	t.Helper()
	out := &client.JWKS{}
	for _, k := range ks {
		j, err := token.PublicJWK(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		out.Keys = append(out.Keys, client.JWK(j))
	}
	return func(context.Context) (*client.JWKS, error) { return out, nil }
}

// withKey is keys with one more entry, before the others.
func withKey(keys func(context.Context) (*client.JWKS, error), k client.JWK) func(context.Context) (*client.JWKS, error) {
	return func(ctx context.Context) (*client.JWKS, error) {
		set, err := keys(ctx)
		if err != nil {
			return nil, err
		}
		return &client.JWKS{Keys: append([]client.JWK{k}, set.Keys...)}, nil
	}
}

// clearedCore answers one state for every call.
type clearedCore struct{ a client.ClearanceAnswer }

func (c clearedCore) Clearance(context.Context, string) (*client.ClearanceAnswer, error) {
	a := c.a
	return &a, nil
}
func (c clearedCore) Wait(context.Context, string, string, time.Duration) (*client.WaitAnswer, error) {
	return &client.WaitAnswer{ClearanceAnswer: c.a}, nil
}

func TestWithATrustedKeyOnlyASignedClearanceOfThisChangeEndsTheWait(t *testing.T) {
	now := time.Now()
	key, other := signer(t), signer(t)
	want := trust.Want{ID: "ch-1", Root: strings.Repeat("b", 64), App: "gate-api", Env: "prod", Cluster: "hangar-prod", Repo: "o/r"}
	claims := func() token.Claims {
		return token.Claims{Type: token.Type, Issuer: "clearance", Subject: "ch-1", IssuedAt: now.Unix(), Expires: now.Add(15 * time.Minute).Unix(), Nonce: "n",
			Clearance: token.Clearance{ID: "ch-1", ClearedBy: "people"}, Subjects: token.Subjects{Kind: "manifest-tree", Repo: "o/r", TreeRoot: want.Root},
			Target: token.Target{Cluster: "hangar-prod", Env: "prod", App: "gate-api"}, Tier: 2}
	}
	pin, err := token.NewPin(nil, []string{key.KeyID()})
	if err != nil {
		t.Fatal(err)
	}
	tr := trust.Trust{Pin: pin, Require: true, Issuer: trust.DefaultIssuer}
	for name, tc := range map[string]struct {
		token *client.TokenView
		keys  func(context.Context) (*client.JWKS, error)
		code  int
	}{
		"the change's own token": {view(t, key, claims()), keySet(t, key), ExitCleared},
		"no token":               {nil, keySet(t, key), ExitFailed},
		"the change's own token, beside a key of a kind the Job does not know": {view(t, key, claims()),
			withKey(keySet(t, key), client.JWK{Kty: "AKP", X: "7", Kid: key.KeyID()}), ExitCleared},
		"only a key of a kind the Job does not know": {view(t, key, claims()), withKey(keySet(t), client.JWK{Kty: "AKP", Kid: key.KeyID()}), ExitFailed},
		"the change's own token, beside a bad key": {view(t, key, claims()),
			withKey(keySet(t, key), client.JWK{Kty: "EC", Crv: "P-256", Alg: "ES256", Use: "sig", Kid: "bad"}), ExitFailed},
		"a render statement": {statement(t, key, want), keySet(t, key), ExitFailed},
		"a key that is not trusted, which the core serves too": {view(t, other, claims()), keySet(t, key, other), ExitFailed},
		"a genuine token of another tree": {view(t, key, func() token.Claims {
			c := claims()
			c.Subjects.TreeRoot = strings.Repeat("c", 64)
			return c
		}()), keySet(t, key), ExitFailed},
		"a genuine token of another app": {view(t, key, func() token.Claims {
			c := claims()
			c.Target.App = "other"
			return c
		}()), keySet(t, key), ExitFailed},
		"a genuine token of another change": {view(t, key, func() token.Claims {
			c := claims()
			c.Subject, c.Clearance.ID = "ch-2", "ch-2"
			return c
		}()), keySet(t, key), ExitFailed},
	} {
		t.Run(name, func(t *testing.T) {
			yes := true
			core := clearedCore{client.ClearanceAnswer{ID: "ch-1", State: "cleared", Granted: &yes, Token: tc.token}}
			code, msg := Wait(context.Background(), core, Options{ChangeID: "ch-1", Timeout: time.Minute, Poll: time.Second, Backoff: time.Millisecond,
				Verify: verifier(tr, want, tc.keys, time.Now)})
			if code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, msg)
			}
			if strings.HasPrefix(name, "only a key") && !strings.Contains(msg, "kty AKP") {
				t.Error(msg)
			}
			if code == ExitFailed && !strings.Contains(msg, "nothing was applied") {
				t.Fatal(msg)
			}
		})
	}
}

// The keys cannot be read for a moment: the Job tries again and does not let the change through.
func TestAnUnreadableKeySetIsRetried(t *testing.T) {
	calls := 0
	core := clearedCore{client.ClearanceAnswer{ID: "ch-1", State: "cleared"}}
	verify := func(context.Context, *client.ClearanceAnswer) error {
		if calls++; calls < 3 {
			return client.ErrCoreUnavailable
		}
		return errors.New("not signed")
	}
	code, msg := Wait(context.Background(), core, Options{ChangeID: "ch-1", Timeout: time.Minute, Poll: time.Second, Backoff: time.Millisecond, Verify: verify})
	if code != ExitFailed || calls != 3 {
		t.Fatalf("exit %d after %d checks: %s", code, calls, msg)
	}
}
