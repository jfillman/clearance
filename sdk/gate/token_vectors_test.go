package gate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// The token vectors (SDK-20): schemas/vectors/token-v1.json, a clearance token of each kind, the keys that verify
// it, its expected claims, and tampered copies each of which must be refused. The Python client verifies the same
// file (clients/python/tests/test_verify.py); an SDK in any language must give the same answers.
//
// The file is written once (CLEARANCE_UPDATE_VECTORS=1 go test ./sdk/gate -run TestTokenVectors) and committed:
// ECDSA signatures are randomized, so a regeneration is a new file, and a change to the vectors is a reviewed one.

const tokenVectorsFile = "token-v1.json"

type tvKey struct {
	PEM        string          `json:"pem"`
	JWKS       json.RawMessage `json:"jwks"`
	Thumbprint string          `json:"thumbprint"`
}

type tvExpect struct {
	Issuer      string `json:"issuer"`
	ChangeID    string `json:"change_id"`
	Kind        string `json:"kind"`
	Root        string `json:"root"`
	Commit      string `json:"commit,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Environment string `json:"environment,omitempty"`
	App         string `json:"app,omitempty"`
}

type tvToken struct {
	Envelope token.Envelope `json:"envelope"`
	Nonce    string         `json:"nonce"`
	Claims   token.Claims   `json:"claims"`
	Expect   tvExpect       `json:"expect"`
}

type tvCase struct {
	Name     string          `json:"name"`
	Token    string          `json:"token"`
	Keys     string          `json:"keys"`
	Now      int64           `json:"now"`
	Envelope *token.Envelope `json:"envelope,omitempty"`
	Nonce    *string         `json:"nonce,omitempty"`
	Expect   tvExpect        `json:"expect"`
	OK       bool            `json:"ok"`
	Reason   string          `json:"reason,omitempty"`
}

type tokenVectors struct {
	Suite  string             `json:"suite"`
	Keys   map[string]tvKey   `json:"keys"`
	Tokens map[string]tvToken `json:"tokens"`
	Cases  []tvCase           `json:"cases"`
}

// vectorReason names a refusal as the vectors do; the Python client's TokenVerificationError.reason uses the same
// words.
func vectorReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, token.ErrMalformed):
		return "malformed"
	case errors.Is(err, token.ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, token.ErrSignature):
		return "signature"
	case errors.Is(err, token.ErrExpired):
		return "expired"
	case errors.Is(err, token.ErrNotYetValid):
		return "not_yet_valid"
	case errors.Is(err, token.ErrIssuer):
		return "issuer"
	case errors.Is(err, token.ErrReplay):
		return "replay"
	case errors.Is(err, token.ErrDigestMismatch):
		return "mismatch"
	}
	return "other: " + err.Error()
}

// verifyVector is VerifyToken's checks on a token envelope, with the keys given: Runner.VerifyToken is this plus
// fetching the keys and the Description it takes the expectations from.
func verifyVector(ks token.KeySet, c tvCase, tk tvToken) error {
	env := tk.Envelope
	if c.Envelope != nil {
		env = *c.Envelope
	}
	nonce := tk.Nonce
	if c.Nonce != nil {
		nonce = *c.Nonce
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	e := c.Expect
	exp := token.Expect{ClearanceID: e.ChangeID, Commit: e.Commit, Cluster: e.Scope, Kind: e.Kind}
	switch e.Kind {
	case KindTerraformPlan:
		exp.PlanDigest = e.Root
	case KindManifestTree:
	default:
		return token.ErrMalformed
	}
	now := time.Unix(c.Now, 0)
	cl, err := token.Verify(context.Background(), raw, ks,
		token.Options{Issuer: e.Issuer, Now: func() time.Time { return now }, Expect: exp, Nonces: liveNonce(nonce)})
	if err != nil {
		return err
	}
	if e.Kind == KindManifestTree && strings.TrimPrefix(cl.Subjects.TreeRoot, "sha256:") != e.Root {
		return token.ErrDigestMismatch
	}
	if (e.Environment != "" && cl.Target.Env != e.Environment) || (e.App != "" && cl.Target.App != e.App) {
		return token.ErrDigestMismatch
	}
	return nil
}

func keyVector(t *testing.T, pub *ecdsa.PublicKey) tvKey {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := token.PublicJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := json.Marshal(token.JWKS{Keys: []token.JWK{jwk}})
	return tvKey{PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), JWKS: set, Thumbprint: jwk.Kid}
}

func newTokenVectors(t *testing.T) tokenVectors {
	t.Helper()
	const iat = 1766000000
	const issuer = "https://clearance.example.test"
	gen := func() *token.KeySigner {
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
	signer, other := gen(), gen()
	mk := func(s *token.KeySigner, id, kind, root string) tvToken {
		c := token.Claims{Type: token.Type, Issuer: issuer, Subject: id, IssuedAt: iat, Expires: iat + 3600, Nonce: "nonce-" + id,
			Clearance: token.Clearance{ID: id, ClearedBy: "policy", DecidedAt: "2025-12-17T19:33:20Z"},
			Subjects:  token.Subjects{Kind: kind, Repo: "example/gitops", PR: 7, Commit: "0123456789abcdef0123456789abcdef01234567"},
			Target:    token.Target{Cluster: "kind-test", Env: "dev", App: "web"}, Tier: 1,
			Policy:     token.Policy{Ref: "baseline", Version: "v1", Engine: "none", Verdict: "not-evaluated"},
			Provenance: token.Provenance{Level: "confirmed-human", Proposer: "alice", ProposerKind: "person"}}
		if kind == KindTerraformPlan {
			c.Subjects.PlanDigest = root
		} else {
			c.Subjects.TreeRoot = "sha256:" + root
		}
		tk, err := token.Issue(context.Background(), s, c)
		if err != nil {
			t.Fatal(err)
		}
		return tvToken{Envelope: tk.Envelope, Nonce: c.Nonce, Claims: tk.Claims,
			Expect: tvExpect{Issuer: issuer, ChangeID: id, Kind: kind, Root: root, Commit: c.Subjects.Commit,
				Scope: "kind-test", Environment: "dev", App: "web"}}
	}
	root1 := strings.Repeat("ab", 32)
	root2 := strings.Repeat("cd", 32)
	v := tokenVectors{Suite: "clearance.token/v1",
		Keys: map[string]tvKey{"key": keyVector(t, signer.Public()), "other": keyVector(t, other.Public())},
		Tokens: map[string]tvToken{
			"manifest-tree":  mk(signer, "chg-manifest-1", KindManifestTree, root1),
			"terraform-plan": mk(signer, "chg-plan-1", KindTerraformPlan, root2),
			"other-signer":   mk(other, "chg-manifest-1", KindManifestTree, root1)}}
	now := int64(iat + 60)
	add := func(name, tokName, keys string, edit func(*tvCase, tvToken), reason string) {
		tk := v.Tokens[tokName]
		c := tvCase{Name: name, Token: tokName, Keys: keys, Now: now, Expect: tk.Expect, OK: reason == "", Reason: reason}
		if edit != nil {
			edit(&c, tk)
		}
		v.Cases = append(v.Cases, c)
	}
	withEnv := func(f func(*token.Envelope)) func(*tvCase, tvToken) {
		return func(c *tvCase, tk tvToken) {
			e := tk.Envelope
			e.Signatures = append([]token.Signature(nil), e.Signatures...)
			f(&e)
			c.Envelope = &e
		}
	}
	add("valid manifest-tree token", "manifest-tree", "key", nil, "")
	add("valid terraform-plan token", "terraform-plan", "key", nil, "")
	add("valid within the 30 s leeway after expiry", "manifest-tree", "key",
		func(c *tvCase, _ tvToken) { c.Now = iat + 3600 + 29 }, "")
	add("the payload edited after signing", "manifest-tree", "key", withEnv(func(e *token.Envelope) {
		p, _ := base64.StdEncoding.DecodeString(e.Payload)
		e.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(p), `"tier":1`, `"tier":0`, 1)))
	}), "signature")
	add("the signature bit flipped", "manifest-tree", "key", withEnv(func(e *token.Envelope) {
		sig, _ := base64.StdEncoding.DecodeString(e.Signatures[0].Sig)
		sig[len(sig)-1] ^= 1
		e.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
	}), "signature")
	add("signed by a key the verifier does not hold", "other-signer", "key", nil, "unknown_key")
	add("the key id relabelled to the verifier's key", "other-signer", "key", func(c *tvCase, tk tvToken) {
		e := tk.Envelope
		e.Signatures = []token.Signature{{KeyID: v.Keys["key"].Thumbprint, Sig: e.Signatures[0].Sig}}
		c.Envelope = &e
	}, "signature")
	add("another payloadType", "manifest-tree", "key", withEnv(func(e *token.Envelope) { e.PayloadType = "application/json" }), "malformed")
	add("no signatures", "manifest-tree", "key", withEnv(func(e *token.Envelope) { e.Signatures = []token.Signature{} }), "malformed")
	add("the wrong issuer expected", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Expect.Issuer = "https://elsewhere.example.test" }, "issuer")
	add("expired", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Now = iat + 3600 + 31 }, "expired")
	add("not yet valid", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Now = iat - 31 }, "not_yet_valid")
	add("another change id", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Expect.ChangeID = "chg-manifest-2" }, "mismatch")
	add("another tree root", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Expect.Root = root2 }, "mismatch")
	add("another plan digest", "terraform-plan", "key", func(c *tvCase, _ tvToken) { c.Expect.Root = root1 }, "mismatch")
	add("a plan token expected as a manifest tree", "terraform-plan", "key", func(c *tvCase, _ tvToken) { c.Expect.Kind = KindManifestTree }, "mismatch")
	add("another commit", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Expect.Commit = strings.Repeat("0", 40) }, "mismatch")
	add("another cluster", "manifest-tree", "key", func(c *tvCase, _ tvToken) { c.Expect.Scope = "kind-prod" }, "mismatch")
	add("the nonce the core served is not the token's", "manifest-tree", "key", func(c *tvCase, _ tvToken) { n := "another"; c.Nonce = &n }, "replay")
	add("no nonce served", "manifest-tree", "key", func(c *tvCase, _ tvToken) { n := ""; c.Nonce = &n }, "replay")
	return v
}

func TestTokenVectors(t *testing.T) {
	path := filepath.Join("..", "..", "schemas", "vectors", tokenVectorsFile)
	if os.Getenv("CLEARANCE_UPDATE_VECTORS") == "1" {
		out, err := json.MarshalIndent(newTokenVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v tokenVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	// Both key encodings of each key parse to one key with the stated thumbprint.
	sets := map[string]token.KeySet{}
	for name, k := range v.Keys {
		fromPEM, err := token.ParsePublicKeys([]byte(k.PEM))
		if err != nil {
			t.Fatalf("%s pem: %v", name, err)
		}
		fromJWKS, err := token.ParseJWKS(k.JWKS)
		if err != nil {
			t.Fatalf("%s jwks: %v", name, err)
		}
		for _, ks := range []token.KeySet{fromPEM, fromJWKS} {
			if len(ks) != 1 || ks[k.Thumbprint] == nil {
				t.Fatalf("%s: key set %v, want the one key %s", name, ks, k.Thumbprint)
			}
		}
		sets[name] = fromPEM
	}
	// The valid tokens' payloads are the expected claims.
	for name, tk := range v.Tokens {
		payload, err := base64.StdEncoding.DecodeString(tk.Envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var got token.Claims
		if err := json.Unmarshal(payload, &got); err != nil || !reflect.DeepEqual(got, tk.Claims) {
			t.Errorf("%s: the payload does not decode to the stated claims (%v)", name, err)
		}
	}
	valid, refused := 0, 0
	for _, c := range v.Cases {
		err := verifyVector(sets[c.Keys], c, v.Tokens[c.Token])
		switch {
		case c.OK && err != nil:
			t.Errorf("%s: refused: %v", c.Name, err)
		case !c.OK && err == nil:
			t.Errorf("%s: accepted, want %s", c.Name, c.Reason)
		case !c.OK && vectorReason(err) != c.Reason:
			t.Errorf("%s: refused as %s (%v), want %s", c.Name, vectorReason(err), err, c.Reason)
		}
		if c.OK {
			valid++
		} else {
			refused++
		}
	}
	if valid < 3 || refused < 15 {
		t.Fatalf("%d valid and %d refused cases", valid, refused)
	}
}
