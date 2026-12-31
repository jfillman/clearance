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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/describe"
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
	Envelope json.RawMessage `json:"envelope,omitempty"`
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
	// BadJWKS are key sets a verifier must refuse as a whole (the core's /v1/keys answering garbage): reason "keys".
	BadJWKS []tvBadJWKS `json:"bad_jwks"`
	// PythonStricter are signed payloads Go's decoder accepts (encoding/json keeps the last of a duplicate key) and the
	// Python client refuses as malformed: the difference is pinned, not hidden.
	PythonStricter []tvCase `json:"python_stricter"`
}

type tvBadJWKS struct {
	Name string          `json:"name"`
	JWKS json.RawMessage `json:"jwks"`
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
	case errors.Is(err, ErrKindNotRegistrable):
		return "malformed"
	}
	return "other: " + err.Error()
}

// verifyVector drives a case through the real Runner.VerifyToken: a stub core serves the case's key set at /v1/keys,
// the Runner's issuer and clock are the case's, and the Description holds what the case expects. An envelope that is
// not a DSSE envelope of strings (a non-string keyid) cannot be a client.TokenView; the core's answer would not
// decode, and the exported verify path, token.Verify on the raw bytes, refuses it. pins are the pinned keys, if any.
func verifyVector(t *testing.T, v tokenVectors, c tvCase, pins ...Config) error {
	t.Helper()
	tk := v.Tokens[c.Token]
	nonce := tk.Nonce
	if c.Nonce != nil {
		nonce = *c.Nonce
	}
	e := c.Expect
	now := time.Unix(c.Now, 0)
	if c.Envelope != nil {
		var env token.Envelope
		if json.Unmarshal(c.Envelope, &env) != nil {
			ks, err := token.ParseJWKS(v.Keys[c.Keys].JWKS)
			if err != nil {
				t.Fatal(err)
			}
			_, err = token.Verify(context.Background(), c.Envelope, ks, token.Options{Issuer: e.Issuer, Now: func() time.Time { return now }})
			return err
		}
		tk.Envelope = env
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(v.Keys[c.Keys].JWKS)
	}))
	defer srv.Close()
	cfg := Config{Core: ClientOptions{BaseURL: srv.URL, Token: client.StaticToken("x"), Provider: "vectors"},
		OutboxDir: t.TempDir(), Issuer: e.Issuer, Now: func() time.Time { return now }}
	for _, p := range pins {
		cfg.TrustedKeys, cfg.TrustedThumbprints = p.TrustedKeys, p.TrustedThumbprints
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The vectors expect no repository and no pull request: the description names the token's repository, as VerifyToken
	// compares it, and a pull request, without which it does not compare a manifest tree's commit.
	d := Description{Source: describe.Source{Repo: tk.Claims.Subjects.Repo, Commit: e.Commit, PR: 1},
		Target:  describe.Target{Scope: e.Scope, Environment: e.Environment, App: e.App},
		Subject: describe.Subject{Kind: e.Kind, Root: e.Root}}
	tv := TokenView{Nonce: nonce}
	rawEnv, _ := json.Marshal(tk.Envelope)
	if err := json.Unmarshal(rawEnv, &tv.DSSE); err != nil {
		t.Fatal(err)
	}
	_, err = r.VerifyToken(context.Background(), e.ChangeID, &d, &tv)
	return err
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
			c.Envelope, _ = json.Marshal(e)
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
		c.Envelope, _ = json.Marshal(e)
	}, "signature")
	add("another payloadType", "manifest-tree", "key", withEnv(func(e *token.Envelope) { e.PayloadType = "application/json" }), "malformed")
	add("a signature keyid that is not a string", "manifest-tree", "key", func(c *tvCase, tk tvToken) {
		c.Envelope, _ = json.Marshal(map[string]any{"payloadType": tk.Envelope.PayloadType, "payload": tk.Envelope.Payload,
			"signatures": []any{map[string]any{"keyid": []string{}, "sig": tk.Envelope.Signatures[0].Sig}}})
	}, "malformed")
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
	v.BadJWKS = []tvBadJWKS{
		{"keys is an object", json.RawMessage(`{"keys":{"a":1}}`)},
		{"a key that is a string", json.RawMessage(`{"keys":["x"]}`)},
		{"a kid that is not a string", json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b","kid":[]}]}`)},
		{"a key set that is a list", json.RawMessage(`[1]`)},
	}
	// Claims payloads that are signed but not what Go's strict decoder reads. signer is the vector key.
	signed := func(name string, edit func(payload string) string, reason string, into *[]tvCase) {
		tk := v.Tokens["manifest-tree"]
		p, _ := base64.StdEncoding.DecodeString(tk.Envelope.Payload)
		payload := []byte(edit(string(p)))
		env, err := token.SignDSSE(context.Background(), signer, token.PayloadType, payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		*into = append(*into, tvCase{Name: name, Token: "manifest-tree", Keys: "key", Now: now, Envelope: raw,
			Expect: tk.Expect, OK: reason == "", Reason: reason})
	}
	signed("an unknown claim field", func(p string) string { return strings.TrimSuffix(p, "}") + `,"extra":1}` }, "malformed", &v.Cases)
	signed("an unknown field in a nested claim", func(p string) string {
		return strings.Replace(p, `"app":"web"`, `"app":"web","extra":1`, 1)
	}, "malformed", &v.Cases)
	signed("trailing data after the claims", func(p string) string { return p + ` {}` }, "malformed", &v.Cases)
	signed("a duplicate claim key", func(p string) string { return strings.TrimSuffix(p, "}") + `,"tier":1}` }, "malformed", &v.PythonStricter)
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
	for _, b := range v.BadJWKS {
		if _, err := token.ParseJWKS(b.JWKS); err == nil {
			t.Errorf("bad key set %q parsed", b.Name)
		}
	}
	if len(v.BadJWKS) < 4 {
		t.Fatal("bad key sets missing")
	}
	// Go keeps the last of a duplicate key and accepts these; the Python client refuses them (see PythonStricter).
	for _, c := range v.PythonStricter {
		if err := verifyVector(t, v, c); err != nil {
			t.Errorf("%s: Go refused it (%v); if Go now refuses, move the case to cases", c.Name, err)
		}
	}
	if len(v.PythonStricter) < 1 {
		t.Fatal("python_stricter cases missing")
	}
	valid, refused := 0, 0
	for _, c := range v.Cases {
		err := verifyVector(t, v, c)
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
