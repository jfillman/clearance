package trust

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
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/token"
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

func keyFile(t *testing.T, ks ...*token.KeySigner) string {
	t.Helper()
	var out []byte
	for _, k := range ks {
		der, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	path := filepath.Join(t.TempDir(), "keys.pem")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// printOf is a thumbprint of no key.
func printOf(i int) string {
	b := make([]byte, 32)
	b[0] = byte(i + 1)
	return base64.RawURLEncoding.EncodeToString(b)
}

func prints(n int) string {
	var out []string
	for i := range n {
		out = append(out, printOf(i))
	}
	return strings.Join(out, ", ")
}

func fromEnv(env map[string]string) (Trust, error) {
	return FromEnv(func(k string) string { return env[k] })
}

func TestFromEnv(t *testing.T) {
	k := signer(t)
	for name, tc := range map[string]struct {
		env              map[string]string
		pinned, required bool
		issuer           string
	}{
		"nothing":                       {nil, false, false, DefaultIssuer},
		"require alone":                 {map[string]string{EnvRequire: "true"}, false, true, DefaultIssuer},
		"a key file":                    {map[string]string{EnvKeyFile: keyFile(t, k)}, true, true, DefaultIssuer},
		"a pin wins over require false": {map[string]string{EnvThumbprints: k.KeyID(), EnvRequire: "false"}, true, true, DefaultIssuer},
		"an issuer":                     {map[string]string{EnvThumbprints: k.KeyID(), EnvIssuer: " https://clearance.example.test/core "}, true, true, "https://clearance.example.test/core"},
		"sixteen thumbprints":           {map[string]string{EnvThumbprints: prints(MaxKeys)}, true, true, DefaultIssuer},
		"a key in the file and in the list counts once":    {map[string]string{EnvKeyFile: keyFile(t, k), EnvThumbprints: k.KeyID() + "," + prints(MaxKeys-1)}, true, true, DefaultIssuer},
		"an issuer the Job could not carry, without a pin": {map[string]string{EnvIssuer: "my core"}, false, false, "my core"},
	} {
		got, err := fromEnv(tc.env)
		if err != nil || (got.Pin != nil) != tc.pinned || got.Require != tc.required || got.Issuer != tc.issuer {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	for name, tc := range map[string]struct {
		env     map[string]string
		setting string
	}{
		"require is not a boolean":   {map[string]string{EnvRequire: "yes please"}, EnvRequire},
		"not a thumbprint":           {map[string]string{EnvThumbprints: "abc"}, EnvThumbprints},
		"only separators":            {map[string]string{EnvThumbprints: " , "}, EnvThumbprints},
		"no such file":               {map[string]string{EnvKeyFile: "/no/such/file"}, EnvKeyFile},
		"seventeen thumbprints":      {map[string]string{EnvThumbprints: prints(MaxKeys + 1)}, EnvThumbprints},
		"sixteen beside a key file":  {map[string]string{EnvKeyFile: keyFile(t, k), EnvThumbprints: prints(MaxKeys)}, EnvThumbprints},
		"an issuer with a space":     {map[string]string{EnvThumbprints: k.KeyID(), EnvIssuer: "my core"}, EnvIssuer},
		"an issuer that is too long": {map[string]string{EnvThumbprints: k.KeyID(), EnvIssuer: strings.Repeat("a", 201)}, EnvIssuer},
	} {
		if _, err := fromEnv(tc.env); err == nil || !strings.HasPrefix(err.Error(), tc.setting) {
			t.Errorf("%s: %v, want an error that starts with %s", name, err, tc.setting)
		}
	}
	many := make([]*token.KeySigner, MaxKeys+1)
	for i := range many {
		many[i] = signer(t)
	}
	if _, err := fromEnv(map[string]string{EnvKeyFile: keyFile(t, many...)}); err == nil || !strings.HasPrefix(err.Error(), EnvKeyFile) {
		t.Errorf("a file of too many keys: %v", err)
	}
}

// FromEnv's bounds are the admission rule's: what it accepts, the wait Job may carry.
func TestTheBoundsAreTheAdmissionRules(t *testing.T) {
	raw, err := os.ReadFile("../../../providers/argocd/crd/admission.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{issuerRx.String(), "[A-Za-z0-9_-]{43}(,[A-Za-z0-9_-]{43}){0,15}"} {
		if !strings.Contains(string(raw), s) {
			t.Errorf("the rule does not have %s", s)
		}
	}
	if MaxKeys != 16 {
		t.Errorf("MaxKeys %d, the rule takes 16", MaxKeys)
	}
}

var (
	now  = time.Unix(1766000000, 0)
	want = Want{ID: "ch-1", Root: strings.Repeat("b", 64), App: "shop", Env: "prod", Cluster: "c1", Repo: "o/r"}
)

func claims() token.Claims {
	return token.Claims{Type: token.Type, Issuer: DefaultIssuer, Subject: "ch-1", IssuedAt: now.Unix(), Expires: now.Add(15 * time.Minute).Unix(), Nonce: "n",
		Clearance: token.Clearance{ID: "ch-1", ClearedBy: "policy"}, Subjects: token.Subjects{Kind: "manifest-tree", Repo: "O/r", TreeRoot: want.Root},
		Target: token.Target{Cluster: "c1", Env: "prod", App: "shop"}, Tier: 1}
}

func issue(t *testing.T, s token.Signer, c token.Claims) json.RawMessage {
	t.Helper()
	tok, err := token.Issue(context.Background(), s, c)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tok.Envelope)
	return raw
}

func pinned(t *testing.T, k *token.KeySigner) Trust {
	t.Helper()
	tr, err := fromEnv(map[string]string{EnvThumbprints: k.KeyID()})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestVerify(t *testing.T) {
	k, other := signer(t), signer(t)
	tr := pinned(t, k)
	served := token.KeySet{k.KeyID(): k.Public(), other.KeyID(): other.Public()}
	good := issue(t, k, claims())
	if _, err := tr.Verify(context.Background(), good, tr.Keys(served), now, want); err != nil {
		t.Fatal(err)
	}
	prefixed := want
	prefixed.Root = "sha256:" + want.Root
	if _, err := tr.Verify(context.Background(), good, tr.Keys(served), now, prefixed); err != nil {
		t.Fatalf("a root with its algorithm: %v", err)
	}
	if _, err := tr.Verify(context.Background(), nil, tr.Keys(served), now, want); !errors.Is(err, ErrNoToken) {
		t.Fatalf("no token: %v", err)
	}
	if _, err := tr.Verify(context.Background(), issue(t, other, claims()), tr.Keys(served), now, want); !errors.Is(err, token.ErrUnpinnedKey) {
		t.Fatalf("a key that is served and not trusted: %v", err)
	}
	if _, err := tr.Verify(context.Background(), good, tr.Keys(served), now.Add(time.Hour), want); !errors.Is(err, token.ErrExpired) {
		t.Fatalf("an hour later: %v", err)
	}
	for name, edit := range map[string]func(*token.Claims){
		"another issuer": func(c *token.Claims) { c.Issuer = "elsewhere" }, "another tree": func(c *token.Claims) { c.Subjects.TreeRoot = strings.Repeat("c", 64) },
		"another app": func(c *token.Claims) { c.Target.App = "x" }, "another environment": func(c *token.Claims) { c.Target.Env = "x" },
		"another cluster": func(c *token.Claims) { c.Target.Cluster = "x" }, "another repository": func(c *token.Claims) { c.Subjects.Repo = "o/x" },
		"another kind": func(c *token.Claims) { c.Subjects.Kind = "terraform-plan" }, "another change": func(c *token.Claims) { c.Subject, c.Clearance.ID = "ch-2", "ch-2" },
	} {
		c := claims()
		edit(&c)
		if _, err := tr.Verify(context.Background(), issue(t, k, c), tr.Keys(served), now, want); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An empty field of Want is an error, also when the token leaves the same field empty.
	for name, edit := range map[string]func(*Want, *token.Claims){
		"change id": func(w *Want, _ *token.Claims) { w.ID = "" }, "tree root": func(w *Want, _ *token.Claims) { w.Root = "sha256:" },
		"app": func(w *Want, c *token.Claims) { w.App, c.Target.App = "", "" }, "environment": func(w *Want, c *token.Claims) { w.Env, c.Target.Env = "", "" },
		"cluster": func(w *Want, c *token.Claims) { w.Cluster, c.Target.Cluster = "", "" }, "repository": func(w *Want, c *token.Claims) { w.Repo, c.Subjects.Repo = "", "" },
	} {
		w, c := want, claims()
		edit(&w, &c)
		if _, err := tr.Verify(context.Background(), issue(t, k, c), tr.Keys(served), now, w); err == nil || !strings.Contains(err.Error(), "nothing to compare the signed "+name) {
			t.Errorf("no %s to compare with: %v", name, err)
		}
	}
}
