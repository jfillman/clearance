package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// A key set with a key of a kind this release does not know (internal/token/jwks.go has the rule), in the commands that read one.

func serveRaw(t *testing.T, set string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, set) }))
	t.Cleanup(srv.Close)
	return srv.URL
}

func jwkJSON(t *testing.T, k token.JWK) string {
	t.Helper()
	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestKeysThumbprintDoesNotCheckAnUnknownKind(t *testing.T) {
	_, k := keysFixture(t)
	j, _ := token.PublicJWK(&k.PublicKey)
	alias, p384 := j, j
	alias.Kid = "not-the-thumbprint"
	p384.Crv, p384.Kid = "P-384", "p384"
	const akp = `{"kty":"AKP","kid":"new","x":7}`
	for name, c := range map[string]struct {
		set      string
		code     int
		out, err string
	}{
		"beside ours":          {akp + "," + jwkJSON(t, j), 0, j.Kid + "\n", `not checked: AKP (the key served as "new")`},
		"P-384":                {jwkJSON(t, j) + "," + jwkJSON(t, p384), 0, j.Kid + "\n", `not checked: EC crv P-384 alg ES256 use sig (the key served as "p384")`},
		"with our kid":         {`{"kty":"AKP","kid":"` + j.Kid + `"},` + jwkJSON(t, j), 0, j.Kid + "\n", "not checked: AKP"},
		"alone":                {akp, 1, "", "only keys of a kind this release does not know"},
		"beside a bad kid":     {akp + "," + jwkJSON(t, alias), 1, "", "MISMATCH"},
		"an entry with no kty": {jwkJSON(t, j) + `,{"kid":"x"}`, 1, "", "has no kty"},
	} {
		code, out, errs := runKeys("--url", serveRaw(t, `{"keys":[`+c.set+`]}`))
		if code != c.code || out != c.out || !strings.Contains(errs, c.err) || strings.Contains(errs, "MISMATCH") != (c.err == "MISMATCH") {
			t.Errorf("%s: exit %d out %q err %q", name, code, out, errs)
		}
	}
	// --out takes the one good key.
	pub := filepath.Join(t.TempDir(), "pub.pem")
	if code, _, errs := runKeys("--url", serveRaw(t, `{"keys":[`+akp+","+jwkJSON(t, j)+`]}`), "--out", pub); code != 0 {
		t.Fatalf("exit %d %q", code, errs)
	}
	if _, out, _ := runKeys("--key-file", pub); out != j.Kid+"\n" {
		t.Errorf("--out wrote the key %q", out)
	}
}

// The gate's own check, for each way to trust: a mixed set changes nothing, and a bad key of ours refuses it still.
func TestGateTrustWithAMixedKeySet(t *testing.T) {
	_, k := keysFixture(t)
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := token.PublicJWK(&k.PublicKey)
	now := time.Now()
	root := strings.Repeat("a", 64)
	tok, err := token.Issue(context.Background(), s, token.Claims{Type: token.Type, Issuer: tokenIssuer, Subject: "ch-1", IssuedAt: now.Unix(),
		Expires: now.Add(10 * time.Minute).Unix(), Nonce: "n", Clearance: token.Clearance{ID: "ch-1", ClearedBy: "policy"},
		Subjects: token.Subjects{Kind: gateKindManifestTree, Repo: "o/r", Commit: strings.Repeat("b", 40), TreeRoot: root},
		Target:   token.Target{Cluster: "c", Env: "e", App: "a"}})
	if err != nil {
		t.Fatal(err)
	}
	served := map[string]any{"dsse": tok.Envelope, "nonce": "n"}
	want := tokenWant{kind: gateKindManifestTree, root: root, cluster: "c", env: "e", app: "a"}
	akp := `{"kty":"AKP","x":7,"kid":"` + j.Kid + `"}`
	bad := `{"kty":"EC","crv":"P-256","kid":"bad"}`
	for name, flags := range map[string]trustFlags{
		"--require-token":          {require: optBool{true, true}},
		"--trusted-key-thumbprint": {prints: []string{j.Kid}},
	} {
		tt, err := flags.load(map[string]string{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tt.verify(context.Background(), serveRaw(t, `{"keys":[`+akp+","+jwkJSON(t, j)+`]}`), "ch-1", served, want); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		_, err = tt.verify(context.Background(), serveRaw(t, `{"keys":[`+akp+`]}`), "ch-1", served, want)
		if !errors.Is(err, token.ErrUnknownKey) || !strings.Contains(err.Error(), "(kty AKP)") {
			t.Errorf("%s: only an unknown kind: %v", name, err)
		}
		if _, err = tt.verify(context.Background(), serveRaw(t, `{"keys":[`+jwkJSON(t, j)+","+akp+","+bad+`]}`), "ch-1", served, want); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: beside a bad key: %v", name, err)
		}
	}
}

// Every command that reads a key file names what it does not use of it.
func TestAKeyFileWithAnUnknownKind(t *testing.T) {
	priv, _, _ := keyPair(t)
	release, _, _ := trustCore(t, priv)
	s, err := token.LoadKeyFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := token.PublicJWK(s.Public())
	write := func(set string) string {
		p := filepath.Join(t.TempDir(), "keys.json")
		if err := os.WriteFile(p, []byte(`{"keys":[`+set+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const akp = `{"kty":"AKP","kid":"second"}`
	mixed, only := write(akp+","+jwkJSON(t, j)), write(akp)
	note := func(what string) string {
		return fmt.Sprintf("clearance: %s: the key second is skipped and does not count: this release does not know its kind (kty AKP)\n", what)
	}
	if code, out, errs := release("--trusted-key-file", mixed); code != 0 || !strings.Contains(out, "released") || errs != note("--trusted-key-file") {
		t.Errorf("release: exit %d %q %q", code, out, errs)
	}
	if code, _, errs := release("--trusted-key-file", only); code != exitUsage || !strings.Contains(errs, "kty AKP") {
		t.Errorf("release, no usable key: exit %d %q", code, errs)
	}
	// The bundle and the statement are no such thing: the keys are read first.
	junk := write("")
	for _, c := range []struct {
		flag string
		args []string
	}{
		{"--key", []string{"attest", "verify", "--file", junk, "--key"}},
		{"--attest-key", []string{"verify", t.TempDir(), "--attest-key"}},
		{"--statement-keys", []string{"verify", "--statement", junk, "--statement-keys"}},
		{"--recipient-keys acme", []string{"verify", t.TempDir(), "--recipient-keys"}},
		{"--recipient-keys acme", []string{"verify", "--statement", junk, "--recipient-keys"}},
	} {
		file := mixed
		if strings.HasSuffix(c.flag, "acme") {
			file = "acme=" + mixed
		}
		if _, _, errs := runCLI(append(c.args, file)...); !strings.Contains(errs, note(c.flag)) {
			t.Errorf("%v: %q", c.args, errs)
		}
	}
	if code, _, errs := runAttest("--file", junk, "--key", only); code != 1 || !strings.Contains(errs, "--key: attest: the key set holds only keys of a kind") {
		t.Errorf("attest verify, no usable key: exit %d %q", code, errs)
	}
}
