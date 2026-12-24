package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/token"
)

func keysFixture(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(k)
	p := filepath.Join(t.TempDir(), "k.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, k
}

func runKeys(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := keysThumbprint(context.Background(), args, &o, &e)
	return c, o.String(), e.String()
}

func serveJWKS(t *testing.T, jwks token.JWKS) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestKeysThumbprintFileAndURLAgree(t *testing.T) {
	p, k := keysFixture(t)
	j, _ := token.PublicJWK(&k.PublicKey)
	url := serveJWKS(t, token.JWKS{Keys: []token.JWK{j}})
	out := filepath.Join(t.TempDir(), "pub.pem")
	c1, o1, e1 := runKeys("--key-file", p, "--out", out)
	c2, o2, e2 := runKeys("--url", url)
	if c1 != 0 || c2 != 0 || o1 != o2 || strings.TrimSpace(o1) != j.Kid {
		t.Fatalf("file %d %q %q; url %d %q %q; want %q", c1, o1, e1, c2, o2, e2, j.Kid)
	}
	// the public key --out wrote gives the same thumbprint
	c3, o3, _ := runKeys("--key-file", out)
	if c3 != 0 || o3 != o1 {
		t.Fatalf("public key file: %d %q", c3, o3)
	}
}

func TestKeysThumbprintMismatchedKidIsRefused(t *testing.T) {
	_, k := keysFixture(t)
	j, _ := token.PublicJWK(&k.PublicKey)
	j.Kid = "not-the-thumbprint"
	c, o, e := runKeys("--url", serveJWKS(t, token.JWKS{Keys: []token.JWK{j}}))
	if c != 1 || o != "" || !strings.Contains(e, "MISMATCH") {
		t.Fatalf("exit %d out %q err %q", c, o, e)
	}
}

func TestKeysThumbprintUsage(t *testing.T) {
	if c, _, _ := runKeys(); c != 2 {
		t.Fatalf("no source: exit %d", c)
	}
	if c, _, _ := runKeys("--key-file", "a", "--url", "b"); c != 2 {
		t.Fatalf("both sources: exit %d", c)
	}
}

func TestKeysThumbprintOutNeverOverwritesTheInput(t *testing.T) {
	p, _ := keysFixture(t)
	before, _ := os.ReadFile(p)
	link := filepath.Join(t.TempDir(), "link.pem")
	hard := filepath.Join(t.TempDir(), "hard.pem")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, hard); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{p, link, hard} {
		if c, _, _ := runKeys("--key-file", p, "--out", out); c != 2 {
			t.Fatalf("--out %s: exit %d", out, c)
		}
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("the key file changed")
	}
}
