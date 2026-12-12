package ledger

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	f_note "github.com/transparency-dev/formats/note"
)

func svcRing(t *testing.T) (*Keyring, ringEntry) {
	t.Helper()
	skey, _, _, err := GenerateKey("svc-ring")
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := f_note.NewEd25519SignerVerifier(skey)
	if err != nil {
		t.Fatal(err)
	}
	e := ringEntry{id: "k1", notBefore: time.Unix(0, 0), signer: s}
	k := newKeyring("svc-ring", func() time.Time { return time.Unix(100, 0) })
	k.set([]ringEntry{e}, nil)
	return k, e
}

// A refused cutover (release) lets blocked callers go on with the old key and installs nothing; has answers for the
// keys the ring holds the private half of.
func TestSvcKeyringReleaseEndsAHoldWithoutANewKey(t *testing.T) {
	k, _ := svcRing(t)
	if !k.has("k1") || k.has("k2") {
		t.Fatal("has: the ring holds k1 and not k2")
	}
	k.hold()
	blocked := make(chan struct{}, 1)
	k.onBlocked = func() { // runs with the keyring mutex held: never block
		select {
		case blocked <- struct{}{}:
		default:
		}
	}
	done := make(chan error, 1)
	go func() { _, err := k.Sign([]byte("x\n")); done <- err }()
	// Sign without a pin must be seen waiting at the hold before it is released.
	select {
	case <-blocked:
	case <-done:
		t.Fatal("a Sign went through a hold")
	case <-time.After(5 * time.Second):
		t.Fatal("Sign did not reach the hold")
	}
	k.release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("after release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("release did not wake the waiter")
	}
	k.mu.Lock()
	held, n := k.held, len(k.entries)
	k.mu.Unlock()
	if held || n != 1 || k.has("k2") {
		t.Fatalf("held=%v entries=%d: release must install nothing", held, n)
	}
}

func svcCA(t *testing.T) (certPEM []byte, srv *httptest.Server) {
	t.Helper()
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), srv
}

// httpClient trusts only the CA file it reads, reuses its client while the file is unchanged, builds a new one when the
// file changes, and never follows a redirect (a redirect could carry the service-account token elsewhere).
func TestSvcSecretStoreHTTPClient(t *testing.T) {
	dir := t.TempDir()
	ca, srv := svcCA(t)
	caFile := filepath.Join(dir, "ca.crt")
	s := &SecretStore{CAFile: caFile}

	if _, err := s.httpClient(); err == nil {
		t.Fatal("a missing CA file was accepted")
	}
	if err := os.WriteFile(caFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.httpClient(); err == nil || !strings.Contains(err.Error(), "no CA certificate") {
		t.Fatalf("a CA file with no certificate: %v", err)
	}
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	c1, err := s.httpClient()
	if err != nil {
		t.Fatal(err)
	}
	if c2, _ := s.httpClient(); c2 != c1 {
		t.Fatal("an unchanged CA file built a new client")
	}
	// Trusts the server's certificate, does not follow its redirect.
	resp, err := c1.Get(srv.URL)
	if err != nil {
		t.Fatalf("a server signed by the CA file was refused: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("the redirect was followed: %d", resp.StatusCode)
	}
	if tr := c1.Transport.(*http.Transport); tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS minimum version not set")
	}
	// A different trust root must not trust that server.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "svc-other-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	c3, err := s.httpClient()
	if err != nil || c3 == c1 {
		t.Fatalf("a changed CA file kept the old client: %v", err)
	}
	if r, err := c3.Get(srv.URL); err == nil {
		r.Body.Close()
		t.Fatal("the new client trusted a server the new CA file does not name")
	}
}

// With no Do injected, call goes through httpClient: the token and CA come from the files, the request is authorised, and
// an unreadable token or CA is an error before anything is sent.
func TestSvcSecretStoreCallUsesItsFiles(t *testing.T) {
	var gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()
	dir := t.TempDir()
	caFile, tokFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &SecretStore{API: srv.URL, Namespace: "ns", Prefix: "p", TokenFile: tokFile, CAFile: caFile, Timeout: 5 * time.Second}
	if _, err := s.Get(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "service-account token") {
		t.Fatalf("no token file: %v", err)
	}
	if err := os.WriteFile(tokFile, []byte("tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), 1); err != ErrKeyStoreNotFound {
		t.Fatalf("a 404 is not found: %v", err)
	}
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("authorization %q", gotAuth)
	}
	s.CAFile = filepath.Join(dir, "missing")
	if _, err := s.Get(context.Background(), 1); err == nil {
		t.Fatal("a missing CA file did not fail Get")
	}
}
