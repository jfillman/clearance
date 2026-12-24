package web

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// tlsUpstream is an https server whose certificate is signed by no public root (httptest's own).
func tlsUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(s.Close)
	return s
}

func caFileOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// CLEARANCE_CA_FILE is for the calls to the api and the core: with it the read and the write reach an https upstream
// signed by a private CA; without it they are refused (502); the gateway, whose URL is https too, never trusts it.
func TestCAFileIsUsedForTheAPIAndTheCoreOnly(t *testing.T) {
	up := tlsUpstream(t)
	calls := func(t *testing.T, caFile string) (read, write, gateway int) {
		e := newEnv(t, func(c *Config, _ *Options) {
			c.APIURL, c.CoreURL, c.GatewayURL, c.CAFile = up.URL, up.URL, up.URL, caFile
		})
		si := e.signIn()
		read = e.do("GET", "/api/read/v1/changes", nil, "").Code
		write = e.write(si, "/api/write/v1/changes/c1/clear", `{}`).Code
		gateway = e.do("GET", "/api/gateway/v1/x", nil, "").Code
		return
	}
	if r, w, g := calls(t, ""); r != 502 || w != 502 || g != 502 {
		t.Errorf("without the CA file: read %d, write %d, gateway %d; want 502 for each", r, w, g)
	}
	if r, w, g := calls(t, caFileOf(t, up)); r != 200 || w != 200 || g != 502 {
		t.Errorf("with the CA file: read %d, write %d, gateway %d; want 200, 200 and 502", r, w, g)
	}
}

func TestACAFileThatIsNotACertificateRefusesToStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{PublicURL: testPublic, Issuer: "https://idp", ClientID: "c", ClientSecretFile: "unused",
		APIURL: "https://a", CoreURL: "https://c", CAFile: p}
	if _, err := New(cfg, nil, Options{Secret: "s", Static: nil}); err == nil {
		t.Error("an unreadable CA file was accepted")
	}
}

func TestCAFileIsReadFromTheEnvironment(t *testing.T) {
	c, err := FromEnv(func(k string) string {
		if k == "CLEARANCE_CA_FILE" {
			return "/etc/clearance-ca/ca.crt"
		}
		return ""
	})
	if err != nil || c.CAFile != "/etc/clearance-ca/ca.crt" {
		t.Fatalf("%q %v", c.CAFile, err)
	}
}
