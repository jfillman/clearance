package web

import (
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

// CLEARANCE_OIDC_CA_FILE is for the calls to the IdP: with it the discovery document and the keys come from a server of a
// private CA. The core's and the api's CA does not vouch for the IdP, nor the IdP's for them.
func TestIssuerCAFileIsUsedForTheIdPOnly(t *testing.T) {
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"issuer":"`+idp.URL+`","authorization_endpoint":"`+idp.URL+`/a","token_endpoint":"`+idp.URL+`/t","jwks_uri":"`+idp.URL+`/k"}`)
	}))
	t.Cleanup(idp.Close)
	ca := caFileOf(t, idp)
	server := func(set func(*Config)) *Server {
		cfg := Config{PublicURL: testPublic, Issuer: idp.URL, ClientID: "c", ClientSecretFile: "unused", APIURL: idp.URL, CoreURL: idp.URL}
		set(&cfg)
		s, err := New(cfg, slog.New(slog.DiscardHandler), Options{Secret: "s"})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := server(func(c *Config) { c.CAFile = ca }).idpFor(t.Context()); err == nil {
		t.Error("the CA of the core and the api was trusted for the IdP")
	}
	s := server(func(c *Config) { c.IssuerCAFile = ca })
	p, err := s.idpFor(t.Context())
	if err != nil {
		t.Fatalf("with the IdP's CA: %v", err)
	}
	if _, err := p.keys.Client.Get(p.d.JWKSURI); err != nil {
		t.Errorf("the keys: %v", err)
	}
	if _, err := exchange(t.Context(), s.hc, p.d, "c", "s", "r", "code", "v"); err == nil || !strings.Contains(err.Error(), "returned no id_token") {
		t.Errorf("the token endpoint: %v", err) // it answers, with no token
	}
	req, _ := http.NewRequest("GET", idp.URL, nil)
	for _, to := range []string{"/api/read/", "/api/write/"} {
		if _, err := s.proxies[to].rp.Transport.RoundTrip(req); err == nil {
			t.Errorf("the IdP's CA was trusted for %s", to)
		}
	}
}

func TestAnIssuerCAFileThatIsNotACertificateRefusesToStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := FromEnv(func(k string) string { return map[string]string{"CLEARANCE_OIDC_CA_FILE": p}[k] })
	if err != nil || c.IssuerCAFile != p {
		t.Fatalf("%q %v", c.IssuerCAFile, err)
	}
	c.PublicURL, c.Issuer, c.ClientID, c.ClientSecretFile, c.APIURL, c.CoreURL = testPublic, "https://idp", "c", "unused", "https://a", "https://c"
	if _, err := New(c, nil, Options{Secret: "s"}); err == nil || !strings.HasPrefix(err.Error(), "CLEARANCE_OIDC_CA_FILE") {
		t.Errorf("%v", err)
	}
}
