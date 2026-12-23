package server_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/tlsutil"
	"github.com/jfillman/clearance/internal/tlsutil/tlstest"
)

// Client-certificate authentication on the core's listener (GW-5, ADR 0009 decision 2). These tests run the real TLS
// listener of internal/tlsutil in front of the core's handler and dial it with throwaway certificates.

const (
	certGateway = "spiffe://gateways.example/ns/edge/sa/hub"
	certOther   = "spiffe://gateways.example/ns/edge/sa/stranger"
)

type certFixture struct {
	*fixture
	addr     string
	serverCA *tlstest.CA
	clientCA *tlstest.CA
}

func newCertFixture(t *testing.T) *certFixture {
	t.Helper()
	dir := t.TempDir()
	for name, doc := range map[string]string{"bot": botYAML, "twin": twinYAML} {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := server.ParseProviders(`[{"name": "hub", "version": "1.0.0", "principals": ["` + certGateway + `"], "profile": "foreign",
	  "subjects": ["spiffe://example.org/ns/agents/sa/*"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.AgentsDir = ps, dir
	f := newFixture(t, cfg)
	serverCA, clientCA := tlstest.NewCA(t, "server"), tlstest.NewCA(t, "clients")
	crt, key := serverCA.WriteServer(t, dir)
	ln, err := tlsutil.Listener{Addr: "127.0.0.1:0", CertFile: crt, KeyFile: key, ClientCAFile: clientCA.WriteFile(t, dir, "client-ca.pem")}.Listen()
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f.core.Server.Handler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &certFixture{fixture: f, addr: ln.Addr().String(), serverCA: serverCA, clientCA: clientCA}
}

// post sends the foreign evaluation over https with the client certificate (if any), the bearer token (if any) and the
// extra headers, and returns the status and decoded body. A handshake failure is returned as the error.
func (c *certFixture) post(cert *tls.Certificate, bearer string, hdr map[string]string) (int, map[string]any, error) {
	cfg := c.serverCA.ClientConfig()
	if cert != nil {
		cfg = c.serverCA.ClientConfig(*cert)
	}
	raw, _ := json.Marshal(foreignCall(botSpiffeID, "chat.recv", nil))
	req, _ := http.NewRequest("POST", "https://"+c.addr+"/access/v1/evaluation", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	return resp.StatusCode, body, nil
}

func (c *certFixture) leaf(t *testing.T, uris ...string) *tls.Certificate {
	t.Helper()
	cert := c.clientCA.Issue(t, tlstest.Leaf{URIs: uris})
	return &cert
}

func TestACertificateWhoseURISANMatchesAProviderIsAcceptedAndRecorded(t *testing.T) {
	c := newCertFixture(t)
	status, body, err := c.post(c.leaf(t, certGateway), "", nil)
	if err != nil || status != 200 || body["decision"] != true {
		t.Fatalf("%v %d %v", err, status, body)
	}
	r := lastForeign(t, c.fixture)
	if caller := r["caller"].(map[string]any); caller["provider"] != "hub" || caller["principal"] != certGateway {
		t.Fatalf("the record names %v, want the certificate's URI SAN", r["caller"])
	}
	if r["principal"] != botSpiffeID || r["agent"] != "bot" {
		t.Fatalf("the asserted agent changed: %v", r)
	}
}

func TestAValidCertificateThatMatchesNoProviderIsDenied(t *testing.T) {
	c := newCertFixture(t)
	status, body, err := c.post(c.leaf(t, certOther), "", nil)
	if err != nil || status != 403 || !strings.Contains(body["error"].(string), "not a registered provider") {
		t.Fatalf("%v %d %v", err, status, body)
	}
	if n := len(c.records()); n != 0 {
		t.Fatalf("%d records written for a caller that is no provider", n)
	}
}

func TestACertificateFromAnotherCAFailsTheHandshake(t *testing.T) {
	c := newCertFixture(t)
	foreign := tlstest.NewCA(t, "other").Issue(t, tlstest.Leaf{URIs: []string{certGateway}})
	if status, _, err := c.post(&foreign, "", nil); err == nil {
		t.Fatalf("answered %d", status)
	}
	expired := c.clientCA.Issue(t, tlstest.Leaf{URIs: []string{certGateway}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})
	if status, _, err := c.post(&expired, "", nil); err == nil {
		t.Fatalf("an expired certificate was answered %d", status)
	}
	// There is no fallback to a token: a bad certificate with a good token is still refused at the handshake.
	if status, _, err := c.post(&foreign, certGateway, nil); err == nil {
		t.Fatalf("a bad certificate with a bearer token was answered %d", status)
	}
}

func TestACertificateWithNoURISANOrTwoIsRefused(t *testing.T) {
	c := newCertFixture(t)
	for name, uris := range map[string][]string{"none": nil, "two": {certGateway, certOther},
		"not an absolute URI with an authority": {"user:admin"}, "a bare path": {"ns/sa"}} {
		status, body, err := c.post(c.leaf(t, uris...), "", nil)
		if err != nil || status != 401 || body["error"] != "client certificate not accepted" {
			t.Errorf("%s: %v %d %v", name, err, status, body)
		}
	}
	// A bearer token does not rescue it: a certificate that was presented and is bad is refused, not set aside.
	if status, _, err := c.post(c.leaf(t, certGateway, certOther), certGateway, nil); err != nil || status != 401 {
		t.Errorf("a two-URI certificate with a token: %v %d, want 401", err, status)
	}
}

func TestABearerCallerWithoutACertificateStillWorks(t *testing.T) {
	c := newCertFixture(t)
	status, body, err := c.post(nil, certGateway, nil)
	if err != nil || status != 200 || body["decision"] != true {
		t.Fatalf("%v %d %v", err, status, body)
	}
	if status, _, _ := c.post(nil, "", nil); status != 401 {
		t.Fatalf("no credential at all: %d, want 401", status)
	}
}

func TestNoHeaderCanAssertACertificateIdentity(t *testing.T) {
	c := newCertFixture(t)
	hdr := map[string]string{"X-Forwarded-Client-Cert": "URI=" + certGateway, "X-Client-Cert": certGateway, "X-SSL-Client-SAN": certGateway,
		"X-Client-Id": certGateway, "X-Forwarded-Client-Dn": certGateway, "X-Remote-User": certGateway}
	if status, _, err := c.post(nil, "", hdr); err != nil || status != 401 {
		t.Fatalf("a header with no certificate: %v %d, want 401", err, status)
	}
	// With a certificate of another identity, the headers change nothing: the certificate decides.
	if status, _, err := c.post(c.leaf(t, certOther), "", hdr); err != nil || status != 403 {
		t.Fatalf("a header beside a stranger's certificate: %v %d, want 403", err, status)
	}
}

func TestAClientCertificateIsIgnoredOnThePlainListener(t *testing.T) {
	c := newCertFixture(t)
	// The fixture's own httptest server is plain http: there is no TLS state, so no identity can come from one.
	if a := c.do("POST", "/access/v1/evaluation", "", foreignCall(botSpiffeID, "chat.recv", nil)); a.status != 401 {
		t.Fatalf("plain http with no token: %d", a.status)
	}
}
