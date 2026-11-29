package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/grc"
)

const (
	cid    = "mock-client"
	secret = "mock-secret-value"
)

func get(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// The real clearance-grc Vanta client pushes to the mock over https (no loopback exemption), the inspection endpoint
// shows the item with its link back, and every answer says it is a mock.
func TestGRCClientPushesAndTheMockShowsTheItemAndItsLink(t *testing.T) {
	srv := httptest.NewTLSServer(Handler(cid, secret))
	defer srv.Close()
	sec := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(sec, []byte(secret+"\n"), 0o600)
	v, err := grc.NewVanta(srv.URL, cid, sec, "res-evidence", "res-report", grc.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	link := "https://clearance.example.com/changes/chg-1"
	err = v.PushEvidence(context.Background(), []grc.Item{{ID: "clearance-change-chg-1", Title: "Change chg-1", Link: link, Props: map[string]any{"tier": 2, "state": "cleared"}}})
	if err != nil {
		t.Fatal(err)
	}
	resp, body := get(t, srv.Client(), srv.URL+"/mock/resources")
	if resp.Header.Get("X-Mock") != Marker || resp.StatusCode != 200 {
		t.Fatalf("status %d, X-Mock %q", resp.StatusCode, resp.Header.Get("X-Mock"))
	}
	var out struct {
		Mock      string
		NotVanta  bool
		Puts      int
		Accepted  map[string]int
		Resources map[string]map[string]struct {
			DisplayName, ExternalURL string
			CustomProperties         map[string]any
		}
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	it := out.Resources["res-evidence"]["clearance-change-chg-1"]
	if out.Mock != Marker || !out.NotVanta || out.Puts != 1 || out.Accepted["res-evidence"] != 1 || it.ExternalURL != link || it.DisplayName != "Change chg-1" || it.CustomProperties["state"] != "cleared" {
		t.Fatalf("inspection: %s", body)
	}
	// ?resourceId= narrows; the secret is never in the listing
	_, one := get(t, srv.Client(), srv.URL+"/mock/resources?resourceId=res-report")
	if strings.Contains(one, "clearance-change-chg-1") || strings.Contains(body, secret) {
		t.Fatalf("filter or secret: %s", one)
	}
	// a second push is a full replace: what is missing is gone
	if err := v.PushEvidence(context.Background(), []grc.Item{{ID: "clearance-change-chg-2", Title: "Change chg-2", Link: "https://clearance.example.com/changes/chg-2"}}); err != nil {
		t.Fatal(err)
	}
	_, body = get(t, srv.Client(), srv.URL+"/mock/resources")
	if strings.Contains(body, "chg-1") || !strings.Contains(body, "chg-2") {
		t.Fatalf("not a full replace: %s", body)
	}
}

func TestWrongCredentialsAreRefusedAndNotEchoed(t *testing.T) {
	srv := httptest.NewTLSServer(Handler(cid, secret))
	defer srv.Close()
	resp, err := srv.Client().Post(srv.URL+"/oauth/token", "application/json",
		strings.NewReader(`{"grant_type":"client_credentials","client_id":"`+cid+`","client_secret":"guess-123","scope":"vanta-api.all:write"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 401 || strings.Contains(string(b), "guess-123") || resp.Header.Get("X-Mock") != Marker {
		t.Fatalf("%d %s %q", resp.StatusCode, b, resp.Header.Get("X-Mock"))
	}
	// an unauthenticated PUT is refused
	req, _ := http.NewRequest("PUT", srv.URL+"/v1/resources/custom_resource", strings.NewReader(`{}`))
	r2, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 401 {
		t.Fatalf("unauthenticated PUT: %d", r2.StatusCode)
	}
}

func TestInspectionIsReadOnly(t *testing.T) {
	srv := httptest.NewTLSServer(Handler(cid, secret))
	defer srv.Close()
	req, _ := http.NewRequest("DELETE", srv.URL+"/mock/resources", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("a write verb answered 200 on the inspection endpoint")
	}
}

func selfSigned(t *testing.T, dir string) (cert, key string, pool *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mock"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	c, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return
}

func TestRunRefusesIncompleteConfigAndServesOnlyTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := selfSigned(t, dir)
	sec := filepath.Join(dir, "secret")
	os.WriteFile(sec, []byte(secret), 0o600)
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	full := map[string]string{"CLEARANCE_VANTA_MOCK_CLIENT_ID": cid, "CLEARANCE_VANTA_MOCK_CLIENT_SECRET_FILE": sec,
		"CLEARANCE_VANTA_MOCK_TLS_CERT_FILE": cert, "CLEARANCE_VANTA_MOCK_TLS_KEY_FILE": key, "CLEARANCE_VANTA_MOCK_LISTEN": "127.0.0.1:0"}
	for _, drop := range []string{"CLEARANCE_VANTA_MOCK_CLIENT_ID", "CLEARANCE_VANTA_MOCK_CLIENT_SECRET_FILE", "CLEARANCE_VANTA_MOCK_TLS_CERT_FILE", "CLEARANCE_VANTA_MOCK_TLS_KEY_FILE"} {
		m := map[string]string{}
		for k, v := range full {
			if k != drop {
				m[k] = v
			}
		}
		var se bytes.Buffer
		if code := run(context.Background(), nil, env(m), io.Discard, &se); code != 2 || !strings.Contains(se.String(), "required") {
			t.Errorf("without %s: exit %d, %q", drop, code, se.String())
		}
	}
	// a missing secret file and a bad certificate are refused, the secret never printed
	bad := map[string]string{}
	for k, v := range full {
		bad[k] = v
	}
	bad["CLEARANCE_VANTA_MOCK_TLS_KEY_FILE"] = sec
	var se bytes.Buffer
	if code := run(context.Background(), nil, env(bad), io.Discard, &se); code != 2 || strings.Contains(se.String(), secret) {
		t.Errorf("bad key: exit %d, %q", code, se.String())
	}
	var so bytes.Buffer
	if run(context.Background(), []string{"version"}, env(full), &so, io.Discard) != 0 || !strings.Contains(so.String(), "test double") {
		t.Errorf("version: %q", so.String())
	}
}

// run serves https from the mounted certificate (the client verifies it against its CA), and answers X-Mock on it.
func TestRunServesHTTPS(t *testing.T) {
	dir := t.TempDir()
	cert, key, pool := selfSigned(t, dir)
	sec := filepath.Join(dir, "secret")
	os.WriteFile(sec, []byte(secret), 0o600)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	m := map[string]string{"CLEARANCE_VANTA_MOCK_CLIENT_ID": cid, "CLEARANCE_VANTA_MOCK_CLIENT_SECRET_FILE": sec,
		"CLEARANCE_VANTA_MOCK_TLS_CERT_FILE": cert, "CLEARANCE_VANTA_MOCK_TLS_KEY_FILE": key, "CLEARANCE_VANTA_MOCK_LISTEN": addr}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, func(k string) string { return m[k] }, io.Discard, io.Discard) }()
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	var resp *http.Response
	var err error
	for i := 0; i < 50; i++ {
		if resp, err = c.Get("https://" + addr + "/healthz"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Mock") != Marker {
		t.Fatalf("%d %q", resp.StatusCode, resp.Header.Get("X-Mock"))
	}
	if r, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + addr + "/healthz"); err == nil && r.StatusCode == 200 {
		t.Fatal("plain http answered 200")
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// One request to the inspection endpoint is one snapshot: while PUTs land concurrently, the accepted count and the held set
// always agree (the set holds as many items as the PUT that made the count said).
func TestInspectionIsOneConsistentSnapshot(t *testing.T) {
	srv := httptest.NewTLSServer(Handler(cid, secret))
	defer srv.Close()
	tok := func() string {
		r, err := srv.Client().Post(srv.URL+"/oauth/token", "application/json",
			strings.NewReader(`{"grant_type":"client_credentials","client_id":"`+cid+`","client_secret":"`+secret+`","scope":"vanta-api.all:write"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var o struct {
			AccessToken string `json:"access_token"`
		}
		json.NewDecoder(r.Body).Decode(&o)
		if r.StatusCode != 200 || o.AccessToken == "" {
			t.Fatalf("token mint: %d", r.StatusCode)
		}
		return o.AccessToken
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// PUT number n holds exactly n items, so accepted == len(items) whenever the view is consistent.
		for n := 1; n <= 60; n++ {
			var items []string
			for i := 0; i < n; i++ {
				items = append(items, `{"displayName":"d","uniqueId":"u`+strconv.Itoa(i)+`","externalUrl":"https://clearance.example.com/changes/c"}`)
			}
			req, _ := http.NewRequest("PUT", srv.URL+"/v1/resources/custom_resource", strings.NewReader(`{"resourceId":"r","resources":[`+strings.Join(items, ",")+`]}`))
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "application/json")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("PUT %d: status %d", n, resp.StatusCode)
				return
			}
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		_, body := get(t, srv.Client(), srv.URL+"/mock/resources")
		var out struct {
			Accepted  map[string]int
			Resources map[string]map[string]any
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if out.Accepted["r"] != len(out.Resources["r"]) {
			t.Fatalf("accepted %d but %d items held: two reads, not one snapshot", out.Accepted["r"], len(out.Resources["r"]))
		}
	}
	_, body := get(t, srv.Client(), srv.URL+"/mock/resources")
	var fin struct{ Accepted map[string]int }
	if err := json.Unmarshal([]byte(body), &fin); err != nil || fin.Accepted["r"] != 60 {
		t.Fatalf("after the writer finished, accepted = %v (err %v), want 60", fin.Accepted, err)
	}
}
