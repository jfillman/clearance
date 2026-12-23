package authn

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func certRequest(uris []string, verified bool) *http.Request {
	leaf := &x509.Certificate{}
	for _, s := range uris {
		u, _ := url.Parse(s)
		leaf.URIs = append(leaf.URIs, u)
	}
	r := httptest.NewRequest("GET", "/x", nil)
	st := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	if verified {
		st.VerifiedChains = [][]*x509.Certificate{{leaf}}
	}
	r.TLS = st
	return r
}

func TestClientCertificateIdentity(t *testing.T) {
	const id = "spiffe://example.org/ns/a/sa/b"
	if _, ok, err := ClientCertificate(httptest.NewRequest("GET", "/x", nil)); ok || err != nil {
		t.Fatalf("plain http: %v %v", ok, err)
	}
	r := httptest.NewRequest("GET", "/x", nil)
	r.TLS = &tls.ConnectionState{}
	if _, ok, err := ClientCertificate(r); ok || err != nil {
		t.Fatalf("https with no certificate: %v %v", ok, err)
	}
	p, ok, err := ClientCertificate(certRequest([]string{id}, true))
	if err != nil || !ok || p.ID != id || p.Kind != KindClientCertificate || p.IsPerson() {
		t.Fatalf("%+v %v %v", p, ok, err)
	}
	for name, r := range map[string]*http.Request{
		"unverified chain": certRequest([]string{id}, false),
		"no URI SAN":       certRequest(nil, true),
		"two URI SANs":     certRequest([]string{id, id + "2"}, true),
		"person-shaped":    certRequest([]string{"user:alice"}, true),
		"no authority":     certRequest([]string{"spiffe:///x"}, true),
		"userinfo":         certRequest([]string{"https://u@host/x"}, true),
		"query":            certRequest([]string{id + "?x=1"}, true),
		"empty query":      certRequest([]string{id + "?"}, true),
		"fragment":         certRequest([]string{id + "#x"}, true),
		"user scheme":      certRequest([]string{"user://alice"}, true),
		"github scheme":    certRequest([]string{"github://x/y"}, true),
		"USER scheme":      certRequest([]string{"USER://alice"}, true),
		"gitlab scheme":    certRequest([]string{"gitlab://x/y"}, true),
		"https scheme":     certRequest([]string{"https://x/y"}, true),
	} {
		if _, ok, err := ClientCertificate(r); !ok || err == nil {
			t.Errorf("%s: accepted (ok=%v err=%v)", name, ok, err)
		}
	}
}
