package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, tmpl *x509.Certificate) (certPEM, keyPEM []byte, c tls.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	parent, pk := tmpl, any(k)
	if ca != nil {
		parent, pk = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	c, _ = tls.X509KeyPair(certPEM, keyPEM)
	return
}

// A gateway that connects over mTLS has its certificate identity recorded as claimed; one without a certificate is refused.
func TestTheGatewaysCertificateIdentityComesFromMTLS(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), Subject: pkix.Name{CommonName: "ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(der)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := t.TempDir()
	srvCert, srvKey, _ := issue(t, ca, caKey, &x509.Certificate{Subject: pkix.Name{CommonName: "srv"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	uri, _ := url.Parse("spiffe://example.org/ns/gateway/sa/envoy")
	_, _, cli := issue(t, ca, caKey, &x509.Certificate{Subject: pkix.Name{CommonName: "envoy"}, URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	write := func(n string, b []byte) string { p := filepath.Join(dir, n); os.WriteFile(p, b, 0o600); return p }
	cfg := config{tlsCert: write("c", srvCert), tlsKey: write("k", srvKey), clientCA: write("ca", caPEM)}
	creds, err := serverCreds(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	core := &fakeCore{answer: func(Evaluation) (*Answer, error) { return answer(true, "1", "", "", ""), nil }}
	gs := grpc.NewServer(creds)
	authv3.RegisterAuthorizationServer(gs, server(core))
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	go gs.Serve(lis)
	defer gs.Stop()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	dial := func(certs []tls.Certificate) (*grpc.ClientConn, error) {
		return grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: certs, ServerName: "127.0.0.1"})))
	}
	conn, err := dial([]tls.Certificate{cli})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := authv3.NewAuthorizationClient(conn).Check(ctx, fixture(t, "mcp-tools-call")); err != nil {
		t.Fatal(err)
	}
	if got := core.got[0].Context.Gateway; got != "spiffe://example.org/ns/gateway/sa/envoy" {
		t.Errorf("gateway identity %q", got)
	}
	bare, err := dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bare.Close()
	if _, err := authv3.NewAuthorizationClient(bare).Check(ctx, fixture(t, "mcp-tools-call")); err == nil {
		t.Error("a gateway with no certificate was served")
	}
	if len(core.got) != 1 {
		t.Errorf("the core was asked %d times", len(core.got))
	}
}
