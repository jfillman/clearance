package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// firstWriteOnly lets a TLS client send its ClientHello and nothing after it.
type firstWriteOnly struct {
	net.Conn
	writes int
}

var errStalled = errors.New("stalled on purpose")

func (c *firstWriteOnly) Write(b []byte) (int, error) {
	c.writes++
	if c.writes > 1 {
		return 0, errStalled
	}
	return c.Conn.Write(b)
}

// Clients that stall in the TLS handshake do not hold up another client, and the listener closes them at its
// connection timeout.
func TestAStalledTLSHandshakeDoesNotBlockOtherClients(t *testing.T) {
	// Far longer than a handshake and a Check take on a loaded runner: the good client must finish inside it, while the
	// stalled ones are still open.
	const handshakeTimeout = 15 * time.Second

	certPEM, keyPEM, _ := issue(t, nil, nil, &x509.Certificate{Subject: pkix.Name{CommonName: "srv"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign})
	dir := t.TempDir()
	cfg := config{tlsCert: filepath.Join(dir, "c"), tlsKey: filepath.Join(dir, "k")}
	for p, b := range map[string][]byte{cfg.tlsCert: certPEM, cfg.tlsKey: keyPEM} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	creds, err := serverCreds(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	adm := newAdmission(4, 2*time.Second, slog.Default())
	gs := newGRPCServer(creds, adm, grpc.ConnectionTimeout(handshakeTimeout))
	authv3.RegisterAuthorizationServer(gs, server(&fakeCore{answer: func(Evaluation) (*Answer, error) {
		return answer(true, "1", "", "", ""), nil
	}}))
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(adm.listen(lis)) }()
	defer gs.Stop()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	clientTLS := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}}

	// Dialled before the good client, so the listener accepts them first.
	dialRaw := func() net.Conn {
		c, err := net.Dial("tcp", lis.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	silent := dialRaw() // never sends a ClientHello
	partial := dialRaw()
	// A handshake record header that promises 256 bytes, and only the first of them.
	if _, err := partial.Write([]byte{0x16, 0x03, 0x01, 0x01, 0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	unfinished := dialRaw() // sends a ClientHello, reads the server's answer (certificate included), never finishes
	if err := unfinished.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := tls.Client(&firstWriteOnly{Conn: unfinished}, clientTLS.Clone()).Handshake(); !errors.Is(err, errStalled) {
		t.Fatalf("the unfinished handshake did not reach the client's second flight (is the listener waiting on an earlier stalled one?): %v", err)
	}
	stalled := map[string]net.Conn{"silent": silent, "partial ClientHello": partial, "unfinished": unfinished}

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := authv3.NewAuthorizationClient(conn).Check(ctx, fixture(t, "mcp-tools-call")); err != nil {
		t.Fatalf("Check beside stalled handshakes: %v", err)
	}

	// Still open: the Check did not have to wait for the listener to give up on them.
	for name, c := range stalled {
		if err := c.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, c); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: closed before the good client's Check returned: %v", name, err)
		}
	}
	// And then closed by the listener: an end of stream or a reset, not our own deadline.
	for name, c := range stalled {
		if err := c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: the listener did not close the stalled connection", name)
		}
	}
}
