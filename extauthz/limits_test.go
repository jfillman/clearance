package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// serveLimited serves core on the adapter's own gRPC server, and returns one client connection to it.
func serveLimited(t *testing.T, core Decider) authv3.AuthorizationClient {
	t.Helper()
	client, _ := serveBounded(t, core, newAdmission(4*maxConcurrentStreams, 2*time.Second, slog.Default()))
	return client
}

// serveBounded is serveLimited with its admission bound named, and returns the listener's address too.
func serveBounded(t *testing.T, core Decider, a *admission) (authv3.AuthorizationClient, string) {
	t.Helper()
	gs := newGRPCServer(grpc.Creds(nil), a)
	// The tests here hold calls in flight and end them themselves. With server's one second, a slow machine (a CI runner
	// with the race detector) ends them first.
	s := server(core)
	s.Timeout = time.Minute
	authv3.RegisterAuthorizationServer(gs, s)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gs.Serve(a.listen(lis))
	t.Cleanup(gs.Stop)
	return dial(t, lis.Addr().String()), lis.Addr().String()
}

// dial is one more client connection to a listener.
func dial(t *testing.T, addr string) authv3.AuthorizationClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return authv3.NewAuthorizationClient(conn)
}

func TestABodyOverMaxBodyIsDecidedAsCutAndAHugeMessageIsRefused(t *testing.T) {
	core := &fakeCore{answer: func(Evaluation) (*Answer, error) { return answer(false, "1", "args-truncated", "", ""), nil }}
	client := serveLimited(t, core)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req := fixture(t, "mcp-tools-call")
	req.Attributes.Request.Http.Body = strings.Repeat("x", maxBody+1)
	if _, err := client.Check(ctx, req); err != nil {
		t.Fatalf("a body just over maxBody did not arrive: %v", err)
	}
	if len(core.got) != 1 || !core.got[0].Action.Properties.ArgsTruncated {
		t.Fatalf("not decided as cut: %+v", core.got)
	}
	req.Attributes.Request.Http.Body = strings.Repeat("x", maxRecvMsgSize)
	if _, err := client.Check(ctx, req); status.Code(err) != codes.ResourceExhausted {
		t.Errorf("a message over the receive limit: %v", err)
	}
	if len(core.got) != 1 {
		t.Errorf("the core was asked %d times", len(core.got))
	}
}

// heldCore holds every evaluation until released, and counts them.
type heldCore struct {
	mu      sync.Mutex
	entered int
	release chan struct{}
}

func (h *heldCore) Evaluate(ctx context.Context, _ Evaluation) (*Answer, error) {
	h.mu.Lock()
	h.entered++
	h.mu.Unlock()
	select {
	case <-h.release:
		return answer(true, "1", "", "", ""), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *heldCore) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.entered
}

func TestOneConnectionHasABoundedNumberOfCallsAtOnce(t *testing.T) {
	core := &heldCore{release: make(chan struct{})}
	client := serveLimited(t, core)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req := fixture(t, "mcp-tools-call")
	const calls = maxConcurrentStreams + 8
	// One call first, so the server's settings have reached the client before the rest open their streams.
	errs := make(chan error, calls)
	call := func() { _, err := client.Check(ctx, req); errs <- err }
	go call()
	for core.count() < 1 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	for range calls - 1 {
		go call()
	}
	for core.count() < maxConcurrentStreams && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := core.count(); got != maxConcurrentStreams {
		t.Errorf("%d calls at once, want %d", got, maxConcurrentStreams)
	}
	close(core.release)
	for range calls {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func TestARenewedListenerCertificateIsServedWithoutARestart(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "ca"}}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	write := func(cn string) {
		crt, key, _ := issue(t, ca, caKey, &x509.Certificate{Subject: pkix.Name{CommonName: cn}})
		if err := os.WriteFile(certFile, crt, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := &certFiles{certFile: certFile, keyFile: keyFile, log: slog.Default()}
	served := func() string {
		c, err := f.load()
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf.Subject.CommonName
	}
	if _, err := f.load(); err == nil {
		t.Fatal("a missing pair was accepted at start")
	}
	write("first")
	if got := served(); got != "first" {
		t.Errorf("served %q", got)
	}
	write("second")
	if got := served(); got != "second" {
		t.Errorf("after renewal served %q", got)
	}
	if err := os.WriteFile(keyFile, []byte("half written"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := served(); got != "second" {
		t.Errorf("with an unreadable key served %q", got)
	}
}

func TestACutBodyWithUnknownSizeIsMarkedTruncated(t *testing.T) {
	whole := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"catalog.read"}}`
	full := whole + strings.Repeat(" ", maxBody-len(whole))
	for _, tc := range []struct {
		name, path, body string
		size             int64
		truncated        bool
	}{
		{"complete, unknown size", "/mcp", whole, -1, false},
		{"cut, unknown size", "/mcp", whole[:len(whole)-10], -1, true},
		{"cut model call, unknown size", "/v1/messages", `{"model":"m","messages":[{"content":"ab`, -1, true},
		{"at the limit, unknown size", "/mcp", full, -1, true},
		{"at the limit, known size", "/mcp", full, int64(maxBody), false},
		{"not JSON, unknown size", "/mcp", "hello", -1, false},
		{"no body, unknown size", "/mcp", "", -1, false},
		{"complete, size unset", "/mcp", whole, 0, false},
		{"cut, size unset", "/mcp", whole[:len(whole)-10], 0, true},
		{"cut model call, size unset", "/v1/messages", `{"model":"m","messages":[{"content":"ab`, 0, true},
		{"at the limit, size unset", "/mcp", full, 0, true},
		{"no body, size unset", "/mcp", "", 0, false},
		{"known size longer than the body", "/mcp", whole, int64(len(whole)) + 1, true},
	} {
		req := fixture(t, "mcp-tools-call")
		h := req.Attributes.Request.Http
		h.Path, h.Body, h.Size = tc.path, tc.body, tc.size
		delete(h.Headers, "content-length")
		ev := Map(req, "", settings)
		if ev.Action.Properties.ArgsTruncated != tc.truncated {
			t.Errorf("%s: args_truncated %v, want %v", tc.name, ev.Action.Properties.ArgsTruncated, tc.truncated)
		}
		if tc.truncated && tc.path == "/mcp" && (ev.Action.Name != unknownAction || len(ev.Action.Properties.Args) != 0) {
			t.Errorf("%s: a cut call was mapped: %+v", tc.name, ev.Action)
		}
	}
}
