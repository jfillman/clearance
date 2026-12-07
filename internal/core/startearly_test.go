package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/store/storetest"
)

var earlyDBN atomic.Int64

func earlyDSN(t *testing.T) string {
	t.Helper()
	admin := os.Getenv("CLEARANCE_TEST_DSN")
	if admin == "" {
		t.Skip("CLEARANCE_TEST_DSN not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("clr_core_early_%d_%d", os.Getpid(), earlyDBN.Add(1))
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		conn.Close(ctx)
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func seedChain(t *testing.T, dsn string, n int) {
	t.Helper()
	s, err := pg.Open(context.Background(), dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < n; i++ {
		if err := s.Atomic(context.Background(), func(tx store.Tx) error {
			_, err := tx.Append(context.Background(), store.Event{"tool": "t", "i": i}, storetest.Writer)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func get(addr, path string) (int, []byte, error) {
	resp, err := http.Get("http://" + addr + path)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// A core on a chain that is still verifying listens at once: /healthz is 200, /readyz is 503 with the progress, and every
// other route is 503. The verification is held in the progress callback while those are probed, so the probes cannot race
// its end; once it is released the full handler takes over on the same port.
func TestRunListensWhileTheChainVerifies(t *testing.T) {
	dsn := earlyDSN(t)
	const records = 200
	seedChain(t, dsn, records)
	addr := freeAddr(t)
	cfg := Config{DSN: dsn, Listen: addr, Auth: DevAuthenticator(), Version: "test", ExpireEvery: time.Hour, VerifyBatch: 10}
	held := make(chan struct{})    // closed when verification has reached a batch boundary and is held
	release := make(chan struct{}) // closed to let it finish
	var once sync.Once
	cfg.VerifyProgress = func(v, _ int64) {
		if v >= 30 {
			once.Do(func() { close(held) })
			<-release
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil) }()

	select {
	case <-held:
	case <-time.After(60 * time.Second):
		t.Fatal("verification never reached the hold")
	}
	code, body, err := get(addr, "/readyz")
	if err != nil || code != 503 {
		t.Fatalf("readyz while held: %d %s %v", code, body, err)
	}
	var r struct {
		State    string `json:"state"`
		Verified *int64 `json:"verified"`
		Of       *int64 `json:"of"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err, string(body))
	}
	if r.State != "verifying" || r.Verified == nil || r.Of == nil || *r.Of != records || *r.Verified < 30 || *r.Verified >= records {
		t.Fatalf("progress body while held: %s", body)
	}
	if hc, _, err := get(addr, "/healthz"); err != nil || hc != 200 {
		t.Fatalf("healthz while verifying: %d %v", hc, err)
	}
	if c, _, _ := get(addr, "/v1/version"); c != 503 {
		t.Fatalf("an API route answered %d while the chain verifies", c)
	}

	close(release)
	deadline := time.Now().Add(60 * time.Second)
	for {
		if c, b, err := get(addr, "/readyz"); err == nil && c == 200 && strings.Contains(string(b), `"ok":true`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never became ready after the release")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The full handler answers the API route: it asks for a bearer token (401) instead of the early 503.
	if c, b, err := get(addr, "/v1/version"); err != nil || c != 401 {
		t.Fatalf("an API route after the handoff: %d %s %v", c, b, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// A stop during verification closes the listener and returns without error.
func TestRunStopsCleanlyDuringVerification(t *testing.T) {
	dsn := earlyDSN(t)
	seedChain(t, dsn, 100)
	addr := freeAddr(t)
	cfg := Config{DSN: dsn, Listen: addr, Auth: DevAuthenticator(), Version: "test", VerifyBatch: 5}
	cfg.VerifyProgress = func(int64, int64) { time.Sleep(100 * time.Millisecond) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil) }()
	for i := 0; ; i++ {
		if c, _, err := get(addr, "/readyz"); err == nil && c == 503 {
			break
		}
		if i > 500 {
			t.Fatal("never listened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop during verification")
	}
	if _, _, err := get(addr, "/healthz"); err == nil {
		t.Fatal("still listening")
	}
}

// The swap is race-free: requests in flight while the handler changes each get a whole answer.
func TestSwapHandlerIsRaceFree(t *testing.T) {
	var sw SwapHandler
	a := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "a") })
	b := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "b") })
	sw.Set(a)
	stop := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				sw.Set(b)
			} else {
				sw.Set(a)
			}
		}
	}()
	defer close(stop)
	for i := 0; i < 2000; i++ {
		rec := &recorder{}
		sw.ServeHTTP(rec, &http.Request{})
		if rec.s != "a" && rec.s != "b" {
			t.Fatalf("%q", rec.s)
		}
	}
}

type recorder struct {
	h http.Header
	s string
}

func (r *recorder) Header() http.Header {
	if r.h == nil {
		r.h = http.Header{}
	}
	return r.h
}
func (r *recorder) Write(p []byte) (int, error) { r.s += string(p); return len(p), nil }
func (r *recorder) WriteHeader(int)             {}

func TestStartProgressMetrics(t *testing.T) {
	var p StartProgress
	p.setVerifying(5, 10)
	var b strings.Builder
	if err := p.WriteMetrics(&b); err != nil || !strings.Contains(b.String(), "clearance_core_verify_records 5\n") ||
		!strings.Contains(b.String(), "clearance_core_verify_total_records 10\n") {
		t.Fatal(b.String(), err)
	}
}
