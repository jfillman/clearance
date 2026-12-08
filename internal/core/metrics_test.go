package core

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricsListenFromEnv(t *testing.T) {
	base := map[string]string{"CLEARANCE_DSN": "postgres://x"}
	env := func(m map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := m[k]; ok {
				return v
			}
			return base[k]
		}
	}
	if cfg, err := FromEnv(env(nil)); err != nil || cfg.MetricsListen != "" {
		t.Fatalf("default: %q %v", cfg.MetricsListen, err)
	}
	if cfg, err := FromEnv(env(map[string]string{"CLEARANCE_METRICS_LISTEN": ":9102"})); err != nil || cfg.MetricsListen != ":9102" {
		t.Fatalf("set: %q %v", cfg.MetricsListen, err)
	}
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_METRICS_LISTEN": "nonsense"})); err == nil {
		t.Fatal("a value that is not host:port was accepted")
	}
}

// The handler writes the runtime numbers and the verify gauges as they stand, and serves nothing but /metrics.
func TestMetricsHandlerServesRuntimeAndVerifyGauges(t *testing.T) {
	prog := &StartProgress{}
	prog.setVerifying(40, 100)
	srv := MetricsServer("127.0.0.1:0", prog)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{"go_goroutines ", "go_memstats_heap_inuse_bytes ", "clearance_core_verify_records 40\n", "clearance_core_verify_total_records 100\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics has no %q", want)
		}
	}
	for _, p := range []string{"/", "/healthz", "/v1/anything", "/debug/pprof/"} {
		rec = httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 404 {
			t.Errorf("%s: %d, want 404", p, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest("POST", "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

// Run opens the metrics listener only when asked, and the service port does not serve /metrics.
func TestRunServesMetricsOnlyWhenAsked(t *testing.T) {
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	run := func(metrics string) (string, func()) {
		ctx, cancel := context.WithCancel(context.Background())
		addr, done := make(chan string, 1), make(chan error, 1)
		cfg := Config{Memory: true, Listen: "127.0.0.1:0", MetricsListen: metrics, Auth: DevAuthenticator(), ExpireEvery: 50 * time.Millisecond}
		go func() {
			done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), func(a string) { addr <- a })
		}()
		select {
		case a := <-addr:
			return a, func() {
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(5 * time.Second):
					t.Error("Run did not stop")
				}
			}
		case err := <-done:
			t.Fatal(err)
		}
		return "", nil
	}
	off := free()
	svc, stop := run("")
	if c, err := net.DialTimeout("tcp", off, 300*time.Millisecond); err == nil {
		c.Close()
		t.Error("a listener exists with the metrics listener off")
	}
	if r, err := http.Get("http://" + svc + "/metrics"); err == nil {
		r.Body.Close()
		if r.StatusCode == 200 {
			t.Error("the service port served /metrics")
		}
	}
	stop()

	m := free()
	svc, stop = run(m)
	defer stop()
	r, err := http.Get("http://" + m + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(string(b), "go_goroutines ") || !strings.Contains(string(b), "clearance_core_verify_records ") {
		t.Errorf("metrics listener: %d %.200s", r.StatusCode, b)
	}
	if r, err := http.Get("http://" + svc + "/metrics"); err == nil {
		r.Body.Close()
		if r.StatusCode == 200 {
			t.Error("the service port served /metrics")
		}
	}
}
