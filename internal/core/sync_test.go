package core

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/syncsend"
)

// The sender is off unless CLEARANCE_SYNC_SEND is true: a core with it off builds none, reports none in /readyz and sends
// nothing to a receiver, however many records it holds; a setting without the switch is refused.
func TestSyncSenderIsOffUnlessSwitchedOn(t *testing.T) {
	var calls atomic.Int64
	recv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer recv.Close()

	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x"}))
	if err != nil || cfg.SyncSend != nil {
		t.Fatalf("%+v %v", cfg.SyncSend, err)
	}
	for _, bad := range []map[string]string{
		{"CLEARANCE_SYNC_SEND_URL": recv.URL},
		{"CLEARANCE_SYNC_SEND": "false", "CLEARANCE_SYNC_SEND_STREAM": "site-a"},
		{"CLEARANCE_SYNC_SEND": "true"}, // no URL, no stream
		// the default binding needs the ledger, and the ledger is off here
		{"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": recv.URL, "CLEARANCE_SYNC_SEND_STREAM": "site-a"},
	} {
		if _, err := FromEnv(env(bad)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}

	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	off, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator()}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	if _, ok := readyz(t, off)["sync"]; ok || off.Sender != nil {
		t.Fatal("a core with the sender off reports one")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	off.Loops(ctx)
	if n := calls.Load(); n != 0 {
		t.Fatalf("a core with the sender off made %d requests to a receiver", n)
	}
}

// With the sender on, the core runs it beside everything else and /readyz says how it is doing, including why it stopped.
func TestSyncSenderRunsAndReportsInReadyz(t *testing.T) {
	var gets atomic.Int64
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, `{"error":"no"}`, http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"the stream is not registered","code":"unknown-stream"}`))
	}))
	defer recv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": recv.URL,
		"CLEARANCE_SYNC_SEND_STREAM": "site-a", "CLEARANCE_SYNC_SEND_BINDING": "none", "CLEARANCE_SYNC_SEND_TOKEN_FILE": tok}))
	if err != nil || cfg.SyncSend == nil {
		t.Fatalf("%+v %v", cfg.SyncSend, err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	c, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator(), SyncSend: cfg.SyncSend}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Loops(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for c.Sender.Status().State != syncsend.StateStopped {
		if time.Now().After(deadline) {
			t.Fatalf("the sender never stopped: %+v", c.Sender.Status())
		}
		time.Sleep(20 * time.Millisecond)
	}
	s, ok := readyz(t, c)["sync"].(map[string]any)
	if !ok || s["enabled"] != true || s["stream"] != "site-a" || s["state"] != "stopped" || s["stopped_code"] != "unknown-stream" {
		t.Fatalf("%v", s)
	}
	cancel()
	<-done
}
