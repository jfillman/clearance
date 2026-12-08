package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jfillman/clearance/client"
)

// The collector reaches an https core signed by a private CA only with CLEARANCE_CA_FILE: both the Go client (records,
// health) and the feeds' own HTTP client (keys, grants, break-glass windows) must trust it, and neither without it.
func TestCoreOverHTTPSNeedsTheCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := client.StaticToken("t")
	ctx := context.Background()

	bare, err := newCore(srv.URL, "", tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.Feeds.Keys(ctx); err == nil {
		t.Error("the feeds' client trusted a private CA without the CA file")
	}
	if _, err := bare.Client.Healthz(ctx); err == nil {
		t.Error("the Go client trusted a private CA without the CA file")
	}

	withCA, err := newCore(srv.URL, caFile, tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withCA.Feeds.Keys(ctx); err != nil {
		t.Errorf("the feeds' client with the CA file: %v", err)
	}
	if _, err := withCA.Client.Healthz(ctx); err != nil {
		t.Errorf("the Go client with the CA file: %v", err)
	}
	if _, err := newCore(srv.URL, filepath.Join(t.TempDir(), "missing"), tok); err == nil {
		t.Error("a missing CA file must be an error")
	}
}
