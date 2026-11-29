package core

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/ledger"
)

func mintedEnv(t *testing.T) map[string]string {
	t.Helper()
	m := ledgerFiles(t, "http://witness.invalid", nil)
	delete(m, "CLEARANCE_LEDGER_KEY_FILE")
	m["CLEARANCE_LEDGER_KEY_SOURCE"] = "minted"
	m["CLEARANCE_LEDGER_KEY_SECRET_PREFIX"] = "rel-ledger-key"
	return m
}

func TestMintedKeySourceConfig(t *testing.T) {
	cfg, err := FromEnv(env(mintedEnv(t)))
	if err != nil || cfg.Ledger == nil || cfg.Ledger.Minted == nil || cfg.Ledger.Minted.Origin != ledger.DefaultOrigin ||
		cfg.Ledger.Minted.Store != "secret" || cfg.Ledger.Log.Key.Signer != nil {
		t.Fatalf("%+v %v", cfg.Ledger, err)
	}
	// Negative: each of these is a refusal, not a quiet default.
	for name, edit := range map[string]func(map[string]string){
		"a key file with minted":         func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_FILE"] = "/k" },
		"retired keys with minted":       func(m map[string]string) { m["CLEARANCE_LEDGER_RETIRED_KEYS_FILE"] = "/r" },
		"minted without a prefix":        func(m map[string]string) { delete(m, "CLEARANCE_LEDGER_KEY_SECRET_PREFIX") },
		"an unknown store":               func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_STORE"] = "kms" },
		"an unknown source":              func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_SOURCE"] = "generated" },
		"a spaced origin":                func(m map[string]string) { m["CLEARANCE_LEDGER_ORIGIN"] = "my log" },
		"a no-break space in the origin": func(m map[string]string) { m["CLEARANCE_LEDGER_ORIGIN"] = "my\u00a0log" },
		"a plus in the origin":           func(m map[string]string) { m["CLEARANCE_LEDGER_ORIGIN"] = "my+log" },
		"minted and the file source":     func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_SOURCE"] = "file" },
	} {
		m := mintedEnv(t)
		edit(m)
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The file source takes none of the minted settings.
	for _, k := range []string{"CLEARANCE_LEDGER_KEY_STORE", "CLEARANCE_LEDGER_KEY_SECRET_PREFIX", "CLEARANCE_LEDGER_ORIGIN"} {
		files := ledgerFiles(t, "http://witness.invalid", nil)
		files[k] = "secret"
		if _, err := FromEnv(env(files)); err == nil {
			t.Errorf("the file source accepted %s", k)
		}
	}
	// Any CLEARANCE_LEDGER_KEY_* setting with the ledger off is refused (it would silently do nothing).
	for _, k := range []string{"CLEARANCE_LEDGER_KEY_SOURCE", "CLEARANCE_LEDGER_KEY_STORE", "CLEARANCE_LEDGER_KEY_SECRET_PREFIX", "CLEARANCE_LEDGER_ORIGIN", "CLEARANCE_LEDGER_KEY_FILE"} {
		if _, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x", k: "minted"})); err == nil {
			t.Errorf("%s with the ledger off was accepted", k)
		}
	}
	// With nothing set, the ledger stays off and the file source is today's.
	if cfg, err := FromEnv(env(ledgerFiles(t, "http://witness.invalid", nil))); err != nil || cfg.Ledger == nil || cfg.Ledger.Minted != nil || cfg.Ledger.Log.Key.Signer == nil {
		t.Fatalf("file source: %+v %v", cfg.Ledger, err)
	}
}

// A core with a minted key: Build mints it, the ledger signs with it, the chain records the mint, and the route serves it.
func TestACoreMintsItsLedgerKeyAndServesIt(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	m := ledgerFiles(t, srv.URL, nil)
	delete(m, "CLEARANCE_LEDGER_KEY_FILE")
	m["CLEARANCE_LEDGER_KEY_SOURCE"], m["CLEARANCE_LEDGER_KEY_SECRET_PREFIX"], m["CLEARANCE_LEDGER_ORIGIN"] = "minted", "rel-ledger-key", "test-minted-log"
	lcfg, err := ledger.FromEnv(env(m))
	if err != nil {
		t.Fatal(err)
	}
	ks := &ledger.MemoryKeyStore{}
	c, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator(), Ledger: lcfg, LedgerKeys: ks}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rec := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/v1/ledger/keys", nil))
	var got ledger.PublishedKeys
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got.Keys) != 1 || got.Keys[0].NotAfter != nil || ks.Held() != 1 {
		t.Fatalf("%d %s, %d held", rec.Code, rec.Body, ks.Held())
	}
	if l := readyz(t, c)["ledger"].(map[string]any); l["origin"] != "test-minted-log" {
		t.Fatalf("the ledger signs under %v", l)
	}
	vk := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(vk, httptest.NewRequest("GET", "/v1/ledger/vkeys", nil))
	if !strings.HasPrefix(vk.Body.String(), "test-minted-log+") {
		t.Fatalf("vkeys %q", vk.Body)
	}
	recs, _ := c.Store.Records(context.Background(), 0, 100)
	n := 0
	for _, r := range recs {
		if r["tool"] == ledger.ToolKeyMint {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d mint records in the chain", n)
	}

	// Negative: a core with no minted key answers 404 on the route.
	off, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator()}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	r2 := httptest.NewRecorder()
	off.Server.Handler().ServeHTTP(r2, httptest.NewRequest("GET", "/v1/ledger/keys", nil))
	if r2.Code != 404 {
		t.Fatalf("a core without a minted key: %d", r2.Code)
	}
}
