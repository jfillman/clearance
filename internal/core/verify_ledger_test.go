package core

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

// ledgerVerifyCore is verifyCore with the evidence ledger on (the volume and key from files).
func ledgerVerifyCore(t *testing.T, dsn string, files map[string]string) *Core {
	t.Helper()
	lcfg, err := ledger.FromEnv(env(files))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{DSN: dsn, Listen: "127.0.0.1:0", Auth: DevAuthenticator(), Version: "test", ExpireEvery: time.Hour, MaxClockSkew: -1, Ledger: lcfg,
		Providers: []server.Provider{{Name: "gw", Version: "1", Principals: []string{"site/gw"}}}}
	c, err := Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// stepUntilLevel adds the chain to the ledger volume until it holds n entries.
func stepUntilLevel(t *testing.T, c *Core, n int64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		c.Ledger.Step(context.Background())
		if sz, err := c.Ledger.Log().Size(context.Background()); err == nil && sz == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the ledger did not reach %d entries", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// FS-6: the background pass also audits the ledger's entries against the chain from record 0 and compares the chain's root with
// the held witnessed checkpoint; either finding puts the core in chain-suspect. After a restart from a verified checkpoint the
// start does not read those entries, so the pass is what finds an altered one.
func TestBackgroundVerifyAuditsTheLedgerAndEntersChainSuspect(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	ctx := context.Background()

	t.Run("an altered volume entry after a restart from a checkpoint", func(t *testing.T) {
		dsn := earlyDSN(t)
		seedChain(t, dsn, 12)
		files := ledgerFiles(t, srv.URL, nil)
		c := ledgerVerifyCore(t, dsn, files)
		stepUntilLevel(t, c, 12)
		if !c.verifyOnce(ctx) || c.progress.suspect.Load() {
			t.Fatal("a clean ledger and chain must pass")
		}
		if cps := checkpoints(t, dsn); len(cps) != 1 || cps[0] != 12 {
			t.Fatalf("checkpoints: %v", cps)
		}
		c.Close()

		// Alter one entry in the volume's only entry bundle (a partial tile of 12 entries): flip a hash byte of entry 5.
		var bundle string
		_ = filepath.Walk(files["CLEARANCE_LEDGER_DIR"], func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() && strings.Contains(filepath.ToSlash(p), "/tile/entries/") && !strings.HasSuffix(p, ".tmp") {
				bundle = p
			}
			return nil
		})
		if bundle == "" {
			t.Fatal("no entry bundle in the volume")
		}
		raw, err := os.ReadFile(bundle)
		if err != nil {
			t.Fatal(err)
		}
		raw[5*34+2+3] ^= 0xff // entry i is a 2-byte length and a 32-byte hash
		if err := os.WriteFile(bundle, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		c2 := ledgerVerifyCore(t, dsn, files) // starts from the checkpoint of 12: the start does not read entry 5
		if code := c2.post(t); code != 200 {
			t.Fatalf("a restarted core serves until the pass runs: %d", code)
		}
		c2.verifyOnce(ctx)
		if code := c2.post(t); code != 503 {
			t.Fatalf("a write after the ledger finding: %d", code)
		}
		if code, body := c2.readyz(t); code != 503 || !strings.Contains(body, `"seq":5`) || !strings.Contains(body, "ledger") {
			t.Fatalf("readyz: %d %s", code, body)
		}
	})

	t.Run("a chain that does not hash to the witnessed root", func(t *testing.T) {
		dsn := earlyDSN(t)
		seedChain(t, dsn, 8)
		c := ledgerVerifyCore(t, dsn, ledgerFiles(t, srv.URL, nil))
		stepUntilLevel(t, c, 8)
		if err := c.Store.(store.Ledger).PutLedgerCheckpoint(ctx, store.LedgerCheckpoint{Size: 8, Root: strings.Repeat("0", 64), Note: []byte("x")}); err != nil {
			t.Fatal(err)
		}
		c.verifyOnce(ctx)
		if code := c.post(t); code != 503 {
			t.Fatalf("a write after the root finding: %d", code)
		}
		if code, body := c.readyz(t); code != 503 || !strings.Contains(body, "witness signed") || !strings.Contains(body, `"seq":7`) {
			t.Fatalf("readyz: %d %s", code, body)
		}
	})
}
