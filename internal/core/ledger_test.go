package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

// ledgerFiles writes a throwaway log key and a witness policy naming url; the keys are made here, not real.
func ledgerFiles(t *testing.T, witnessURL string, witness http.Handler) map[string]string {
	t.Helper()
	dir := t.TempDir()
	skey, vkey, _, err := ledger.GenerateKey("core-test-ledger")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "log.key")
	if err := ledger.WriteKeyFile(keyFile, skey); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(keyFile); st.Mode().Perm() != 0o600 {
		t.Fatalf("the key file is %v", st.Mode())
	}
	wskey, _, wcosig, err := ledger.GenerateKey("core-test-witness")
	if err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy")
	if err := os.WriteFile(policy, []byte(fmt.Sprintf("witness w %s %s\nquorum w\n", wcosig, witnessURL)), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = wskey
	_ = vkey
	return map[string]string{"CLEARANCE_LEDGER_DIR": filepath.Join(dir, "ledger"), "CLEARANCE_LEDGER_KEY_FILE": keyFile,
		"CLEARANCE_LEDGER_WITNESS_POLICY_FILE": policy}
}

func TestLedgerIsOffUnlessConfigured(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x"}))
	if err != nil || cfg.Ledger != nil {
		t.Fatalf("%+v %v", cfg.Ledger, err)
	}
	for _, bad := range []map[string]string{
		{"CLEARANCE_LEDGER_TIER3_WAIT": "false"}, // a setting without the volume: the ledger would silently stay off
		{"CLEARANCE_LEDGER_KEY_FILE": "/k"},      // likewise
		{"CLEARANCE_LEDGER_DIR": "/ledger"},      // the volume without a key and a witness
		{"CLEARANCE_LEDGER_DIR": "/l", "CLEARANCE_LEDGER_KEY_FILE": "/nonexistent", "CLEARANCE_LEDGER_WITNESS_POLICY_FILE": "/p"},
	} {
		if _, err := FromEnv(env(bad)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	files := ledgerFiles(t, "http://witness.invalid", nil)
	cfg, err = FromEnv(env(files))
	if err != nil || cfg.Ledger == nil || !cfg.Ledger.Tier3Wait {
		t.Fatalf("%+v %v", cfg.Ledger, err)
	}
	files["CLEARANCE_LEDGER_TIER3_WAIT"] = "false"
	files["CLEARANCE_LEDGER_CHECKPOINT_INTERVAL"] = "30s"
	if cfg, err = FromEnv(env(files)); err != nil || cfg.Ledger.Tier3Wait || cfg.Ledger.Log.CheckpointInterval != 30*time.Second {
		t.Fatalf("%+v %v", cfg.Ledger, err)
	}
	files["CLEARANCE_LEDGER_CHECKPOINT_INTERVAL"] = "1ms"
	if _, err := FromEnv(env(files)); err == nil {
		t.Fatal("accepted a 1ms checkpoint interval")
	}
}

func readyz(t *testing.T, c *Core) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s %v", rec.Code, rec.Body, err)
	}
	return out
}

func TestReadyzReportsTheLedgerOnlyWhenItIsOn(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	off, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator()}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	if _, ok := readyz(t, off)["ledger"]; ok || off.Ledger != nil || off.Gate.Evidence != nil {
		t.Fatal("a core without a ledger reports one")
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	lcfg, err := ledger.FromEnv(env(ledgerFiles(t, srv.URL, nil)))
	if err != nil {
		t.Fatal(err)
	}
	on, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator(), Ledger: lcfg}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer on.Close()
	l, ok := readyz(t, on)["ledger"].(map[string]any)
	if !ok || l["enabled"] != true || l["tier3_wait"] != true || l["state"] != ledger.StateCurrent || on.Gate.Evidence == nil {
		t.Fatalf("%v", l)
	}
}

// The metrics listener writes the ledger's series only while the ledger is on, and the gate's holding counts either way.
func TestMetricsWriteTheLedgerOnlyWhenItIsOn(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	scrape := func(c *Core) string {
		rec := httptest.NewRecorder()
		MetricsHandler(c.progress).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		return rec.Body.String()
	}
	off, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator()}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	m := scrape(off)
	if strings.Contains(m, "clearance_ledger_") {
		t.Fatalf("ledger off, but ledger series are written:\n%s", m)
	}
	// The store's counter is on the listener too.
	if err := off.Store.Atomic(context.Background(), func(tx store.Tx) error {
		_, err := tx.Append(context.Background(), store.Event{"tool": "targets.load"}, evidence.Core("test"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if want := `clearance_records_written_total{kind="targets.load",source="core"} 1` + "\n"; !strings.Contains(scrape(off), want) {
		t.Fatalf("no %q in\n%s", want, scrape(off))
	}
	if !strings.Contains(m, `clearance_gate_holding{reason="evidence-wait"} 0`+"\n") || !strings.Contains(m, `clearance_gate_holding{reason="approvals"} 0`+"\n") {
		t.Fatalf("no gate holding series:\n%s", m)
	}
	// The records POST /v1/records refused (SC-5) are on it too, from the server.
	if !strings.Contains(m, "# TYPE clearance_records_rejected_total counter\n") {
		t.Fatalf("no clearance_records_rejected_total in\n%s", m)
	}
	if !strings.Contains(m, "# TYPE clearance_records_inflight gauge\nclearance_records_inflight 0\n") {
		t.Fatalf("no clearance_records_inflight in\n%s", m)
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	lcfg, err := ledger.FromEnv(env(ledgerFiles(t, srv.URL, nil)))
	if err != nil {
		t.Fatal(err)
	}
	on, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator(), Ledger: lcfg}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer on.Close()
	m = scrape(on)
	for _, want := range []string{`clearance_ledger_state{state="current"} 1` + "\n", `clearance_ledger_state{state="stalled"} 0` + "\n",
		"clearance_ledger_pending_records 0\n", "clearance_ledger_last_witnessed_timestamp_seconds 0\n", "clearance_ledger_tier3_wait 1\n",
		`clearance_ledger_checkpoint_failures_total{reason="mark"} 0` + "\n", `clearance_gate_holding{reason="approvals"} 0` + "\n"} {
		if !strings.Contains(m, want) {
			t.Errorf("ledger on: no %q in\n%s", want, m)
		}
	}
}

// The core records the ledger's move into an unhealthy state in its own chain (ledger.state), and /readyz is as before.
func TestTheCoreRecordsTheLedgersState(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler()) // a witness that does not know the log
	defer srv.Close()
	lcfg, err := ledger.FromEnv(env(ledgerFiles(t, srv.URL, nil)))
	if err != nil {
		t.Fatal(err)
	}
	lcfg.Log.CheckpointInterval, lcfg.Log.BatchAge = 200*time.Millisecond, 20*time.Millisecond
	c, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator(), Ledger: lcfg, Version: "test"}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	if err := c.Store.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.Append(ctx, store.Event{"tool": "t"}, evidence.Core("test"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var found []map[string]any
	for end := time.Now().Add(30 * time.Second); len(found) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no ledger.state record; %+v", c.Ledger.Status(ctx))
		}
		c.Ledger.Step(ctx)
		recs, err := c.Store.Records(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if a, ok := r[evidence.AuditField].(map[string]any); ok && a["action"] == ledger.ActionState {
				found = append(found, a)
			}
		}
	}
	if d := found[0]["detail"].(map[string]any); len(found) != 1 || d["to"] != ledger.StateWitnessRejected || d["tier3_wait"] != "true" {
		t.Fatalf("%v", found)
	}
	if l := readyz(t, c)["ledger"].(map[string]any); l["state"] != ledger.StateWitnessRejected {
		t.Fatalf("%v", l)
	}
}

// SC-5: CLEARANCE_RECORDS_RATE and CLEARANCE_RECORDS_BURST default to 50 and 500; 0 turns the limit off; a bad value
// stops the start.
func TestRecordsLimitFromEnv(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{}))
	if err != nil || cfg.RecordsLimit.PerSecond != 50 || cfg.RecordsLimit.Burst != 500 {
		t.Fatalf("defaults %+v %v", cfg.RecordsLimit, err)
	}
	if cfg, err = FromEnv(env(map[string]string{"CLEARANCE_RECORDS_RATE": "0"})); err != nil || cfg.RecordsLimit.PerSecond != 0 {
		t.Fatalf("0: %+v %v", cfg.RecordsLimit, err)
	}
	for _, bad := range []map[string]string{{"CLEARANCE_RECORDS_RATE": "-1"}, {"CLEARANCE_RECORDS_BURST": "0"}, {"CLEARANCE_RECORDS_RATE": "fast"}} {
		if _, err := FromEnv(env(bad)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// SC-9: CLEARANCE_RECORDS_INFLIGHT and CLEARANCE_RECORDS_INFLIGHT_WAIT default to 64 and 2s; 0 turns the bound off; a
// bad value stops the start.
func TestRecordsInflightFromEnv(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{}))
	if err != nil || cfg.RecordsInflight.Max != 64 || cfg.RecordsInflight.Wait != 2*time.Second {
		t.Fatalf("defaults %+v %v", cfg.RecordsInflight, err)
	}
	if cfg, err = FromEnv(env(map[string]string{"CLEARANCE_RECORDS_INFLIGHT": "0"})); err != nil || cfg.RecordsInflight.Max != 0 {
		t.Fatalf("0: %+v %v", cfg.RecordsInflight, err)
	}
	for _, bad := range []map[string]string{{"CLEARANCE_RECORDS_INFLIGHT": "-1"}, {"CLEARANCE_RECORDS_INFLIGHT_WAIT": "1m"}, {"CLEARANCE_RECORDS_INFLIGHT": "many"}} {
		if _, err := FromEnv(env(bad)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
