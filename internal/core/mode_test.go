package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/githubapp"
	"github.com/jfillman/clearance/internal/hcprun"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// recorderEnv is a valid hosted-recorder environment: ledger on with a minted key, the receiver on (an admin is its way in).
func recorderEnv(t *testing.T) map[string]string {
	m := mintedEnv(t)
	m["CLEARANCE_MODE"] = "hosted-recorder"
	m["CLEARANCE_SYNC_RECEIVE"] = "true"
	m["CLEARANCE_ADMINS"] = "user:admin"
	m["CLEARANCE_AUDIENCE"] = "recorder.example.test"
	return m
}

func TestModeFromEnv(t *testing.T) {
	cfg, err := FromEnv(env(recorderEnv(t)))
	if err != nil || cfg.Mode != ModeHostedRecorder {
		t.Fatalf("%q %v", cfg.Mode, err)
	}
	// database.auth is any: iam and password both start.
	if cfg, err = FromEnv(env(ledgerFiles(t, "http://witness.invalid", nil))); err != nil || cfg.Mode != ModeStandard {
		t.Fatalf("default mode %q %v", cfg.Mode, err)
	}
	delLedger := func(m map[string]string) {
		for k := range m {
			if strings.HasPrefix(k, "CLEARANCE_LEDGER_") {
				delete(m, k)
			}
		}
	}
	for name, c := range map[string]struct {
		edit func(map[string]string)
		want string
	}{
		"ledger off": {delLedger, "CLEARANCE_MODE=hosted-recorder needs the evidence ledger"},
		"a file key": {func(m map[string]string) {
			delLedger(m)
			for k, v := range ledgerFiles(t, "http://witness.invalid", nil) {
				m[k] = v
			}
		}, "CLEARANCE_MODE=hosted-recorder needs CLEARANCE_LEDGER_KEY_SOURCE=minted"},
		"receiver off": {func(m map[string]string) { delete(m, "CLEARANCE_SYNC_RECEIVE") }, "CLEARANCE_MODE=hosted-recorder needs the entries receiver"},
		"a signing key": {func(m map[string]string) { m["CLEARANCE_SIGNING_KEY_FILE"] = p256KeyFile(t) },
			"CLEARANCE_MODE=hosted-recorder does not sign clearance tokens"},
		"an unknown mode": {func(m map[string]string) { m["CLEARANCE_MODE"] = "recorder" }, "is not standard or hosted-recorder"},
	} {
		m := recorderEnv(t)
		c.edit(m)
		if _, err := FromEnv(env(m)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// p256KeyFile writes a real ECDSA P-256 private key (SEC 1 PEM), the kind CLEARANCE_SIGNING_KEY_FILE loads.
func p256KeyFile(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signing.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Build refuses each invalid combination alone, and the dev authenticator (which is a flag, not an environment variable).
func TestHostedRecorderRefusals(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	good, err := FromEnv(env(recorderEnv(t)))
	if err != nil {
		t.Fatal(err)
	}
	file, err := ledger.FromEnv(env(ledgerFiles(t, "http://witness.invalid", nil)))
	if err != nil {
		t.Fatal(err)
	}
	build := func(c Config) error {
		c.Memory, c.Version, c.Auth, c.LedgerKeys = true, "test", DevAuthenticator(), &ledger.MemoryKeyStore{}
		core, err := Build(context.Background(), c, nil, quiet)
		if err == nil {
			core.Close()
		}
		return err
	}
	for name, c := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"ledger off":        {func(c *Config) { c.Ledger = nil }, "CLEARANCE_LEDGER_DIR"},
		"a file key":        {func(c *Config) { c.Ledger = file }, "CLEARANCE_LEDGER_KEY_SOURCE=minted"},
		"receiver off":      {func(c *Config) { c.SyncReceive = nil }, "CLEARANCE_SYNC_RECEIVE"},
		"insecure dev auth": {func(c *Config) { c.DevRecords = true }, "insecure-dev-auth"},
	} {
		cfg := good
		c.edit(&cfg)
		if err := build(cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if err := build(good); err != nil {
		t.Errorf("a valid recorder: %v", err)
	}
	// Standard mode checks none of it.
	if err := build(Config{}); err != nil {
		t.Errorf("standard: %v", err)
	}
	bad := Config{Mode: "recorder"}
	if err := build(bad); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

// In hosted-recorder mode the clearance token routes answer 501 naming the mode, and /readyz reports it; standard serves them.
func TestHostedRecorderServesNoTokenRoutes(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := FromEnv(env(recorderEnv(t)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth, cfg.LedgerKeys = true, DevAuthenticator(), &ledger.MemoryKeyStore{}
	cfg.Providers = []server.Provider{{Name: "gw", Version: "1", Principals: []string{"site/gw"}, Kinds: []string{"deploy.exception", "deploy.degraded", "deploy.outcome", "deploy.readback", "session.open"}}}
	c, err := Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	do := func(h http.Handler, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer user:admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, r := range [][2]string{{"GET", "/v1/keys"}, {"POST", "/v1/keys/abc/revoke"}, {"POST", "/v1/clearances"},
		{"POST", "/v1/clearances/c1/clear"}, {"POST", "/v1/clearances/c1/deny"}, {"POST", "/v1/clearances/c1/outcome"}} {
		rec := do(c.Server.Handler(), r[0], r[1])
		var body server.ErrorResponse
		if rec.Code != 501 || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Code != "not-in-this-mode" || !strings.Contains(body.Error, "hosted-recorder") {
			t.Errorf("%s %s: %d %s", r[0], r[1], rec.Code, rec.Body)
		}
	}
	var ready struct {
		Mode string `json:"mode"`
	}
	if rec := do(c.Server.Handler(), "GET", "/readyz"); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &ready) != nil || ready.Mode != "hosted-recorder" {
		t.Errorf("readyz: %d %s", rec.Code, rec.Body)
	}
	// The reads of stored state stay: they are served (a 404 for a change that is not there), never a 501.
	for _, p := range []string{"/v1/clearances/c1", "/v1/clearances/c1/wait"} {
		if rec := do(c.Server.Handler(), "GET", p); rec.Code == 501 {
			t.Errorf("GET %s: 501", p)
		}
	}
	// An anonymous caller is a 401 before the mode answers.
	anon := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(anon, httptest.NewRequest("POST", "/v1/clearances", nil))
	if anon.Code != 401 {
		t.Errorf("anonymous POST /v1/clearances: %d", anon.Code)
	}
	// The unauthenticated decision routes (the token key set, the webhook and the run task authenticate by signature or not at
	// all) answer an anonymous caller 501 too: the mode gate runs before any signature check, and says only the mode.
	for _, r := range [][2]string{{"GET", "/v1/keys"}, {"POST", "/v1/github/webhook"}, {"POST", "/v1/terraform/run-task"}} {
		rec := httptest.NewRecorder()
		c.Server.Handler().ServeHTTP(rec, httptest.NewRequest(r[0], r[1], strings.NewReader("{}")))
		var body server.ErrorResponse
		if rec.Code != 501 || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Code != "not-in-this-mode" {
			t.Errorf("anonymous %s %s: %d %s", r[0], r[1], rec.Code, rec.Body)
		}
	}
	// A record kind the gate acts on is refused (an exemption would be a decision); the other kinds are recorded.
	rec := func(kind string) int {
		b := `{"provider":"gw","kind":"` + kind + `","record":{}}`
		req := httptest.NewRequest("POST", "/v1/records", strings.NewReader(b))
		req.Header.Set("Authorization", "Bearer site/gw")
		w := httptest.NewRecorder()
		c.Server.Handler().ServeHTTP(w, req)
		return w.Code
	}
	head := func() int64 { h, _, _ := c.Store.Head(context.Background()); return h }
	before := head()
	for _, k := range []string{"deploy.exception", "deploy.degraded", "deploy.outcome", "deploy.readback"} {
		if code := rec(k); code != 501 {
			t.Errorf("%s in recorder mode: %d", k, code)
		}
	}
	if after := head(); after != before {
		t.Errorf("the chain moved from %d to %d: a refused record left a trace", before, after)
	}
	if code := rec("session.open"); code == 501 {
		t.Error("an ordinary record kind answered 501")
	}
	// The ledger key publication stays on.
	if rec := do(c.Server.Handler(), "GET", "/v1/ledger/keys"); rec.Code != 200 {
		t.Errorf("ledger keys: %d %s", rec.Code, rec.Body)
	}

	std, err := Build(context.Background(), Config{Memory: true, Auth: DevAuthenticator()}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer std.Close()
	if rec := do(std.Server.Handler(), "GET", "/v1/keys"); rec.Code != 200 {
		t.Errorf("standard keys: %d %s", rec.Code, rec.Body)
	}
	if rec := do(std.Server.Handler(), "GET", "/readyz"); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &ready) != nil || ready.Mode != "standard" {
		t.Errorf("standard readyz: %d %s", rec.Code, rec.Body)
	}
}

// recorderSafe are the routes a recorder serves: they keep, read or publish evidence and never decide. Every route of the
// table is either Decides (and answers 501 here) or listed here, so a new route cannot slip through unclassified.
var recorderSafe = map[string]bool{"healthz": true, "getVersion": true, "readyz": true, "appendRecord": true, "publishDefinitions": true,
	"publishTargets": true, "getClearance": true, "waitClearance": true, "listBreakglass": true, "getLedgerKeys": true,
	"getLedgerVKeys": true, "rotateLedgerKey": true, "reviewDefinition": true, "publishPacket": true, "deliverPacket": true,
	"revokeDelivery": true, "revokeRecipientKey": true, "listStatements": true,
	"revokeStatement": true, "getPacket": true, "getPacketSample": true, "acceptReceipt": true, "reportProtection": true, "reportGranted": true,
	"getProtection": true, "listAppliedChanges": true}

func TestEveryRouteIsClassifiedForTheRecorder(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := FromEnv(env(recorderEnv(t)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth, cfg.LedgerKeys = true, DevAuthenticator(), &ledger.MemoryKeyStore{}
	c, err := Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deciding := 0
	for _, rt := range server.Routes() {
		switch {
		case rt.Decides && recorderSafe[rt.OperationID]:
			t.Errorf("%s is both Decides and recorder-safe", rt.OperationID)
		case !rt.Decides && !recorderSafe[rt.OperationID]:
			t.Errorf("route %s %s (%s) is not classified: set Decides, or list it in recorderSafe if it never decides", rt.Method, rt.Path, rt.OperationID)
		case rt.Decides:
			deciding++
			path := strings.NewReplacer("{id}", "x", "{kid}", "x", "{change_id}", "x", "{seq}", "1", "{delivery}", "x", "{recipient}", "x",
				"{source}", "x", "{cluster}", "x").Replace(rt.Path)
			req := httptest.NewRequest(rt.Method, path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer user:admin")
			rec := httptest.NewRecorder()
			c.Server.Handler().ServeHTTP(rec, req)
			var body server.ErrorResponse
			if rec.Code != 501 || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Code != "not-in-this-mode" {
				t.Errorf("%s %s: %d %s", rt.Method, path, rec.Code, rec.Body)
			}
		}
	}
	// The receiver's own routes (entries and the mirrored streams of C-25) are mounted beside the table, not in it: they keep
	// evidence, so a recorder serves them, and none answers 501.
	for _, r := range [][2]string{{"POST", server.SyncEntriesPath}, {"PUT", "/v1/sync/streams/s1"}, {"GET", "/v1/sync/streams/s1"},
		{"POST", server.SyncRecordsPath}, {"POST", server.SyncCheckpointsPath}, {"GET", "/v1/sync/streams/s1/records"}} {
		req := httptest.NewRequest(r[0], r[1], strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer user:admin")
		rec := httptest.NewRecorder()
		c.Server.Handler().ServeHTTP(rec, req)
		if rec.Code == 501 || rec.Code == 404 && r[1] != "/v1/sync/streams/s1" && r[1] != "/v1/sync/streams/s1/records" {
			t.Errorf("%s %s: %d %s", r[0], r[1], rec.Code, rec.Body)
		}
	}
	if deciding < 10 {
		t.Errorf("only %d deciding routes: the walk is vacuous", deciding)
	}
}

// The GitHub App and the HCP Terraform run task register changes: the recorder refuses to start with either.
func TestHostedRecorderRefusesTheChangeAdapters(t *testing.T) {
	c := Config{Mode: ModeHostedRecorder, Ledger: &ledger.Config{Minted: &ledger.Minted{}}, SyncReceive: &syncrecv.Config{}}
	if err := c.checkMode(); err != nil {
		t.Fatalf("base: %v", err)
	}
	a := c
	a.GitHubApp = &githubapp.Config{}
	h := c
	h.HCPRunTask = &hcprun.Config{}
	for name, cfg := range map[string]Config{"github app": a, "run task": h} {
		if err := cfg.checkMode(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The maintenance tick decides nothing in hosted-recorder mode: a change that waits for the ledger stays unsettled and no
// holding change expires; in the default mode both run.
func TestTheTickDecidesNothingInHostedRecorderMode(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, mode := range []string{ModeHostedRecorder, ModeStandard} {
		cfg, err := FromEnv(env(recorderEnv(t)))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Mode = mode
		cfg.Memory, cfg.Auth, cfg.LedgerKeys = true, DevAuthenticator(), &ledger.MemoryKeyStore{}
		c, err := Build(context.Background(), cfg, nil, quiet)
		if err != nil {
			t.Fatal(err)
		}
		settled, expired := 0, 0
		c.settleHook = func(context.Context) ([]string, error) { settled++; return nil, nil }
		c.expireHook = func(context.Context) ([]string, error) { expired++; return nil, nil }
		c.tick(context.Background())
		c.Close()
		want := 1
		if mode == ModeHostedRecorder {
			want = 0
		}
		if settled != want || expired != want {
			t.Errorf("%s: settled %d, expired %d, want %d each", mode, settled, expired, want)
		}
	}
}
