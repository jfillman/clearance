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
	"github.com/jfillman/clearance/internal/server"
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
	for name, edit := range map[string]func(map[string]string){
		"ledger off": func(m map[string]string) {
			for k := range m {
				if strings.HasPrefix(k, "CLEARANCE_LEDGER_") {
					delete(m, k)
				}
			}
		},
		"a file key": func(m map[string]string) {
			f := ledgerFiles(t, "http://witness.invalid", nil)
			for k := range m {
				if strings.HasPrefix(k, "CLEARANCE_LEDGER_") {
					delete(m, k)
				}
			}
			for k, v := range f {
				m[k] = v
			}
		},
		"receiver off": func(m map[string]string) { delete(m, "CLEARANCE_SYNC_RECEIVE") },
		"a signing key": func(m map[string]string) {
			m["CLEARANCE_SIGNING_KEY_FILE"] = ledgerFiles(t, "http://witness.invalid", nil)["CLEARANCE_LEDGER_KEY_FILE"]
		},
		"an unknown mode": func(m map[string]string) { m["CLEARANCE_MODE"] = "recorder" },
	} {
		m := recorderEnv(t)
		edit(m)
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "CLEARANCE_") {
			t.Errorf("%s: %v does not name a setting", name, err)
		}
	}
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
