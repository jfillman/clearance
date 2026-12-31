package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/jfillman/clearance/internal/correlation"
	"github.com/jfillman/clearance/internal/tlsutil"
	"github.com/jfillman/clearance/internal/tlsutil/tlstest"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestConfigFromEnv(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{
		"CLEARANCE_DSN": "postgres://x", "CLEARANCE_BUNDLES": "/b/hangar.json", "CLEARANCE_VERIFIERS": "a/*, b/c ,",
		"AGENT_LOGINS": vocabtest.AgentLogin, "CLEARANCE_TRAILER_PREFIX": "Hangar-",
		"CLEARANCE_PROVIDERS":      `[{"name":"autopilot-gateway","version":"1","principals":["autopilot-system/clearance"]}]`,
		"CLEARANCE_EXPIRE_SECONDS": "15", "MODEL_ROUTES": "claude-sonnet-5=claude-sonnet-5-5,x=y",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8080" || cfg.ExpireEvery != 15*time.Second || len(cfg.Providers) != 1 || cfg.Auth == nil ||
		strings.Join(cfg.Gate.Verifiers, "|") != "a/*|b/c" || strings.Join(cfg.Gate.Models, "|") != "claude-sonnet-5|x" ||
		cfg.AgentLogins[0] != vocabtest.AgentLogin || cfg.GitHubApp != nil || cfg.Gate.Admins == nil ||
		strings.Join(cfg.Policy.Files, "|") != "/b/hangar.json" || cfg.Vocabulary.TrailerPrefix != "Hangar-" ||
		cfg.Vocabulary.OnBehalfOfHeader != "X-Clearance-On-Behalf-Of" {
		t.Fatalf("%+v", cfg)
	}
	for _, bad := range []map[string]string{
		{"CLEARANCE_PACKS": "hangar"},
		{"CLEARANCE_FLIGHT_REGISTRIES": "ghcr.io/x/"},
		{"CLEARANCE_BUNDLE_SOURCES": `{"x": {}}`},
		{"CLEARANCE_BUNDLE_SOURCES": `{"x": {"url": "ftp://h/x"}}`},
		{"CLEARANCE_BUNDLE_SOURCE_WAIT": "soon"},
		{"CLEARANCE_TRAILER_PREFIX": "a b"},
		{"CLEARANCE_V0_PROVIDER": "noversion"},
		{"CLEARANCE_PROVIDERS": "[{]"},
		{"CLEARANCE_EXPIRE_SECONDS": "-1"},
		{"CLEARANCE_EXPIRE_SECONDS": "x"},
		{"MODEL_ROUTES": "alias"},
		{"CLEARANCE_GITHUB_APP_ID": "1"},
		{"CLEARANCE_GITHUB_APP_COMMENTS": "all"},
		{"CLEARANCE_OIDC_ISSUER": "https://dex"},
		{"CLEARANCE_TRUSTED_REGISTRIES": "ghcr.io/acme"},
		{"CLEARANCE_TRUSTED_REGISTRIES": "ghcr.io/a b/"},
		{"CLEARANCE_GATE_UNBOUND_TREE": "warn"},
	} {
		if _, err := FromEnv(env(bad)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestTheClockSkewSetting(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 0, "0": -1, "0s": -1, "30s": 30 * time.Second, "10m": 10 * time.Minute,
		"24h": 24 * time.Hour} {
		got, err := ParseMaxClockSkew(v)
		if err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", v, got, err, want)
		}
	}
	for _, bad := range []string{"5", "-1m", "25h", "soon"} {
		if _, err := ParseMaxClockSkew(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_MAX_CLOCK_SKEW": "90s"}))
	if err != nil || cfg.MaxClockSkew != 90*time.Second || cfg.CheckMaxClockSkew() != nil {
		t.Fatal(cfg.MaxClockSkew, err)
	}
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_MAX_CLOCK_SKEW": "-5m"})); err == nil {
		t.Fatal("a negative skew")
	}
	cfg, _ = FromEnv(env(map[string]string{"CLEARANCE_MAX_CLOCK_SKEW": "0"}))
	if cfg.MaxClockSkew >= 0 || cfg.CheckMaxClockSkew() != ErrSkewOffNeedsMemory {
		t.Fatal("off on a durable store")
	}
	cfg.Memory = true
	if cfg.CheckMaxClockSkew() != nil {
		t.Fatal("off is allowed with --memory")
	}
}

func TestBuildNeedsAStoreAndAnAuthenticator(t *testing.T) {
	if _, err := Build(context.Background(), Config{Memory: true}, nil, nil); err == nil {
		t.Fatal("built without an authenticator")
	}
	if _, err := Build(context.Background(), Config{Auth: DevAuthenticator()}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "CLEARANCE_DSN") {
		t.Fatal(err)
	}
}

func TestDevAuthenticator(t *testing.T) {
	a := DevAuthenticator()
	p, err := a.Authenticate(context.Background(), "user:alice")
	if err != nil || p.ID != "user:alice" || !p.IsPerson() {
		t.Fatal(p, err)
	}
	p, err = a.Authenticate(context.Background(), "autopilot-system/clearance")
	if err != nil || p.IsPerson() {
		t.Fatal(p, err)
	}
	if _, err := a.Authenticate(context.Background(), "two words"); err == nil {
		t.Fatal("accepted a token with a space")
	}
}

// TestRunServesAndShutsDownOnCancel is `clearance core --memory`: it serves, and a cancelled context (SIGTERM in
// main) shuts it down cleanly.
func TestRunServesAndShutsDownOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	done := make(chan error, 1)
	cfg := Config{Memory: true, Listen: "127.0.0.1:0", Auth: DevAuthenticator(), ExpireEvery: 10 * time.Millisecond}
	go func() {
		done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), func(a string) { addr <- a })
	}()
	var a string
	select {
	case a = <-addr:
	case err := <-done:
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + a + "/readyz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	time.Sleep(30 * time.Millisecond) // a few expiry ticks
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// Hangar's Flight registry (decided 2026-11-03): an image bump from it stays tier 1, anything else is tier 2. Unset
// keeps the product default, any registry.
func TestTrustedRegistriesFromEnv(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x",
		"CLEARANCE_TRUSTED_REGISTRIES": "ghcr.io/riley-roooo/, registry.example/flight/"}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Gate.TrustedRegistries, "|") != "ghcr.io/riley-roooo/|registry.example/flight/" {
		t.Fatalf("%q", cfg.Gate.TrustedRegistries)
	}
	cfg, err = FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x"}))
	if err != nil || len(cfg.Gate.TrustedRegistries) != 0 {
		t.Fatalf("default: %q %v", cfg.Gate.TrustedRegistries, err)
	}
}

// A placeholder tree digest is flagged unless the deployment refuses it (flag is the default for one release; G-TF-1).
func TestTheUnboundTreeSetting(t *testing.T) {
	for v, want := range map[string]string{"": "flag", "flag": "flag", "refuse": "refuse"} {
		cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x", "CLEARANCE_GATE_UNBOUND_TREE": v}))
		if err != nil || cfg.Gate.UnboundTree != want {
			t.Errorf("%q: %q %v", v, cfg.Gate.UnboundTree, err)
		}
	}
}

func TestFreshAuthConfig(t *testing.T) {
	f, err := ParseFreshAuth("", "", "", "")
	if err != nil || f.Tier2 != 0 || f.Tier3Breakglass != 0 || f.Delegates != "exempt" {
		t.Fatalf("default is no requirement: %+v %v", f, err)
	}
	if f, err = ParseFreshAuth("30m", "15m", "require", "refuse"); err != nil || f.Tier2 != 30*time.Minute || f.Tier3Breakglass != 15*time.Minute || f.Delegates != "require" || f.TokenTime != "refuse" {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err = ParseFreshAuth("0", "", "", ""); err != nil || f.Tier2 != 0 {
		t.Fatalf("0 is off: %+v %v", f, err)
	}
	for _, bad := range [][4]string{{"10s"}, {"25h"}, {"", "soon"}, {"-5m"}, {"", "", "maybe"}, {"", "", "", "maybe"}, {"", "", "", "Accept"}} {
		if _, err := ParseFreshAuth(bad[0], bad[1], bad[2], bad[3]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	cfg, err := FromEnv(func(k string) string {
		return map[string]string{"CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS": "15m", "CLEARANCE_FRESH_AUTH_TOKEN_TIME": "accept", "CLEARANCE_DELEGATE_PERSON_ALLOWED": "user:*@x.example, user:y",
			"CLEARANCE_VIAS_EXTRA": "portal"}[k]
	})
	if err != nil || cfg.Gate.Fresh.Tier3Breakglass != 15*time.Minute || cfg.Gate.Fresh.TokenTime != "accept" || len(cfg.Gate.DelegatePersons) != 2 || len(cfg.Gate.ExtraVias) != 1 {
		t.Fatalf("%+v %v", cfg.Gate, err)
	}
	for _, bad := range []string{"Portal", "cli", "a b", "-x"} {
		if _, err := FromEnv(func(k string) string { return map[string]string{"CLEARANCE_VIAS_EXTRA": bad}[k] }); err == nil {
			t.Errorf("CLEARANCE_VIAS_EXTRA=%q accepted", bad)
		}
	}
}

// One warning at each start while a limit is set and a token without auth_time is refused, and the start goes on.
func TestTheStartWarningAboutTheSignInTime(t *testing.T) {
	const glass, check = "open or close break-glass", "core/tokens/#sign-in-time-check"
	for _, setting := range []string{"", "refuse", "accept"} {
		for _, c := range []struct{ tier2, tier3 string }{{"", ""}, {"0", "0"}, {"8h", ""}, {"", "15m"}, {"8h", "15m"}} {
			fresh, err := ParseFreshAuth(c.tier2, c.tier3, "", setting)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if setting != "accept" && (fresh.Tier2 > 0 || fresh.Tier3Breakglass > 0) {
				want = 1
			}
			cfg := Config{Memory: true, Version: "test", Auth: DevAuthenticator(), MaxClockSkew: -1}
			cfg.Gate.Fresh = fresh
			for start := range 2 {
				var logs bytes.Buffer
				core, err := Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(&logs, nil)))
				if err != nil {
					t.Fatalf("%q %+v: the start stopped: %v", setting, c, err)
				}
				core.Close()
				out := logs.String()
				if n := strings.Count(out, check); n != want || strings.Count(out, "CLEARANCE_FRESH_AUTH_TOKEN_TIME") != want {
					t.Errorf("%q %+v, start %d: %d warnings, want %d: %s", setting, c, start, n, want, out)
				}
				if got := strings.Contains(out, glass); got != (want == 1 && fresh.Tier3Breakglass > 0) {
					t.Errorf("%q %+v: names break-glass: %v", setting, c, got)
				}
			}
		}
	}
}

func TestTheTLSListenerSettings(t *testing.T) {
	base := map[string]string{"CLEARANCE_DSN": "postgres://x", "CLEARANCE_BUNDLES": "/b/hangar.json", "AGENT_LOGINS": vocabtest.AgentLogin}
	with := func(kv map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range kv {
			m[k] = v
		}
		return m
	}
	cfg, err := FromEnv(env(base))
	if err != nil || cfg.TLS.Addr != "" || cfg.Listen != ":8080" {
		t.Fatalf("off by default: %+v %v", cfg.TLS, err)
	}
	tls := map[string]string{"CLEARANCE_TLS_LISTEN": ":8443", "CLEARANCE_TLS_CERT_FILE": "/etc/tls/tls.crt", "CLEARANCE_TLS_KEY_FILE": "/etc/tls/tls.key"}
	cfg, err = FromEnv(env(with(tls)))
	if err != nil || cfg.TLS.Addr != ":8443" || cfg.TLS.CertFile != "/etc/tls/tls.crt" || cfg.Listen != ":8080" {
		t.Fatalf("on: %+v %v", cfg.TLS, err)
	}
	// plain http dropped, the last step of the rollout
	if cfg, err = FromEnv(env(with(map[string]string{"CLEARANCE_TLS_LISTEN": ":8443", "CLEARANCE_TLS_CERT_FILE": "/c", "CLEARANCE_TLS_KEY_FILE": "/k", "CLEARANCE_LISTEN": "off"}))); err != nil || cfg.Listen != "off" {
		t.Fatalf("plain off: %v", err)
	}
	for _, bad := range []map[string]string{
		{"CLEARANCE_TLS_LISTEN": ":8443"},
		{"CLEARANCE_TLS_CERT_FILE": "/c", "CLEARANCE_TLS_KEY_FILE": "/k"},
		{"CLEARANCE_LISTEN": "off"},
	} {
		if _, err := FromEnv(env(with(bad))); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestTheAuthzenPublicURLIsAnHTTPSBaseURLOrTheCoreWillNotStart(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_AUTHZEN_PUBLIC_URL": "https://clearance.example/"}))
	if err != nil || cfg.AuthzenPublicURL != "https://clearance.example" {
		t.Fatalf("%q %v", cfg.AuthzenPublicURL, err)
	}
	if cfg, err = FromEnv(env(nil)); err != nil || cfg.AuthzenPublicURL != "" {
		t.Fatalf("unset: %q %v", cfg.AuthzenPublicURL, err)
	}
	for _, bad := range []string{"http://clearance.example", "clearance.example", "https://clearance.example/pdp", "https://u:p@clearance.example",
		"https://clearance.example?x=1", "https://clearance.example#f", "https://", "https://:443"} {
		if _, err := FromEnv(env(map[string]string{"CLEARANCE_AUTHZEN_PUBLIC_URL": bad})); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// GW-5: CLEARANCE_CLIENT_CA_FILE is read on the https listener only, and a file that cannot be used stops the start.
func TestTheClientCAFileSetting(t *testing.T) {
	base := map[string]string{"CLEARANCE_DSN": "postgres://x", "CLEARANCE_BUNDLES": "/b/hangar.json", "AGENT_LOGINS": vocabtest.AgentLogin}
	with := func(kv map[string]string) map[string]string {
		m := map[string]string{}
		for _, src := range []map[string]string{base, kv} {
			for k, v := range src {
				m[k] = v
			}
		}
		return m
	}
	tls := map[string]string{"CLEARANCE_TLS_LISTEN": ":8443", "CLEARANCE_TLS_CERT_FILE": "/c", "CLEARANCE_TLS_KEY_FILE": "/k"}
	cfg, err := FromEnv(env(base))
	if err != nil || cfg.TLS.ClientCAFile != "" {
		t.Fatalf("unset: %q %v", cfg.TLS.ClientCAFile, err)
	}
	cfg, err = FromEnv(env(with(map[string]string{"CLEARANCE_TLS_LISTEN": tls["CLEARANCE_TLS_LISTEN"], "CLEARANCE_TLS_CERT_FILE": "/c",
		"CLEARANCE_TLS_KEY_FILE": "/k", "CLEARANCE_CLIENT_CA_FILE": "/etc/clearance/client-ca/ca.pem"})))
	if err != nil || cfg.TLS.ClientCAFile != "/etc/clearance/client-ca/ca.pem" {
		t.Fatalf("set: %q %v", cfg.TLS.ClientCAFile, err)
	}
	if _, err := FromEnv(env(with(map[string]string{"CLEARANCE_CLIENT_CA_FILE": "/ca.pem"}))); err == nil {
		t.Error("a client CA file without an https listener was accepted: it would silently do nothing")
	}
}

func TestACoreWhoseClientCAFileCannotBeUsedDoesNotStart(t *testing.T) {
	dir := t.TempDir()
	crt, key := tlstest.NewCA(t, "server").WriteServer(t, dir)
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]string{"missing": filepath.Join(dir, "nope.pem"), "empty": empty} {
		cfg := Config{Memory: true, Listen: "127.0.0.1:0", Auth: DevAuthenticator(),
			TLS: tlsutil.Listener{Addr: "127.0.0.1:0", CertFile: crt, KeyFile: key, ClientCAFile: f}}
		done := make(chan error, 1)
		go func() { done <- Run(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "client CA") {
				t.Errorf("%s: Run returned %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the core started with an unusable client CA file", name)
		}
	}
}

// OC-3: the business key needs the HMAC key, of at least 32 bytes.
func TestTheCorrelationHMACKeySetting(t *testing.T) {
	dir := t.TempDir()
	file := func(n int) string {
		p := filepath.Join(dir, fmt.Sprint(n))
		if err := os.WriteFile(p, bytes.Repeat([]byte("k"), n), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := map[string]string{"CLEARANCE_DSN": "postgres://x", "CLEARANCE_CORRELATION_BUSINESS_KEY": "ticket"}
	with := func(path string) (Config, error) {
		m := maps.Clone(base)
		m["CLEARANCE_CORRELATION_HMAC_KEY_FILE"] = path
		return FromEnv(env(m))
	}
	_, err := with("")
	if !errors.Is(err, correlation.ErrNoKey) || !strings.Contains(err.Error(), "CLEARANCE_CORRELATION_BUSINESS_KEY") ||
		!strings.Contains(err.Error(), "CLEARANCE_CORRELATION_HMAC_KEY_FILE") {
		t.Errorf("no key: %v", err)
	}
	for _, p := range []string{file(31), filepath.Join(dir, "absent")} {
		if _, err := with(p); err == nil || !strings.Contains(err.Error(), "CLEARANCE_CORRELATION_HMAC_KEY_FILE") {
			t.Errorf("%s: %v", p, err)
		}
	}
	cfg, err := with(file(32))
	if err != nil || len(cfg.CorrelationHMACKey) != 32 {
		t.Fatalf("%d %v", len(cfg.CorrelationHMACKey), err)
	}
}
