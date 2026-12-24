package core

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/server"
)

// The public verify page does not exist unless CLEARANCE_VERIFY_LISTEN is set: no listener, and no setting of it enables it.
func TestTheVerifyPageIsOffUnlessItsListenAddressIsSet(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x"}))
	if err != nil || cfg.VerifyListen != "" || len(cfg.Statements.IndependentWitnesses) != 0 {
		t.Fatalf("%+v %v", cfg.VerifyListen, err)
	}
	for _, k := range []string{"CLEARANCE_STATEMENT_LOG_KEYS_FILE", "CLEARANCE_STATEMENT_WITNESS_POLICY_FILE", "CLEARANCE_STATEMENT_INDEPENDENT_WITNESSES", "CLEARANCE_VERIFY_PUBLIC_URL", "CLEARANCE_VERIFY_RATE_PER_CLIENT", "CLEARANCE_VERIFY_BURST_PER_CLIENT", "CLEARANCE_VERIFY_RATE_GLOBAL",
		"CLEARANCE_VERIFY_BURST_GLOBAL", "CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS", "CLEARANCE_VERIFY_MAX_CHECKS", "CLEARANCE_VERIFY_DIRECT_EXPOSURE"} {
		v := "5"
		if strings.HasSuffix(k, "EXPOSURE") {
			v = "true"
		}
		if strings.HasSuffix(k, "URL") {
			v = "https://verify.example.com"
		}
		if _, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x", k: v})); err == nil || !strings.Contains(err.Error(), "CLEARANCE_VERIFY_LISTEN") {
			t.Errorf("%s alone: %v", k, err)
		}
	}
}

func TestTheVerifySettingsAreValidated(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "log.pub")
	if err := os.WriteFile(keys, []byte("log+1+AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"CLEARANCE_DSN": "postgres://x", "CLEARANCE_VERIFY_LISTEN": ":8081", "CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS": "1"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	cfg, err := FromEnv(env(with("CLEARANCE_STATEMENT_LOG_KEYS_FILE", keys, "CLEARANCE_STATEMENT_INDEPENDENT_WITNESSES", "w-one, w-two",
		"CLEARANCE_VERIFY_PUBLIC_URL", "https://verify.example.com/", "CLEARANCE_VERIFY_RATE_PER_CLIENT", "12")))
	if err != nil {
		t.Fatal(err)
	}
	o := cfg.Statements
	if cfg.VerifyListen != ":8081" || string(o.LogKeys) != "log+1+AAAA\n" || len(o.IndependentWitnesses) != 2 || o.PublicBaseURL != "https://verify.example.com" || o.ClientPerMinute != 12 || o.TrustedProxyHops != 1 {
		t.Fatalf("%+v", cfg)
	}
	for name, kv := range map[string][]string{
		"http URL":                       {"CLEARANCE_VERIFY_PUBLIC_URL", "http://verify.example.com"},
		"URL with a path":                {"CLEARANCE_VERIFY_PUBLIC_URL", "https://verify.example.com/x"},
		"URL credentials":                {"CLEARANCE_VERIFY_PUBLIC_URL", "https://u:p@verify.example.com"},
		"rate zero":                      {"CLEARANCE_VERIFY_RATE_PER_CLIENT", "0"},
		"rate not a number":              {"CLEARANCE_VERIFY_RATE_GLOBAL", "many"},
		"hops too many":                  {"CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS", "99"},
		"missing key file":               {"CLEARANCE_STATEMENT_LOG_KEYS_FILE", filepath.Join(dir, "nope")},
		"witness with space":             {"CLEARANCE_STATEMENT_INDEPENDENT_WITNESSES", "a b c"},
		"no hops and no direct-exposure": {"CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS", "0"},
		"direct exposure with hops":      {"CLEARANCE_VERIFY_DIRECT_EXPOSURE", "true"},
		"direct exposure not a bool":     {"CLEARANCE_VERIFY_DIRECT_EXPOSURE", "yes"},
	} {
		if _, err := FromEnv(env(with(kv...))); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A direct listener says so, with no hops.
	if _, err := FromEnv(env(with("CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS", "0", "CLEARANCE_VERIFY_DIRECT_EXPOSURE", "true"))); err != nil {
		t.Errorf("a direct listener: %v", err)
	}
}

// Run starts the verify listener only when asked, and it serves the page's own paths (a health probe here) and none of the API's.
func TestRunServesTheVerifyListenerOnlyWhenAsked(t *testing.T) {
	opened := recordListeners(t)
	run := func(verify string) (string, func()) {
		ctx, cancel := context.WithCancel(context.Background())
		addr, done := make(chan string, 1), make(chan error, 1)
		cfg := Config{Memory: true, Listen: "127.0.0.1:0", VerifyListen: verify, Statements: server.StatementOptions{TrustedProxyHops: 1}, Auth: DevAuthenticator(), ExpireEvery: 50 * time.Millisecond}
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
	// Off: the API's listener is the only one Run opens.
	a, stop := run("")
	if got := opened(); len(got) != 1 || got[0] != a {
		t.Errorf("listeners with the verify page off: %v, want only %s", got, a)
	}
	stop()
	// On: its own port answers its own paths, and the API's paths are not there.
	before := len(opened())
	api, stop := run("127.0.0.1:0")
	defer stop()
	got := opened()[before:]
	if len(got) != 2 || got[0] != api || got[1] == api {
		t.Fatalf("listeners with the verify page on: %v (the API's is %s)", got, api)
	}
	va := got[1]
	resp, err := http.Get("http://" + va + "/healthz") // Run is ready only once the verify listener is open
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	for _, p := range []string{"/readyz", "/v1/keys", "/v1/statements", "/healthz/../v1/keys"} {
		// The visitor the one trusted proxy saw: without the header a request is unattributed and shares a tight budget.
		req, _ := http.NewRequest("GET", "http://"+va+p, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.9")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != 404 {
			t.Errorf("%s on the verify port: %d", p, r.StatusCode)
		}
		r.Body.Close()
	}
	// And the API port does not serve the page.
	r, err := http.Get("http://" + api + "/s/st-00000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode == 200 {
		t.Errorf("the API port serves the page: %d", r.StatusCode)
	}
	r.Body.Close()
}

// recordListeners records, until the test ends, the address of every listener Run opens, in the order it opens them.
func recordListeners(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var addrs []string
	real := listen
	listen = func(network, address string) (net.Listener, error) {
		l, err := real(network, address)
		if err == nil {
			mu.Lock()
			addrs = append(addrs, l.Addr().String())
			mu.Unlock()
		}
		return l, err
	}
	t.Cleanup(func() { listen = real })
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(addrs) }
}
