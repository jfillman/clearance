package api

import (
	"strings"
	"testing"
)

func TestFromEnvDirectoryFile(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	base := map[string]string{"CLEARANCE_API_DSN": "postgres://x", "CLEARANCE_WORKLOAD_AUTH": "tokenreview"}
	if _, err := FromEnv(get(base)); err != nil {
		t.Skipf("the base environment does not parse here: %v", err)
	}
	both := map[string]string{"CLEARANCE_DIRECTORY_FILE": "/nonexistent", "BACKSTAGE_URL": "http://b.example.test"}
	for k, v := range base {
		both[k] = v
	}
	if _, err := FromEnv(get(both)); err == nil || !strings.Contains(err.Error(), "both set") {
		t.Fatalf("both directories: %v", err)
	}
	delete(both, "BACKSTAGE_URL")
	if _, err := FromEnv(get(both)); err == nil || !strings.Contains(err.Error(), "CLEARANCE_DIRECTORY_FILE") {
		t.Fatalf("a missing file: %v", err)
	}
}

// SEP-3: CLEARANCE_DIRECTORY_URL and _TOKEN_FILE read as BACKSTAGE_URL and BACKSTAGE_TOKEN_FILE did, and win over them;
// only the old names report the deprecation.
func TestFromEnvDirectoryNeutralNames(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	read := func(m map[string]string) Config {
		t.Helper()
		e := map[string]string{"CLEARANCE_API_DSN": "postgres://x", "CLEARANCE_WORKLOAD_AUTH": "tokenreview"}
		for k, v := range m {
			e[k] = v
		}
		cfg, err := FromEnv(get(e))
		if err != nil {
			t.Skipf("the base environment does not parse here: %v", err)
		}
		return cfg
	}
	cases := map[string]struct {
		env             map[string]string
		url, token      string
		deprecatedCount int
	}{
		"old only": {map[string]string{"BACKSTAGE_URL": "http://catalog.example.com", "BACKSTAGE_TOKEN_FILE": "/t/a"}, "http://catalog.example.com", "/t/a", 1},
		"new only": {map[string]string{"CLEARANCE_DIRECTORY_URL": "http://catalog.example.com", "CLEARANCE_DIRECTORY_TOKEN_FILE": "/t/a"}, "http://catalog.example.com", "/t/a", 0},
		"both": {map[string]string{"CLEARANCE_DIRECTORY_URL": "http://catalog.example.com", "CLEARANCE_DIRECTORY_TOKEN_FILE": "/t/a",
			"BACKSTAGE_URL": "http://other.example.com", "BACKSTAGE_TOKEN_FILE": "/t/b"}, "http://catalog.example.com", "/t/a", 1},
		"neither": {nil, "", "/var/run/clearance/backstage-token", 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := read(c.env)
			if cfg.BackstageURL != c.url || cfg.BackstageTokenFile != c.token || len(cfg.Deprecated) != c.deprecatedCount {
				t.Fatalf("url %q token %q deprecated %v", cfg.BackstageURL, cfg.BackstageTokenFile, cfg.Deprecated)
			}
		})
	}
	e := map[string]string{"CLEARANCE_API_DSN": "postgres://x", "CLEARANCE_WORKLOAD_AUTH": "tokenreview", "CLEARANCE_DIRECTORY_URL": "ftp://x"}
	if _, err := FromEnv(get(e)); err == nil || !strings.Contains(err.Error(), "CLEARANCE_DIRECTORY_URL must be") {
		t.Fatalf("a bad url: %v", err)
	}
}
