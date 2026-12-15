package core

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"slices"
	"testing"

	"github.com/jfillman/clearance/internal/deprecation"
)

// SEP-3: the neutral directory names and their deprecated aliases read to the same Config; only the old names report a
// deprecation, which Build counts and logs at start.
func TestDirectoryNeutralNames(t *testing.T) {
	base := map[string]string{"CLEARANCE_VERIFIERS": "example-system/verifier"}
	with := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	read := func(m map[string]string) Config {
		t.Helper()
		cfg, err := FromEnv(env(with(m)))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	old := read(map[string]string{"BACKSTAGE_URL": "http://catalog.example.com:7007", "BACKSTAGE_TOKEN_FILE": "/t/token"})
	neu := read(map[string]string{"CLEARANCE_DIRECTORY_URL": "http://catalog.example.com:7007", "CLEARANCE_DIRECTORY_TOKEN_FILE": "/t/token"})
	both := read(map[string]string{"CLEARANCE_DIRECTORY_URL": "http://catalog.example.com:7007", "CLEARANCE_DIRECTORY_TOKEN_FILE": "/t/token",
		"BACKSTAGE_URL": "http://other.example.com", "BACKSTAGE_TOKEN_FILE": "/t/other"})
	neither := read(nil)
	if old.BackstageURL != "http://catalog.example.com:7007" || old.BackstageTokenFile != "/t/token" {
		t.Fatalf("old names: %q %q", old.BackstageURL, old.BackstageTokenFile)
	}
	if !slices.Equal(old.Deprecated, []string{"D-backstage-env"}) || !slices.Equal(both.Deprecated, old.Deprecated) ||
		len(neu.Deprecated) != 0 || len(neither.Deprecated) != 0 {
		t.Fatalf("deprecated: old %v new %v both %v neither %v", old.Deprecated, neu.Deprecated, both.Deprecated, neither.Deprecated)
	}
	for name, c := range map[string]Config{"new only": neu, "both": both} {
		c.Deprecated = old.Deprecated
		if !reflect.DeepEqual(c, old) {
			t.Errorf("%s does not read as the old names do:\n%+v\n%+v", name, c, old)
		}
	}
	if neither.BackstageURL != "" || neither.DirectoryFile != "" {
		t.Fatalf("neither: %q %q", neither.BackstageURL, neither.DirectoryFile)
	}

	build := func(cfg Config) (string, uint64) {
		t.Helper()
		before := deprecation.Default.Count("D-backstage-env")
		var logs bytes.Buffer
		cfg.Memory, cfg.Auth = true, DevAuthenticator()
		c, err := Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if c.Gate.Directory == nil || c.Gate.Owners == nil {
			t.Fatal("no directory wired")
		}
		return logs.String(), deprecation.Default.Count("D-backstage-env") - before
	}
	if _, n := build(old); n != 1 {
		t.Errorf("old names: %d deprecated uses counted, want 1", n)
	}
	neu.DirectoryTokenAudience = "example-audience"
	logs, n := build(neu)
	if n != 0 {
		t.Errorf("new names: %d deprecated uses counted, want 0", n)
	}
	if !bytes.Contains([]byte(logs), []byte("token_audience=example-audience")) {
		t.Errorf("the start does not log the token audience: %s", logs)
	}
}
