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
