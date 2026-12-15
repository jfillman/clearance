package main

import (
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

// Two gated Applications deploying into one namespace each get their own wait Job: with one fixed name the hook's
// BeforeHookCreation policy made each delete the other's.
func TestWaitJobNameIsPerApplication(t *testing.T) {
	name := func(app, env, cluster string) string {
		t.Helper()
		cfg := Config{Destination: "shared-ns", App: app, Env: env, Cluster: cluster, WaitImage: "ghcr.io/example/wait:test",
			WaitTimeout: time.Hour, CoreURL: "https://clearance.example.test"}
		job, err := WaitJob(cfg, "ch-1")
		if err != nil {
			t.Fatal(err)
		}
		md := job["metadata"].(map[string]any)
		if md["namespace"] != "shared-ns" {
			t.Fatalf("%v", md)
		}
		return md["name"].(string)
	}
	a, b := name("web", "prod", "example-cluster"), name("api", "prod", "example-cluster")
	if a == b {
		t.Fatalf("two Applications in one namespace share the wait Job %q", a)
	}
	if again := name("web", "prod", "example-cluster"); again != a {
		t.Fatalf("the same Application got %q, then %q", a, again)
	}
	for _, n := range []string{a, b} {
		if len(n) > 63 || !waitname.Is(n) || n != waitname.For("web", "prod", "example-cluster") && n != waitname.For("api", "prod", "example-cluster") {
			t.Fatalf("%q: want clearance-awaiting-approval-<10 hex>, at most 63 characters", n)
		}
	}
}
