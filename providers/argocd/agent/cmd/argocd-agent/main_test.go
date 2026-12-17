package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// runErr is run() with args: the error it stopped with and what it logged. Out of a cluster a run that gets past its
// settings stops at its in-cluster identity.
func runErr(t *testing.T, args ...string) (error, string) {
	t.Helper()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldArgs, oldErr := os.Args, os.Stderr
	os.Args, os.Stderr = append([]string{"argocd-agent"}, args...), w
	runErr := run()
	os.Args, os.Stderr = oldArgs, oldErr
	w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return runErr, string(b)
}

// SEP-5: with no product domain named and the legacy grant group, the program stops at start with the two lines to add,
// before it reaches the cluster. With a domain named (the legacy one included), or a ClearanceGrant group of the
// install's own, it goes on to its settings (and stops at its in-cluster identity here).
func TestStopsWhenNoProductDomainIsNamed(t *testing.T) {
	t.Setenv("CLEARANCE_PRODUCT_DOMAIN", "")
	t.Setenv("CLEARANCE_DOMAIN_STEP", "")
	t.Setenv("CLEARANCE_GRANT_API", "")
	args := []string{"--cluster=c1", "--api-url=http://api.invalid", "--core-url=http://core.invalid", "--projects=apps", "--state-namespace=clearance-system"}
	for _, extra := range [][]string{nil, {"--grant-api=clearance.hangar.io/v1"}, {"--product-domain= "}} {
		err, _ := runErr(t, append(args[:len(args):len(args)], extra...)...)
		if err == nil || strings.Contains(err.Error(), "not in a cluster") {
			t.Fatalf("%v: unnamed, the program went on: %v", extra, err)
		}
		for _, want := range []string{"no product domain is named", "A new install sets CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev and CLEARANCE_DOMAIN_STEP=3;",
			"an existing install keeps its names with CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io", "--grant-api"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%v: the error lacks %q: %v", extra, want, err)
			}
		}
	}
	for _, extra := range [][]string{{"--product-domain=clearance.hangar.io"}, {"--product-domain=clearance.example"}, {"--product-domain=clearancehq.dev", "--domain-step=3"},
		{"--grant-api=grants.example/v1"}} {
		if err, out := runErr(t, append(args[:len(args):len(args)], extra...)...); err == nil || !strings.Contains(err.Error(), "not in a cluster") {
			t.Errorf("%v: stopped with %v, want \"not in a cluster\"\n%s", extra, err, out)
		}
	}
	t.Setenv("CLEARANCE_PRODUCT_DOMAIN", "clearance.hangar.io")
	if err, out := runErr(t, args...); err == nil || !strings.Contains(err.Error(), "not in a cluster") {
		t.Errorf("CLEARANCE_PRODUCT_DOMAIN named: stopped with %v\n%s", err, out)
	}
}
