package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// runStderr is run() with args and what it logged. Out of a cluster it stops at its in-cluster identity, after the
// settings are read.
func runStderr(t *testing.T, args ...string) string {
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
	if runErr == nil || !strings.Contains(runErr.Error(), "not in a cluster") {
		t.Fatalf("run stopped with %v, want \"not in a cluster\"\n%s", runErr, b)
	}
	return string(b)
}

// With no product domain set the program warns once at start, with the line that keeps today's names; with one set, the
// legacy domain by name included, it does not.
func TestWarnsOnceWhenNoProductDomainIsSet(t *testing.T) {
	t.Setenv("CLEARANCE_PRODUCT_DOMAIN", "")
	t.Setenv("CLEARANCE_DOMAIN_STEP", "")
	args := []string{"--cluster=c1", "--api-url=http://api.invalid", "--core-url=http://core.invalid", "--projects=apps", "--state-namespace=clearance-system"}
	out := runStderr(t, args...)
	if strings.Count(out, "the product domain is not set") != 1 || !strings.Contains(out, "set productDomain: clearance.hangar.io before") ||
		!strings.Contains(out, `"level":"WARN"`) {
		t.Errorf("unset: want one warning with the line to add:\n%s", out)
	}
	for _, d := range []string{"clearance.hangar.io", "clearance.example"} {
		if out := runStderr(t, append(args[:len(args):len(args)], "--product-domain="+d)...); strings.Contains(out, "the product domain is not set") {
			t.Errorf("--product-domain=%s warned:\n%s", d, out)
		}
	}
	t.Setenv("CLEARANCE_PRODUCT_DOMAIN", "clearance.hangar.io")
	if out := runStderr(t, args...); strings.Contains(out, "the product domain is not set") {
		t.Errorf("CLEARANCE_PRODUCT_DOMAIN set, and warned:\n%s", out)
	}
}
