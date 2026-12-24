package charttest

import "testing"

// gate.requireVerifiedApplyPath (SDK-10) renders CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH, comma-separated; unset renders
// nothing (the default render stays the last release's).
func TestRequireVerifiedApplyPathRendersTheVariable(t *testing.T) {
	e := env(container(t, find(render(t, "-f", valuesFile("full-values.yaml"), "--set-json",
		`gate.requireVerifiedApplyPath=["com.example.*:*/prod","db-*/prod"]`), "Deployment", "t-clearance-core")))
	if got := e["CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH"]; got != "com.example.*:*/prod,db-*/prod" {
		t.Fatalf("CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH = %q", got)
	}
	if _, set := env(container(t, find(render(t, "-f", valuesFile("full-values.yaml")), "Deployment", "t-clearance-core")))["CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH"]; set {
		t.Fatal("rendered without being set")
	}
}

// requireApplyPathEnv is the core's variables with gate.requireVerifiedApplyPath set, for TestFullCoversEveryCoreVariable.
func requireApplyPathEnv(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for k := range env(container(t, find(render(t, "-f", valuesFile("full-values.yaml"), "--set-json",
		`gate.requireVerifiedApplyPath=["*/prod"]`), "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
