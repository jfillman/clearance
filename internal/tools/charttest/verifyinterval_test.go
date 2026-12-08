package charttest

import "testing"

// core.verifyInterval is CLEARANCE_VERIFY_INTERVAL on the core: nothing is rendered while it is unset (the core's default,
// 24h, applies), and the value is passed through when set.
func TestCoreVerifyIntervalRendersOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	if _, ok := env(container(t, find(render(t, base...), "Deployment", "t-clearance-core")))["CLEARANCE_VERIFY_INTERVAL"]; ok {
		t.Error("CLEARANCE_VERIFY_INTERVAL is rendered with core.verifyInterval unset")
	}
	on := render(t, append(base, "--set", "core.verifyInterval=12h")...)
	if got := env(container(t, find(on, "Deployment", "t-clearance-core")))["CLEARANCE_VERIFY_INTERVAL"]; got != "12h" {
		t.Errorf("CLEARANCE_VERIFY_INTERVAL = %q, want 12h", got)
	}
}

// verifyIntervalEnv is the core's env with core.verifyInterval set, for TestFullCoversEveryCoreVariable: full-values.yaml stays
// as the last release's so the default render does not change.
func verifyIntervalEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.verifyInterval=12h")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
