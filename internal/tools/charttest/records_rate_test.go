package charttest

import "testing"

// SC-5: core.recordsRateLimit.perSecond and .burst are CLEARANCE_RECORDS_RATE and CLEARANCE_RECORDS_BURST. Unset ("") renders
// nothing (the core's defaults, 50 a second and a burst of 500, apply, and the default render stays the last release's); a
// value is passed through, 0 included (0 turns the limit off); a negative rate or a burst under 1 is refused at render.
func TestCoreRecordsRateLimitRendersOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	e := env(container(t, find(render(t, base...), "Deployment", "t-clearance-core")))
	for _, n := range []string{"CLEARANCE_RECORDS_RATE", "CLEARANCE_RECORDS_BURST"} {
		if _, ok := e[n]; ok {
			t.Errorf("%s is rendered with core.recordsRateLimit unset", n)
		}
	}
	on := env(container(t, find(render(t, append(base, "--set", "core.recordsRateLimit.perSecond=20", "--set", "core.recordsRateLimit.burst=200")...),
		"Deployment", "t-clearance-core")))
	if on["CLEARANCE_RECORDS_RATE"] != "20" || on["CLEARANCE_RECORDS_BURST"] != "200" {
		t.Errorf("rate %q burst %q, want 20 and 200", on["CLEARANCE_RECORDS_RATE"], on["CLEARANCE_RECORDS_BURST"])
	}
	off := env(container(t, find(render(t, append(base, "--set", "core.recordsRateLimit.perSecond=0")...), "Deployment", "t-clearance-core")))
	if v, ok := off["CLEARANCE_RECORDS_RATE"]; !ok || v != "0" {
		t.Errorf("perSecond 0: CLEARANCE_RECORDS_RATE %q (rendered %v), want 0", v, ok)
	}
	for _, bad := range [][]string{{"--set", "core.recordsRateLimit.perSecond=-1"}, {"--set", "core.recordsRateLimit.burst=0"},
		{"--set", "core.recordsRateLimit.burst=x"}} {
		if out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), bad...)...); err == nil {
			t.Errorf("%v rendered:\n%.300s", bad, out)
		}
	}
}

// recordsRateEnv is the core's env with core.recordsRateLimit set, for TestFullCoversEveryCoreVariable.
func recordsRateEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.recordsRateLimit.perSecond=20", "--set", "core.recordsRateLimit.burst=200")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
