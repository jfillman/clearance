package charttest

import (
	"testing"

	"github.com/jfillman/clearance/internal/server"
)

// SC-9: core.recordsInflight.max and .wait are CLEARANCE_RECORDS_INFLIGHT and CLEARANCE_RECORDS_INFLIGHT_WAIT. Unset
// ("") renders nothing (the core's defaults, 64 slots and a 2s wait, apply, and the default render stays the last
// release's); a value is passed through, 0 included (0 turns the bound off); a negative count or a wait that is not a
// duration is refused at render.
func TestCoreRecordsInflightRendersOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	e := env(container(t, find(render(t, base...), "Deployment", "t-clearance-core")))
	for _, n := range []string{"CLEARANCE_RECORDS_INFLIGHT", "CLEARANCE_RECORDS_INFLIGHT_WAIT"} {
		if _, ok := e[n]; ok {
			t.Errorf("%s is rendered with core.recordsInflight unset", n)
		}
	}
	on := env(container(t, find(render(t, append(base, "--set", "core.recordsInflight.max=128", "--set", "core.recordsInflight.wait=500ms")...),
		"Deployment", "t-clearance-core")))
	if on["CLEARANCE_RECORDS_INFLIGHT"] != "128" || on["CLEARANCE_RECORDS_INFLIGHT_WAIT"] != "500ms" {
		t.Errorf("max %q wait %q, want 128 and 500ms", on["CLEARANCE_RECORDS_INFLIGHT"], on["CLEARANCE_RECORDS_INFLIGHT_WAIT"])
	}
	if _, err := server.ParseRecordsInflight(on["CLEARANCE_RECORDS_INFLIGHT"], on["CLEARANCE_RECORDS_INFLIGHT_WAIT"]); err != nil {
		t.Errorf("the core refuses the render: %v", err)
	}
	off := env(container(t, find(render(t, append(base, "--set", "core.recordsInflight.max=0")...), "Deployment", "t-clearance-core")))
	if v, ok := off["CLEARANCE_RECORDS_INFLIGHT"]; !ok || v != "0" {
		t.Errorf("max 0: CLEARANCE_RECORDS_INFLIGHT %q (rendered %v), want 0", v, ok)
	}
	for _, bad := range [][]string{{"--set", "core.recordsInflight.max=-1"}, {"--set", "core.recordsInflight.max=x"},
		{"--set", "core.recordsInflight.wait=2"}, {"--set", "core.recordsInflight.wait=soon"}} {
		if out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), bad...)...); err == nil {
			t.Errorf("%v rendered:\n%.300s", bad, out)
		}
	}
}

// recordsInflightEnv is the core's env with core.recordsInflight set, for TestFullCoversEveryCoreVariable.
func recordsInflightEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.recordsInflight.max=128", "--set", "core.recordsInflight.wait=500ms")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
