package charttest

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/core"
)

// OC-1: core.correlation.businessKey is CLEARANCE_CORRELATION_BUSINESS_KEY. Unset renders nothing (no baggage is read); a key
// is passed through and the core accepts it; a value that is not a baggage key is refused at render.
func TestCorrelationBusinessKeyRendersOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	if _, ok := env(container(t, find(render(t, base...), "Deployment", "t-clearance-core")))["CLEARANCE_CORRELATION_BUSINESS_KEY"]; ok {
		t.Error("CLEARANCE_CORRELATION_BUSINESS_KEY is rendered with core.correlation.businessKey unset")
	}
	on := env(container(t, find(render(t, append(base, "--set", "core.correlation.businessKey=ticket")...), "Deployment",
		"t-clearance-core")))["CLEARANCE_CORRELATION_BUSINESS_KEY"]
	if on != "ticket" {
		t.Fatalf("rendered %q", on)
	}
	if _, err := core.ParseCorrelationBusinessKey(on); err != nil {
		t.Errorf("the core refuses the render: %v", err)
	}
	// "a,b" is escaped so Helm's --set parser passes it to the chart whole (an unescaped comma fails in Helm, not the chart).
	for _, bad := range []string{"a b", "k=v", `a\,b`} {
		out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), "--set", "core.correlation.businessKey="+bad)...)
		if err == nil {
			t.Errorf("%q rendered:\n%.300s", bad, out)
		} else if !strings.Contains(out, "businessKey") {
			t.Errorf("%q was refused, but not by the chart check on businessKey:\n%.300s", bad, out)
		}
	}
}

// correlationEnv is the core's env with core.correlation.businessKey set, for TestFullCoversEveryCoreVariable.
func correlationEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.correlation.businessKey=ticket")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
