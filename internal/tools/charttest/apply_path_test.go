package charttest

import (
	"strings"
	"testing"
)

// gate.requireVerifiedApplyPath (SDK-10) is reserved: the core records no apply path as verified yet, so the chart
// refuses a value and says why, and renders without one.
func TestRequireVerifiedApplyPathIsRefusedAtRender(t *testing.T) {
	out, err := helm(t, "-f", valuesFile("full-values.yaml"), "--set-json", `gate.requireVerifiedApplyPath=["*/prod"]`)
	if err == nil || !strings.Contains(out+err.Error(), "gate.requireVerifiedApplyPath cannot be met") || !strings.Contains(out+err.Error(), "never verified") {
		t.Fatalf("err %v\n%s", err, out)
	}
	if _, set := env(container(t, find(render(t, "-f", valuesFile("full-values.yaml")), "Deployment", "t-clearance-core")))["CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH"]; set {
		t.Fatal("rendered without being set")
	}
}
