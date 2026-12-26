package charttest

import (
	"testing"

	"github.com/jfillman/clearance/internal/core"
)

// GW-2: core.authzen.publicURL is CLEARANCE_AUTHZEN_PUBLIC_URL. Unset renders nothing (the route is 404); a value is passed
// through and the core accepts it; a value that is not an https base URL is refused at render.
func TestAuthzenPublicURLRendersOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	if _, ok := env(container(t, find(render(t, base...), "Deployment", "t-clearance-core")))["CLEARANCE_AUTHZEN_PUBLIC_URL"]; ok {
		t.Error("CLEARANCE_AUTHZEN_PUBLIC_URL is rendered with core.authzen.publicURL unset")
	}
	on := env(container(t, find(render(t, append(base, "--set", "core.authzen.publicURL=https://clearance.example")...), "Deployment",
		"t-clearance-core")))["CLEARANCE_AUTHZEN_PUBLIC_URL"]
	if on != "https://clearance.example" {
		t.Fatalf("rendered %q", on)
	}
	if _, err := core.ParseAuthzenPublicURL(on); err != nil {
		t.Errorf("the core refuses the render: %v", err)
	}
	for _, bad := range []string{"http://clearance.example", "clearance.example", "https://clearance.example/path"} {
		if out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), "--set", "core.authzen.publicURL="+bad)...); err == nil {
			t.Errorf("%q rendered:\n%.300s", bad, out)
		}
	}
}

// authzenEnv is the core's env with core.authzen.publicURL set, for TestFullCoversEveryCoreVariable.
func authzenEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.authzen.publicURL=https://clearance.example")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
