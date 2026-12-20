package charttest

import "testing"

// api.sessionReaders is CLEARANCE_API_SESSION_READERS on the api: nothing is rendered while it is unset, the globs are
// passed through comma-separated when set, and a glob with no literal character is refused at render (GW-6).
func TestAPISessionReadersRenderOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	api := func(objs []obj) map[string]string {
		return env(container(t, find(objs, "Deployment", "t-clearance-api")))
	}
	if _, ok := api(render(t, base...))["CLEARANCE_API_SESSION_READERS"]; ok {
		t.Error("CLEARANCE_API_SESSION_READERS is rendered with api.sessionReaders unset")
	}
	on := render(t, append(base, "--set", "api.sessionReaders={gateways/one,gateways/two-*,[a]b/*}")...)
	if got := api(on)["CLEARANCE_API_SESSION_READERS"]; got != "gateways/one,gateways/two-*,[a]b/*" {
		t.Errorf("CLEARANCE_API_SESSION_READERS = %q", got)
	}
	for _, bad := range []string{"{*}", "{?}", "{**}", "{[ab]}", "{[a-z]*}", "{?[ab]*}", "{gateways/one,*}"} {
		if _, err := helm(t, append(base, "--set", "api.sessionReaders="+bad)...); err == nil {
			t.Errorf("api.sessionReaders=%s rendered", bad)
		}
	}
}

// sessionReadersEnv is the api's env with api.sessionReaders set, for TestFullCoversEveryAPIVariable: full-values.yaml stays
// as the last release's so the default render does not change.
func sessionReadersEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "api.sessionReaders={gateways/one}")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-api"))) {
		out[k] = true
	}
	return out
}
