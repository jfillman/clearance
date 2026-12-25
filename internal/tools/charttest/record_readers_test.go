package charttest

import "testing"

// api.recordReaders is CLEARANCE_API_RECORD_READERS on the api: nothing is rendered while it is unset, the globs are
// passed through comma-separated when set, and a glob with no literal character is refused at render.
func TestAPIRecordReadersRenderOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	api := func(objs []obj) map[string]string {
		return env(container(t, find(objs, "Deployment", "t-clearance-api")))
	}
	if _, ok := api(render(t, base...))["CLEARANCE_API_RECORD_READERS"]; ok {
		t.Error("CLEARANCE_API_RECORD_READERS is rendered with api.recordReaders unset")
	}
	on := render(t, append(base, "--set", "api.recordReaders={exporters/one,exporters/two-*,[a]b/*}")...)
	if got := api(on)["CLEARANCE_API_RECORD_READERS"]; got != "exporters/one,exporters/two-*,[a]b/*" {
		t.Errorf("CLEARANCE_API_RECORD_READERS = %q", got)
	}
	for _, bad := range []string{"{*}", "{?}", "{**}", "{[ab]}", "{[a-z]*}", "{?[ab]*}", "{exporters/one,*}"} {
		if _, err := helm(t, append(base, "--set", "api.recordReaders="+bad)...); err == nil {
			t.Errorf("api.recordReaders=%s rendered", bad)
		}
	}
	// One glob an item: the api splits the list at commas and trims each entry, so these would hide a refused one.
	for _, bad := range []string{`["*,exporters/one"]`, `[" *"]`, `["* "]`, `["exporters/one, *"]`} {
		if _, err := helm(t, append(base, "--set-json", "api.recordReaders="+bad)...); err == nil {
			t.Errorf("api.recordReaders=%s rendered", bad)
		}
	}
}

// recordReadersEnv is the api's env with api.recordReaders set, for TestFullCoversEveryAPIVariable (as sessionReadersEnv).
func recordReadersEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "api.recordReaders={exporters/one}")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-api"))) {
		out[k] = true
	}
	return out
}
