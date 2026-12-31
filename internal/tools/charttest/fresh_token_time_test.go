package charttest

import (
	"strings"
	"testing"
)

// gate.freshAuthTokenTime: the core and the web server get the same value, nothing renders when it is empty, and another
// value is refused.
func TestTheTokenTimeSettingReachesTheCoreAndTheWeb(t *testing.T) {
	const name = "CLEARANCE_FRESH_AUTH_TOKEN_TIME"
	values := func(v string) []string {
		return []string{"-f", "../../../charts/clearance/ci/full-values.yaml", "--set", "gate.freshAuthTokenTime=" + v}
	}
	for _, v := range []string{"accept", "refuse", ""} {
		out, err := helm(t, values(v)...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		docs := decodeDocs(t, out)
		for _, d := range []string{"Deployment/<nil>/t-clearance-core", "Deployment/<nil>/t-clearance-web"} {
			doc := docs[d]
			if doc == nil {
				t.Fatalf("no %s in the render", d)
			}
			got := env(get(doc, "spec", "template", "spec", "containers").([]any)[0].(obj))[name]
			if got != v {
				t.Errorf("%s with %q: %q", d, v, got)
			}
		}
		if v == "" && strings.Contains(out, name) {
			t.Error("an empty value renders")
		}
	}
	if out, err := helm(t, values("maybe")...); err == nil {
		t.Errorf("maybe was accepted: %d bytes", len(out))
	}
}
