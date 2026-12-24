package charttest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/correlation"
)

// OC-1: core.correlation.businessKey is CLEARANCE_CORRELATION_BUSINESS_KEY. Unset renders nothing (no baggage is read); a key
// is passed through and the core accepts it; a value that is not a baggage key is refused at render.
func TestCorrelationBusinessKeyRendersOnlyWhenSet(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	if _, ok := env(container(t, find(render(t, base...), "Deployment", "t-clearance-core")))["CLEARANCE_CORRELATION_BUSINESS_KEY"]; ok {
		t.Error("CLEARANCE_CORRELATION_BUSINESS_KEY is rendered with core.correlation.businessKey unset")
	}
	keyed := append(append([]string(nil), base...), "--set", "core.correlation.hmacKey.existingSecret=hmac")
	// OC-3: businessKey alone fails with the message the core refuses to start with.
	out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), "--set", "core.correlation.businessKey=ticket")...)
	if err == nil || !strings.Contains(out, correlation.ErrNoKey.Error()) {
		t.Fatalf("businessKey with no hmacKey: %v\n%.400s", err, out)
	}
	on := env(container(t, find(render(t, append(keyed, "--set", "core.correlation.businessKey=ticket")...), "Deployment",
		"t-clearance-core")))["CLEARANCE_CORRELATION_BUSINESS_KEY"]
	if on != "ticket" {
		t.Fatalf("rendered %q", on)
	}
	if _, err := core.ParseCorrelationBusinessKey(on); err != nil {
		t.Errorf("the core refuses the render: %v", err)
	}
	// "a,b" is escaped so Helm's --set parser passes it to the chart whole (an unescaped comma fails in Helm, not the chart).
	for _, bad := range []string{"a b", "k=v", `a\,b`} {
		out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), keyed...), "--set", "core.correlation.businessKey="+bad)...)
		if err == nil {
			t.Errorf("%q rendered:\n%.300s", bad, out)
		} else if !strings.Contains(out, "businessKey") {
			t.Errorf("%q was refused, but not by the chart check on businessKey:\n%.300s", bad, out)
		}
	}
}

// OC-3: the HMAC key Secret is mounted, read-only, for the core and the api, and nothing is rendered without it.
func TestCorrelationHMACKeyIsMounted(t *testing.T) {
	base := []string{"-f", valuesFile("full-values.yaml")}
	for _, name := range []string{"t-clearance-core", "t-clearance-api"} {
		off := find(render(t, base...), "Deployment", name)
		if _, ok := env(container(t, off))[correlation.EnvHMACKeyFile]; ok {
			t.Errorf("%s: the key file is named with no Secret", name)
		}
	}
	on := render(t, append(base, "--set", "core.correlation.businessKey=ticket", "--set", "core.correlation.hmacKey.existingSecret=hmac-secret",
		"--set", "core.correlation.hmacKey.key=k1")...)
	for _, name := range []string{"t-clearance-core", "t-clearance-api"} {
		d := find(on, "Deployment", name)
		if got := env(container(t, d))[correlation.EnvHMACKeyFile]; got != "/etc/clearance/correlation/k1" {
			t.Errorf("%s: %q", name, got)
		}
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"secretName":"hmac-secret"`, `"mountPath":"/etc/clearance/correlation"`, `"path":"k1"`} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s: no %s", name, want)
			}
		}
	}
}

// correlationEnv is a component's env with core.correlation set, for TestFullCoversEvery{Core,API}Variable.
func correlationEnv(t *testing.T, name string) map[string]bool {
	t.Helper()
	on := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.correlation.businessKey=ticket",
		"--set", "core.correlation.hmacKey.existingSecret=hmac")
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", name))) {
		out[k] = true
	}
	return out
}
