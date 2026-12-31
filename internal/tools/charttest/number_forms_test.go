package charttest

import (
	"strings"
	"testing"
)

// #782: Helm's int and int64 read a string with a leading zero as octal and give 0 for one that is too long, so "0100" was
// 64 slots and "08" turned the bound off. Each of these settings renders the number that was written, or refuses it.
func TestANumberRendersAsWrittenOrIsRefused(t *testing.T) {
	const huge = "12345678901234567890"
	for _, c := range []struct {
		values, setting, deployment, variable string
		good, bad                             []string
	}{
		{"full-values.yaml", "core.recordsInflight.max", "t-clearance-core", "CLEARANCE_RECORDS_INFLIGHT",
			[]string{"0", "8", "100", "100000"}, []string{"08", "0100", "00", "-1", "1.5", "x", "<nil>", "100001", huge}},
		{"full-values.yaml", "core.recordsRateLimit.burst", "t-clearance-core", "CLEARANCE_RECORDS_BURST",
			[]string{"1", "500", "10000000"}, []string{"0", "08", "0100", "<nil>", "10000001", huge}},
		{"extauthz-values.yaml", "extauthz.maxCallsInFlight", "t-clearance-extauthz", "CLEARANCE_EXTAUTHZ_MAX_CALLS",
			[]string{"1", "16", "10000"}, []string{"0", "08", "0100", "1.5", "10001", huge}},
	} {
		base := []string{"-f", valuesFile(c.values)}
		for _, set := range []string{"--set", "--set-string"} { // a number, and the same as text
			for _, v := range c.good {
				e := env(container(t, find(render(t, append(append([]string(nil), base...), set, c.setting+"="+v)...), "Deployment", c.deployment)))
				if e[c.variable] != v {
					t.Errorf("%s %s=%s: %s is %q", set, c.setting, v, c.variable, e[c.variable])
				}
			}
		}
		for _, v := range c.bad {
			if out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), "--set-string", c.setting+"="+v)...); err == nil {
				t.Errorf("%s=%s rendered", c.setting, v)
			} else if !strings.Contains(out, c.setting+` "`+v+`" `) || !strings.Contains(out, "a whole number from ") {
				t.Errorf("%s=%s: the refusal does not say the value and what to write: %v\n%.300s", c.setting, v, err, out)
			}
		}
	}
}

// The agent chart compares durations as the agent reads them: 010m is ten minutes to Go, so it is 600 s in the alert.
func TestADurationWithALeadingZeroIsADecimal(t *testing.T) {
	for v, want := range map[string]string{"10m": "> 600", "010m": "> 600", "08m": "> 480", "0900s": "> 900", "01h": "> 3600"} {
		docs := agentDocs(t, append(append([]string(nil), geOn...), "--set", "alerts.enabled=true", "--set", "statusHeartbeat=5m",
			"--set", "alerts.checkedAtStaleAfter="+v)...)
		found := false
		for _, r := range get(docs["PrometheusRule/<nil>/clearance-argocd-agent"], "spec", "groups", 0, "rules").([]any) {
			if get(r, "alert") == "ClearanceGrantStatusStale" {
				found = true
				if x := get(r, "expr").(string); !strings.HasSuffix(x, want) {
					t.Errorf("checkedAtStaleAfter %s: %s, want %s", v, x, want)
				}
			}
		}
		if !found {
			t.Errorf("checkedAtStaleAfter %s: no ClearanceGrantStatusStale alert", v)
		}
	}
}
