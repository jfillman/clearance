package charttest

import (
	"testing"

	"github.com/jfillman/clearance/internal/store"
)

// CF-49: core.evidenceWarn renders only when set, 0 included; a value that is not a whole number of bytes is refused.
func TestCoreEvidenceWarnRendersOnlyWhenSet(t *testing.T) {
	const record, hour = "CLEARANCE_EVIDENCE_WARN_RECORD_BYTES", "CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES"
	base := []string{"-f", valuesFile("full-values.yaml")}
	coreEnv := func(set ...string) map[string]string {
		return env(container(t, find(render(t, append(append([]string(nil), base...), set...)...), "Deployment", "t-clearance-core")))
	}
	if e := coreEnv(); e[record] != "" || e[hour] != "" {
		t.Errorf("rendered while unset: %q %q", e[record], e[hour])
	}
	e := coreEnv("--set", "core.evidenceWarn.recordBytes=0", "--set", "core.evidenceWarn.senderHourBytes=1073741824")
	if e[record] != "0" || e[hour] != "1073741824" {
		t.Errorf("record %q, hour %q", e[record], e[hour])
	}
	if _, err := store.ParseSizeWatch(e[record], e[hour]); err != nil {
		t.Errorf("the core refuses the render: %v", err)
	}
	// Helm reads "08" as 0 and "0100" as 64 (octal), and a number too long for it as 0, which would turn the check off.
	for _, key := range []string{"core.evidenceWarn.recordBytes", "core.evidenceWarn.senderHourBytes"} {
		for _, bad := range []string{"08", "0100", "1000000000000000", "99999999999999999999"} {
			for _, set := range []string{"--set", "--set-string"} {
				if set == "--set" && bad[0] == '0' {
					continue // without quotes Helm itself makes a number or a string of it
				}
				if _, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), set, key+"="+bad)...); err == nil {
					t.Errorf("%s %s=%s rendered", set, key, bad)
				}
			}
		}
	}
	if e := coreEnv("--set-string", "core.evidenceWarn.recordBytes=999999999999999"); e[record] != "999999999999999" {
		t.Errorf("the largest value: %q", e[record])
	}
	for _, bad := range []string{"core.evidenceWarn.recordBytes=-1", "core.evidenceWarn.recordBytes=1MiB", "core.evidenceWarn.hourBytes=1"} {
		if out, err := helmChart(t, "clearance", "clearance-system", append(append([]string(nil), base...), "--set", bad)...); err == nil {
			t.Errorf("%s rendered:\n%.300s", bad, out)
		}
	}
}

// evidenceWarnEnv is the core's env with core.evidenceWarn set, for TestFullCoversEveryCoreVariable.
func evidenceWarnEnv(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for k := range env(container(t, find(render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.evidenceWarn.recordBytes=1",
		"--set", "core.evidenceWarn.senderHourBytes=1"), "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
