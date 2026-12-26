package charttest

import (
	"strings"
	"testing"
)

// modeFullEnv is the set of variables the core gets in hosted-recorder mode: off by default, they are not in the full render
// itself, so TestFullCoversEveryCoreVariable looks for them here.
func modeFullEnv(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for k := range env(container(t, find(render(t, "-f", valuesFile("recorder-values.yaml")), "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}

// Standard renders no CLEARANCE_MODE at all (the byte comparison with the last release is
// TestDefaultRenderIsByteIdenticalToTheLastRelease); hosted-recorder renders it.
func TestModeRendersOnlyWhenNotStandard(t *testing.T) {
	text, err := helm(t, "-f", valuesFile("full-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "CLEARANCE_MODE") {
		t.Error("the standard render mentions CLEARANCE_MODE")
	}
	std, err := helm(t, "-f", valuesFile("full-values.yaml"), "--set", "mode=standard")
	if err != nil || std != text {
		t.Errorf("mode=standard differs from the default render: %v", err)
	}
	objs := render(t, "-f", valuesFile("recorder-values.yaml"))
	assertHardened(t, objs)
	if got := env(container(t, find(objs, "Deployment", "t-clearance-core")))["CLEARANCE_MODE"]; got != "hosted-recorder" {
		t.Errorf("CLEARANCE_MODE = %q", got)
	}
}

// Each invalid hosted-recorder combination is refused at render, alone, naming the key.
func TestHostedRecorderRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"ledger off":     {[]string{"--set", "ledger.enabled=false"}, "ledger.enabled"},
		"a file key":     {[]string{"--set", "ledger.key.source=file", "--set", "ledger.key.existingSecret=k"}, "ledger.key.source minted"},
		"receiver off":   {[]string{"--set", "sync.receive.enabled=false"}, "sync.receive.enabled"},
		"a signing key":  {[]string{"--set", "token.signingKey.existingSecret=sk"}, "token.signingKey.existingSecret"},
		"the github app": {[]string{"--set", "githubApp.enabled=true"}, "githubApp"},
		"the run task":   {[]string{"--set", "hcpRunTask.enabled=true"}, "hcpRunTask"},
		"unknown mode":   {[]string{"--set", "mode=recorder"}, "mode is standard or hosted-recorder"},
	} {
		out, err := helm(t, append([]string{"-f", valuesFile("recorder-values.yaml")}, c.args...)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: err %v, output %q, want %q", name, err, out, c.want)
		}
	}
	// database.auth may be anything.
	if _, err := helm(t, "-f", valuesFile("recorder-values.yaml"), "-f", valuesFile("iam-values.yaml"), "--set", "database.existingSecret=null"); err != nil {
		t.Errorf("iam with hosted-recorder: %v", err)
	}
	// The refusals are the mode's: the same values in standard mode render.
	if _, err := helm(t, "-f", valuesFile("recorder-values.yaml"), "--set", "mode=standard", "--set", "ledger.enabled=false",
		"--set", "ledger.key=null", "--set", "sync.receive.enabled=false"); err != nil {
		t.Errorf("standard with the same values: %v", err)
	}
}
