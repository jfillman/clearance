package main

import (
	"os"
	"regexp"
	"testing"
)

// OS-5: the image must run as an arbitrary uid in group 0 (OpenShift's restricted-v2 SCC). The built image is run that way
// in CI (tools/cmp-smoke.sh with RUN_USER); this checks the Dockerfile's part without a container engine: what the image
// owns is group 0 with group permissions equal to the owner's, and the default user's group is 0.
func TestDockerfileIsGroupZeroSafe(t *testing.T) {
	raw, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ re, what string }{
		{`chown -R \d+:0 /home/argocd`, "the plugin's home is group 0"},
		{`chmod -R g=u /home/argocd`, "the group may do what the owner may"},
		{`(?m)^USER \d+:0$`, "the default user's group is 0"},
	} {
		if !regexp.MustCompile(c.re).Match(raw) {
			t.Errorf("Dockerfile: %s (no match for %s)", c.what, c.re)
		}
	}
}
