package charttest

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The release workflow packages every chart with the bare tag version as appVersion, and the images are pushed with the
// v-prefixed tag; the witness chart's default image tag must be that published tag.
func TestWitnessDefaultImageTagIsThePublishedTag(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	dir := t.TempDir()
	if out, err := exec.Command(bin, "package", "../../../charts/clearance-witness", "--version", "0.64.0", "--app-version", "0.64.0", "-d", dir).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	out, err := exec.Command(bin, "template", "t", filepath.Join(dir, "clearance-witness-0.64.0.tgz"),
		"-f", "../../../charts/clearance-witness/ci/minimal-values.yaml").CombinedOutput()
	if err != nil {
		t.Fatal(string(out))
	}
	if !strings.Contains(string(out), "clearance-witness:v0.64.0") {
		t.Errorf("default image tag is not v0.64.0:\n%s", out)
	}
}
