package charttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// OpenShift and KServe support (OS-7): global.imageRegistry is the one value a mirror needs. A render with it leaves no ghcr.io
// reference in any chart's output, including the wait image the agent chart hands to Argo CD and its admission policy.

const mirror = "mirror.example:5000"

// configLines are values that are policy data about other people's images, not images this chart renders.
var configLines = []string{"runtime-*", "riley-roooo"}

func TestGlobalImageRegistryLeavesNoGHCRReference(t *testing.T) {
	images, renders := 0, 0
	for _, c := range allCharts {
		files, err := filepath.Glob(filepath.Join("../../../charts", c.name, "ci", "*-values.yaml"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no ci values (%v)", c.name, err)
		}
		for _, f := range files {
			args := []string{"-f", f, "--set", "global.imageRegistry=" + mirror}
			if c.name == "clearance-argocd-agent" {
				args = append(args, "--set", "waitJob.image=ghcr.io/jfillman/clearance-wait@sha256:"+strings.Repeat("0", 64),
					"--set", "waitJob.previousImage=ghcr.io/jfillman/clearance-wait@sha256:"+strings.Repeat("1", 64))
			}
			out, err := helmChart(t, c.name, c.namespace, args...)
			if err != nil {
				continue // a values file that does not render on its own (needs an overlay) is covered by its own test
			}
			renders++
			for i, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "ghcr.io") && !containsAny(line, configLines) {
					t.Errorf("%s %s line %d: %s", c.name, filepath.Base(f), i+1, strings.TrimSpace(line))
				}
			}
			for _, o := range decodeAll(t, out) {
				walk(o, "", func(_, k string, v any) {
					if s, ok := v.(string); ok && k == "image" {
						images++
						if !strings.HasPrefix(s, mirror+"/") {
							t.Errorf("%s %s: image %q is not on the mirror", c.name, filepath.Base(f), s)
						}
					}
				})
			}
		}
	}
	if renders < 10 || images < 10 {
		t.Fatalf("vacuous: %d renders, %d images checked", renders, images)
	}
}

// The wait images the admission policy pins are the mirror's, the previous one too: the Jobs carry the mirrored reference.
func TestAdmissionPinsMirroredWaitImages(t *testing.T) {
	ref := func(reg, digit string) string {
		return reg + "/jfillman/clearance-wait@sha256:" + strings.Repeat(digit, 64)
	}
	e := waitExempt(t, decodeDocs(t, mustHelmAgent(t, "-f", admissionValues, "--set", "global.imageRegistry="+mirror,
		"--set", "waitJob.image="+ref("ghcr.io", "0"), "--set", "waitJob.previousImage="+ref("ghcr.io", "1"))))
	if want := "variables.waitctr.image in ['" + ref(mirror, "0") + "', '" + ref(mirror, "1") + "'] &&"; !strings.Contains(e, want) {
		t.Errorf("the exempt expression lacks %q:\n%s", want, e)
	}
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// An image's own repository wins over global.imageRegistry, and global.imagePullSecrets are added to the chart's own.
func TestPerImageRepositoryWinsAndPullSecretsMerge(t *testing.T) {
	out, err := helmChart(t, "clearance", "clearance", "-f", "../../../charts/clearance/ci/minimal-values.yaml",
		"--set", "global.imageRegistry="+mirror, "--set", "image.repository=other.example/team/clearance",
		"--set", "global.imagePullSecrets[0].name=mirror-pull", "--set", "imagePullSecrets[0].name=own-pull")
	if err != nil {
		t.Fatalf("render: %v\n%s", err, out)
	}
	if !strings.Contains(out, "image: other.example/team/clearance:") {
		t.Errorf("the per-image repository did not win:\n%s", grepLines(out, "image:"))
	}
	if !strings.Contains(out, "name: mirror-pull") || !strings.Contains(out, "name: own-pull") {
		t.Errorf("pull secrets were not merged:\n%s", grepLines(out, "pull"))
	}
}

// The agent chart's NOTES hand Argo CD the plugin and wait images on the mirror. helm template does not print NOTES, so the test
// renders the helper NOTES calls from a copy of the chart with one probe template.
func TestAgentNotesNameMirroredPluginAndWaitImages(t *testing.T) {
	bin := helmBin(t)
	notes, err := os.ReadFile("../../../charts/clearance-argocd-agent/templates/NOTES.txt")
	if err != nil || !strings.Contains(string(notes), `include "agent.extraImage"`) {
		t.Fatalf("NOTES.txt does not use agent.extraImage (%v)", err)
	}
	dir := filepath.Join(t.TempDir(), "clearance-argocd-agent")
	if out, err := exec.Command("cp", "-R", "../../../charts/clearance-argocd-agent", dir).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v\n%s", err, out)
	}
	probe := `apiVersion: v1
kind: ConfigMap
metadata: {name: probe}
data:
  cmp: {{ include "agent.extraImage" (dict "ctx" $ "image" .Values.notes.cmpImage "name" "clearance-cmp") | quote }}
  wait: {{ include "agent.extraImage" (dict "ctx" $ "image" .Values.notes.waitImage "name" "clearance-wait") | quote }}
`
	if err := os.WriteFile(filepath.Join(dir, "templates", "zz-probe.yaml"), []byte(probe), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, withLegacyDomain([]string{"template", "t", dir, "--namespace", "clearance-system", "-f", filepath.Join(dir, "ci", "minimal-values.yaml"),
		"--set", "global.imageRegistry=" + mirror, "--show-only", "templates/zz-probe.yaml"})...).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{mirror + "/jfillman/clearance-cmp:v", mirror + "/jfillman/clearance-wait:v"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the NOTES helper lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "ghcr.io") {
		t.Errorf("the NOTES helper names ghcr.io:\n%s", out)
	}
}

func grepLines(s, sub string) string {
	var b []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			b = append(b, l)
		}
	}
	return strings.Join(b, "\n")
}

func helmBin(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	return bin
}
