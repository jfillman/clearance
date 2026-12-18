package charttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// OpenShift and KServe support (OS-5): the values preset for OpenShift GitOps, the ArgoCD-resource example and the NOTES
// the agent chart prints.

const openshiftPreset = agentChartDir + "/values-openshift-gitops.yaml"

func TestOpenShiftGitOpsPresetRendersPlatformIDs(t *testing.T) {
	objs := renderAgent(t, "-f", openshiftPreset, "--set", "admission.enabled=true")
	text, err := helmAgent(t, "-f", openshiftPreset, "--set", "admission.enabled=true")
	if err != nil {
		t.Fatal(err)
	}
	// No workload the chart renders sets an ID. The admission policy's rule for the plugin's PreSync wait Job names
	// 65532 (that Job is built by the plugin, not by this chart); it is not a workload of this chart.
	checked := 0
	for _, o := range objs {
		if o["kind"] != "Deployment" && o["kind"] != "CronJob" && o["kind"] != "Job" {
			continue
		}
		checked++
		raw, _ := yaml.Marshal(o)
		for _, bad := range []string{"runAsUser", "runAsGroup", "fsGroup"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%v %v carries %s", o["kind"], o["metadata"], bad)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no workload was checked")
	}
	for _, want := range []string{"runAsNonRoot: true", "readOnlyRootFilesystem: true", "RuntimeDefault"} {
		if !strings.Contains(text, want) {
			t.Errorf("the preset render lost %s", want)
		}
	}
	// The admission policy exempts the default instance's controller, by the identity the API server names it.
	if !strings.Contains(text, "system:serviceaccount:openshift-gitops:openshift-gitops-argocd-application-controller") {
		t.Errorf("the render does not name the OpenShift GitOps application controller")
	}
	if len(objs) == 0 {
		t.Fatal("empty render")
	}
}

func TestOpenShiftGitOpsPresetUserDefinedInstance(t *testing.T) {
	text, err := helmAgent(t, "-f", openshiftPreset, "--set", "admission.enabled=true",
		"--set", "argocd.namespace=team-gitops", "--set", "argocd.applicationControllerServiceAccount=team-gitops/team-argocd-application-controller")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "system:serviceaccount:team-gitops:team-argocd-application-controller") {
		t.Error("a user-defined instance's controller is not the exempted identity")
	}
	if strings.Contains(text, "openshift-gitops-argocd-application-controller") {
		t.Error("the default instance's controller is still named")
	}
}

// The example ArgoCD resource: valid YAML, the sidecar has no fixed ID, and the token's audience is the one the core wants.
func TestOpenShiftArgoCDExample(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/examples/openshift/argocd-clearance-cmp.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"runAsUser", "runAsGroup", "fsGroup:"} {
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, bad) {
				t.Errorf("the example sets %s: %s", bad, line)
			}
		}
	}
	var doc struct {
		Kind string `yaml:"kind"`
		Spec struct {
			Repo struct {
				Sidecars []obj `yaml:"sidecarContainers"`
				Volumes  []obj `yaml:"volumes"`
			} `yaml:"repo"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind != "ArgoCD" || len(doc.Spec.Repo.Sidecars) != 1 || len(doc.Spec.Repo.Volumes) != 2 {
		t.Fatalf("unexpected shape: kind %s, %d sidecars, %d volumes", doc.Kind, len(doc.Spec.Repo.Sidecars), len(doc.Spec.Repo.Volumes))
	}
	if !strings.Contains(string(raw), "audience: clearance") {
		t.Error("the token's audience is not clearance")
	}
}

// The Argo CD Operator example: the same sidecar and volumes as the OpenShift one, with no fixed ID.
func TestArgoCDOperatorExample(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/examples/argocd-operator/argocd-clearance-cmp.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"runAsUser", "runAsGroup", "fsGroup:"} {
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, bad) {
				t.Errorf("the example sets %s: %s", bad, line)
			}
		}
	}
	var doc struct {
		Kind string `yaml:"kind"`
		Spec struct {
			Repo struct {
				Sidecars []obj `yaml:"sidecarContainers"`
				Volumes  []obj `yaml:"volumes"`
			} `yaml:"repo"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind != "ArgoCD" || len(doc.Spec.Repo.Sidecars) != 1 || len(doc.Spec.Repo.Volumes) != 2 {
		t.Fatalf("unexpected shape: kind %s, %d sidecars, %d volumes", doc.Kind, len(doc.Spec.Repo.Sidecars), len(doc.Spec.Repo.Volumes))
	}
	if !strings.Contains(string(raw), "audience: clearance") {
		t.Error("the token's audience is not clearance")
	}
}

// helm template does not print NOTES.txt, so the test renders it as an ordinary template in a copy of the chart.
func TestOpenShiftNotesPrintAValidPatch(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	dir := filepath.Join(t.TempDir(), "clearance-argocd-agent") // the chart's name: withLegacyDomain knows it by name
	if out, err := exec.Command("cp", "-R", agentChartDir, dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	notes := filepath.Join(dir, "templates", "NOTES.txt")
	body, err := os.ReadFile(notes)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(notes)
	// The prose is a comment block; the patch is the YAML from "spec:" to the first blank line after it.
	if err := os.WriteFile(filepath.Join(dir, "templates", "zz-notes.yaml"), []byte("kind: Notes\ndata: |\n"+indent(string(body))), 0o644); err != nil {
		t.Fatal(err)
	}
	args := func(extra ...string) []string {
		return withLegacyDomain(append([]string{"template", "t", dir, "-n", "clearance-system", "-f", "testdata/argocd-agent-values.yaml"}, extra...))
	}
	off, err := exec.Command(bin, args()...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, off)
	}
	if strings.Contains(string(off), "OpenShift GitOps") {
		t.Error("the notes print without the preset")
	}
	on, err := exec.Command(bin, args("-f", openshiftPreset)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, on)
	}
	text := string(on)
	i := strings.Index(text, "  spec:\n    repo:")
	j := strings.Index(text, "The full file")
	if i < 0 || j < i {
		t.Fatalf("the patch is not in the notes:\n%s", text)
	}
	var patch struct {
		Spec struct {
			Repo struct {
				Sidecars []obj `yaml:"sidecarContainers"`
				Volumes  []obj `yaml:"volumes"`
			} `yaml:"repo"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(dedent(text[i:j])), &patch); err != nil {
		t.Fatalf("the notes' patch is not YAML: %v\n%s", err, text[i:j])
	}
	if len(patch.Spec.Repo.Sidecars) != 1 || len(patch.Spec.Repo.Volumes) != 2 {
		t.Errorf("the notes' patch has %d sidecars and %d volumes", len(patch.Spec.Repo.Sidecars), len(patch.Spec.Repo.Volumes))
	}
}

func indent(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		b.WriteString("  " + l + "\n")
	}
	return b.String()
}

func dedent(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		b.WriteString(strings.TrimPrefix(l, "  ") + "\n")
	}
	return b.String()
}
