package charttest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

const witnessValues = "../../../charts/clearance-witness/ci/minimal-values.yaml"

// renderWitness renders charts/clearance-witness over its minimal ci values under the given release name.
func renderWitness(t *testing.T, release string, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, append([]string{"template", release, "../../../charts/clearance-witness", "--namespace", "clearance-system", "-f", witnessValues}, args...)...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm template %v: %v\n%s", args, err, errb.String())
	}
	return out.String()
}

// witnessObjs decodes a render into objects keyed Kind/name.
func witnessObjs(t *testing.T, text string) map[string]obj {
	t.Helper()
	out := map[string]obj{}
	for k, o := range decodeDocs(t, text) {
		out[fmt.Sprint(o["kind"], "/", get(o, "metadata", "name"))] = o
		_ = k
	}
	return out
}

// The defaults render document-for-document as the chart did before fullnameOverride and existingClaim existed (the golden file is
// that render, release clearance-witness). The release name is the one that must keep its prefix: a release called
// clearance-witness names its objects clearance-witness-clearance-witness, state claim included.
func TestWitnessDefaultsAreUnchanged(t *testing.T) {
	want, err := os.ReadFile("testdata/witness-main.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got := renderWitness(t, "clearance-witness")
	// Compared as decoded documents: the order of the documents is Helm's and differs between Helm releases (the byte
	// comparison, run by hand, is equal). Both sides are non-empty, so two failed renders cannot pass.
	w, g := witnessObjs(t, string(want)), witnessObjs(t, got)
	if len(w) < 5 || len(g) < 5 {
		t.Fatalf("a render is empty: golden %d documents, got %d", len(w), len(g))
	}
	if !reflect.DeepEqual(w, g) {
		t.Errorf("the default witness render changed from testdata/witness-main.golden.yaml")
	}
	for _, name := range []string{"clearance-witness-clearance-witness", "clearance-witness-clearance-witness-state"} {
		if !strings.Contains(got, "\n  name: \""+name+"\"\n") {
			t.Errorf("the default render has no object named %s: the release prefix was dropped", name)
		}
	}
	if strings.Contains(got, "\n  name: \"clearance-witness\"\n") || strings.Contains(got, "\n  name: \"clearance-witness-state\"\n") {
		t.Errorf("an object lost the release prefix")
	}
}

func TestWitnessFullnameOverrideNamesEveryObject(t *testing.T) {
	objs := witnessObjs(t, renderWitness(t, "rel", "--set", "fullnameOverride=wit", "--set", "networkPolicy.enabled=true"))
	for _, k := range []string{"ServiceAccount/wit", "ConfigMap/wit", "PersistentVolumeClaim/wit-state", "Deployment/wit", "Service/wit", "NetworkPolicy/wit"} {
		if _, ok := objs[k]; !ok {
			t.Errorf("no %s in the render; have %v", k, mapKeys(objs))
		}
	}
	if len(objs) != 6 {
		t.Errorf("expected 6 objects, got %v", mapKeys(objs))
	}
	d := objs["Deployment/wit"]
	if got := get(d, "spec", "template", "spec", "serviceAccountName"); got != "wit" {
		t.Errorf("serviceAccountName = %v", got)
	}
	vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
	var claim, cm any
	for _, v := range vols {
		switch get(v, "name") {
		case "state":
			claim = get(v, "persistentVolumeClaim", "claimName")
		case "config":
			cm = get(v, "configMap", "name")
		}
	}
	if claim != "wit-state" || cm != "wit" {
		t.Errorf("claim %v, configMap %v", claim, cm)
	}
	long := strings.Repeat("a", 62) + "-b"
	for k := range witnessObjs(t, renderWitness(t, "rel", "--set", "fullnameOverride="+long)) {
		if strings.HasPrefix(k, "Deployment/") && k != "Deployment/"+strings.Repeat("a", 62) {
			t.Errorf("fullnameOverride is not truncated to 63 characters and trimmed of a trailing dash: %s", k)
		}
	}
}

func TestWitnessExistingClaim(t *testing.T) {
	objs := witnessObjs(t, renderWitness(t, "rel", "--set", "persistence.existingClaim=old-state"))
	for k := range objs {
		if strings.HasPrefix(k, "PersistentVolumeClaim/") {
			t.Errorf("the chart rendered %s although existingClaim is set", k)
		}
	}
	d := objs["Deployment/rel-clearance-witness"]
	if d == nil {
		t.Fatalf("no Deployment; have %v", mapKeys(objs))
	}
	vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
	found := false
	for _, v := range vols {
		if get(v, "name") == "state" {
			found = true
			if got := get(v, "persistentVolumeClaim", "claimName"); got != "old-state" {
				t.Errorf("state claimName = %v, want old-state", got)
			}
		}
	}
	if !found {
		t.Error("no state volume")
	}
}

// A fullnameOverride or an existingClaim that YAML would read as a bool or a number ("true", "123") stays a string in every
// name and reference, and the chart's own claim is still <fullname>-state.
func TestWitnessNamesStayStrings(t *testing.T) {
	for _, name := range []string{"true", "123"} {
		objs := witnessObjs(t, renderWitness(t, "rel", "--set-string", "fullnameOverride="+name))
		for _, k := range []string{"ServiceAccount/" + name, "ConfigMap/" + name, "PersistentVolumeClaim/" + name + "-state", "Deployment/" + name, "Service/" + name} {
			if _, ok := objs[k]; !ok {
				t.Errorf("fullnameOverride=%s: no %s; have %v", name, k, mapKeys(objs))
			}
		}
		d := objs["Deployment/"+name]
		if got := get(d, "spec", "template", "spec", "serviceAccountName"); got != name {
			t.Errorf("fullnameOverride=%s: serviceAccountName = %#v", name, got)
		}
		vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
		for _, v := range vols {
			if get(v, "name") == "config" && get(v, "configMap", "name") != name {
				t.Errorf("fullnameOverride=%s: configMap = %#v", name, get(v, "configMap", "name"))
			}
		}
		objs = witnessObjs(t, renderWitness(t, "rel", "--set-string", "persistence.existingClaim="+name))
		d = objs["Deployment/rel-clearance-witness"]
		vols, _ = get(d, "spec", "template", "spec", "volumes").([]any)
		found := false
		for _, v := range vols {
			if get(v, "name") == "state" {
				found = true
				if got := get(v, "persistentVolumeClaim", "claimName"); got != name {
					t.Errorf("existingClaim=%s: claimName = %#v", name, got)
				}
			}
		}
		if !found {
			t.Errorf("existingClaim=%s: no state volume", name)
		}
	}
}

// existingSecret that YAML would read as a bool or a number stays a string in secretName.
func TestWitnessExistingSecretStaysString(t *testing.T) {
	for _, name := range []string{"true", "123"} {
		objs := witnessObjs(t, renderWitness(t, "rel", "--set-string", "existingSecret="+name))
		d := objs["Deployment/rel-clearance-witness"]
		if d == nil {
			t.Fatalf("no Deployment; have %v", mapKeys(objs))
		}
		vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
		found := false
		for _, v := range vols {
			if get(v, "name") == "key" {
				found = true
				if got := get(v, "secret", "secretName"); got != name {
					t.Errorf("existingSecret=%s: secretName = %#v", name, got)
				}
			}
		}
		if !found {
			t.Errorf("existingSecret=%s: no key volume", name)
		}
	}
}

func mapKeys(m map[string]obj) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
