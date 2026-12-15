package charttest

import (
	"os/exec"
	"strings"
	"testing"
)

// directoryEnv is the variables a Deployment gets from ci/directory-values.yaml (OS-13), which the coverage tests look for;
// it also checks the file group directory's wiring: the env, the mount, and the rendered ConfigMap.
func directoryEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("directory-values.yaml"))
	d := find(objs, "Deployment", deployment)
	c := container(t, d)
	e := env(c)
	if e["CLEARANCE_DIRECTORY_FILE"] != "/etc/clearance/directory/directory.yaml" || e["CLEARANCE_DIRECTORY_POLL_SECONDS"] != "5" {
		t.Errorf("%s directory env %q %q", deployment, e["CLEARANCE_DIRECTORY_FILE"], e["CLEARANCE_DIRECTORY_POLL_SECONDS"])
	}
	if _, ok := e["BACKSTAGE_URL"]; ok {
		t.Errorf("%s has BACKSTAGE_URL beside the file directory", deployment)
	}
	var vol, mount bool
	for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
		vol = vol || (get(v, "name") == "directory" && get(v, "configMap", "name") == "t-clearance-directory")
	}
	for _, m := range get(c, "volumeMounts").([]any) {
		mount = mount || (get(m, "name") == "directory" && get(m, "mountPath") == "/etc/clearance/directory" && get(m, "readOnly") == true)
	}
	if !vol || !mount {
		t.Errorf("%s: directory volume %v mount %v", deployment, vol, mount)
	}
	cm := find(objs, "ConfigMap", "t-clearance-directory")
	body, _ := get(cm, "data", "directory.yaml").(string)
	for _, want := range []string{"apiVersion: clearance.directory/v1", "team-web:", "user:alice", "owner: team-web"} {
		if !strings.Contains(body, want) {
			t.Errorf("directory ConfigMap lacks %q: %s", want, body)
		}
	}
	return map[string]bool{"CLEARANCE_DIRECTORY_FILE": e["CLEARANCE_DIRECTORY_FILE"] != "", "CLEARANCE_DIRECTORY_POLL_SECONDS": e["CLEARANCE_DIRECTORY_POLL_SECONDS"] != ""}
}

// directory.existingConfigMap mounts the user's own ConfigMap and renders none.
func TestDirectoryExistingConfigMap(t *testing.T) {
	objs := render(t, "-f", valuesFile("full-values.yaml"), "--set", "backstage.url=", "--set", "directory.existingConfigMap=my-dir")
	if find(objs, "ConfigMap", "t-clearance-directory") != nil {
		t.Error("rendered a ConfigMap beside existingConfigMap")
	}
	var ok bool
	for _, v := range get(find(objs, "Deployment", "t-clearance-core"), "spec", "template", "spec", "volumes").([]any) {
		ok = ok || (get(v, "name") == "directory" && get(v, "configMap", "name") == "my-dir")
	}
	if !ok {
		t.Error("the core does not mount my-dir")
	}
}

// The NOTES warn that the gate has no group directory only when neither backstage.url nor a directory file is set (#404).
// helm template does not print NOTES, so this uses a client-side dry-run install.
func TestNotesGroupDirectoryWarning(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	const warn = "has no group directory"
	for name, tc := range map[string]struct {
		args []string
		want bool
	}{
		"none":              {[]string{"-f", valuesFile("minimal-values.yaml")}, true},
		"file directory":    {[]string{"-f", valuesFile("directory-values.yaml")}, false},
		"existingConfigMap": {[]string{"-f", valuesFile("minimal-values.yaml"), "--set", "directory.existingConfigMap=my-dir"}, false},
		"backstage url":     {[]string{"-f", valuesFile("minimal-values.yaml"), "--set", "backstage.url=https://backstage.example.com"}, false},
	} {
		out, err := exec.Command(bin, append([]string{"install", "t", chartDir, "--namespace", "clearance", "--dry-run=client"}, tc.args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: helm install --dry-run: %v\n%s", name, err, out)
		}
		if got := strings.Contains(string(out), warn); got != tc.want {
			t.Errorf("%s: NOTES warn = %v, want %v", name, got, tc.want)
		}
	}
}
