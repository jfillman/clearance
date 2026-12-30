package charttest

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// repoServerPod is what an install of the Argo CD plugin adds to the repo-server's pod.
type repoServerPod struct{ inits, containers, volumes []obj }

func objs(v any) []obj {
	list, _ := v.([]any)
	var out []obj
	for _, e := range list {
		if m, ok := e.(obj); ok {
			out = append(out, m)
		}
	}
	return out
}

// installPod finds the pod's parts in an example, whichever of the three shapes it has: the argo-cd chart's values, the
// ArgoCD resource, or a patch of the Deployment.
func installPod(doc obj) (repoServerPod, bool) {
	at := func(path ...string) obj {
		m := doc
		for _, p := range path {
			m, _ = m[p].(obj)
		}
		return m
	}
	for _, s := range []struct {
		m    obj
		side string
	}{{at("repoServer"), "extraContainers"}, {at("spec", "repo"), "sidecarContainers"}, {at("spec", "template", "spec"), "containers"}} {
		if s.m[s.side] != nil {
			return repoServerPod{objs(s.m["initContainers"]), objs(s.m[s.side]), objs(s.m["volumes"])}, true
		}
	}
	return repoServerPod{}, false
}

func named(list []obj, name string) obj {
	for _, o := range list {
		if o["name"] == name {
			return o
		}
	}
	return nil
}

var yamlFence = regexp.MustCompile("(?s)\n```yaml\n(.*?)\n```")

// Every documented install fills the directory CLEARANCE_CMP_TOOLS_DIR names in the same way, and no container but the init
// container can write to it. OpenShift GitOps is the exception: its programs have not been tried in the plugin's image.
func TestInstallsCopyArgoCDTools(t *testing.T) {
	const dir = "../../../docs/"
	read := func(name string) string {
		raw, err := os.ReadFile(dir + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	installs := map[string]string{}
	for _, name := range []string{"argo-cd-repo-server-values.yaml", "argo-cd-repo-server-ha-values.yaml", "follow-along/argocd-values.yaml",
		"argocd-operator/argocd-clearance-cmp.yaml"} {
		installs[name] = read("examples/" + name)
	}
	fences := 0
	for _, m := range yamlFence.FindAllStringSubmatch(read("install-argocd-plugin/sidecar.md"), -1) {
		if strings.Contains(m[1], "- name: clearance-cmp\n") {
			fences++
			installs["sidecar.md, block "+string(rune('0'+fences))] = m[1]
		}
	}
	if fences != 2 {
		t.Fatalf("sidecar.md has %d blocks with the sidecar, want 2 (the chart and the plain manifests)", fences)
	}
	wantArgs := []any{"cp -f /usr/local/bin/helm /usr/local/bin/kustomize /opt/argocd-tools/\n" +
		"argocd version --client --short > /opt/argocd-tools/argocd-version\n"}
	for name, text := range installs {
		t.Run(name, func(t *testing.T) {
			var doc obj
			if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
				t.Fatal(err)
			}
			pod, ok := installPod(doc)
			if !ok {
				t.Fatal("no sidecar found")
			}
			init, side := named(pod.inits, "copy-argocd-tools"), named(pod.containers, "clearance-cmp")
			if init == nil || side == nil {
				t.Fatalf("init container: %v, sidecar: %v", init != nil, side != nil)
			}
			if !reflect.DeepEqual(init["command"], []any{"sh", "-ec"}) || !reflect.DeepEqual(init["args"], wantArgs) {
				t.Errorf("the init container runs %v %q", init["command"], init["args"])
			}
			if image, _ := init["image"].(string); image == "" {
				t.Error("the init container has no image")
			}
			sc, _ := init["securityContext"].(obj)
			if sc["runAsNonRoot"] != true || sc["readOnlyRootFilesystem"] != true || sc["allowPrivilegeEscalation"] != false ||
				!reflect.DeepEqual(sc["capabilities"], obj{"drop": []any{"ALL"}}) {
				t.Errorf("the init container's rights: %v", sc)
			}
			// A limit on one container holds for the whole pod's volumes, the plugin's caches included.
			res, _ := init["resources"].(obj)
			requests, _ := res["requests"].(obj)
			limits, _ := res["limits"].(obj)
			if requests["ephemeral-storage"] == nil || limits["ephemeral-storage"] != nil {
				t.Errorf("the init container's resources: %v", res)
			}
			if want := []obj{{"name": "argocd-tools", "mountPath": "/opt/argocd-tools"}}; !reflect.DeepEqual(objs(init["volumeMounts"]), want) {
				t.Errorf("the init container mounts %v", init["volumeMounts"])
			}
			if env := named(objs(side["env"]), "CLEARANCE_CMP_TOOLS_DIR"); env["value"] != "/opt/argocd-tools" {
				t.Errorf("CLEARANCE_CMP_TOOLS_DIR is %v", env["value"])
			}
			for _, c := range pod.containers {
				m := named(objs(c["volumeMounts"]), "argocd-tools")
				if c["name"] == "clearance-cmp" && (m["readOnly"] != true || m["mountPath"] != "/opt/argocd-tools") {
					t.Errorf("the sidecar's mount: %v", m)
				} else if c["name"] != "clearance-cmp" && m != nil {
					t.Errorf("%v mounts the tools", c["name"])
				}
			}
			if v := named(pod.volumes, "argocd-tools"); v == nil || v["emptyDir"] == nil {
				t.Errorf("the volume: %v", v)
			}
		})
	}
	if s := read("examples/openshift/argocd-clearance-cmp.yaml"); strings.Contains(s, "CLEARANCE_CMP_TOOLS_DIR") {
		t.Error("the OpenShift GitOps example sets CLEARANCE_CMP_TOOLS_DIR: its programs have not been tried in the plugin's image")
	}
}
