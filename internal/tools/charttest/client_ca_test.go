package charttest

import (
	"strings"
	"testing"
)

// GW-5: tls.clientCAConfigMap is a ConfigMap holding the bundle of the CAs whose client certificates the core's https
// listener accepts. Unset (the default) the render has no trace of it; set, the core mounts it and reads it as
// CLEARANCE_CLIENT_CA_FILE, and the api does not.
var tlsOn = []string{"-f", valuesFile("full-values.yaml"), "--set", "tls.enabled=true"}

func mountsClientCA(t *testing.T, d obj) (volume bool, mountPath string) {
	t.Helper()
	vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
	for _, v := range vols {
		if get(v, "name") == "client-ca" {
			volume = true
			if get(v, "configMap", "name") != "peers-ca" || get(v, "configMap", "items", 0, "key") != "ca.pem" {
				t.Errorf("the client-ca volume is %v", v)
			}
		}
	}
	mounts, _ := get(container(t, d), "volumeMounts").([]any)
	for _, m := range mounts {
		if get(m, "name") == "client-ca" {
			mountPath, _ = get(m, "mountPath").(string)
			if get(m, "readOnly") != true {
				t.Errorf("the client CA is not mounted read-only: %v", m)
			}
		}
	}
	return volume, mountPath
}

func TestTheClientCAIsRenderedOnlyWhenSet(t *testing.T) {
	off := render(t, tlsOn...)
	if _, ok := env(container(t, find(off, "Deployment", "t-clearance-core")))["CLEARANCE_CLIENT_CA_FILE"]; ok {
		t.Error("CLEARANCE_CLIENT_CA_FILE is rendered with tls.clientCAConfigMap unset")
	}
	if v, m := mountsClientCA(t, find(off, "Deployment", "t-clearance-core")); v || m != "" {
		t.Errorf("a client-ca volume (%v) or mount (%q) is rendered with it unset", v, m)
	}

	on := render(t, append(append([]string(nil), tlsOn...), "--set", "tls.clientCAConfigMap=peers-ca")...)
	core := find(on, "Deployment", "t-clearance-core")
	e := env(container(t, core))
	if e["CLEARANCE_CLIENT_CA_FILE"] != "/etc/clearance/client-ca/ca.pem" || e["CLEARANCE_TLS_LISTEN"] == "" {
		t.Fatalf("core env %v", e)
	}
	if v, m := mountsClientCA(t, core); !v || m != "/etc/clearance/client-ca" {
		t.Errorf("volume %v mount %q", v, m)
	}
	if api := find(on, "Deployment", "t-clearance-api"); api != nil {
		if _, ok := env(container(t, api))["CLEARANCE_CLIENT_CA_FILE"]; ok {
			t.Error("the api is given the client CA: only the core reads client certificates")
		}
		if v, _ := mountsClientCA(t, api); v {
			t.Error("the api mounts the client CA")
		}
	}
}

func TestTheClientCANeedsTLS(t *testing.T) {
	out, err := helm(t, "-f", valuesFile("full-values.yaml"), "--set", "tls.clientCAConfigMap=peers-ca")
	if err == nil || !strings.Contains(out, "tls.clientCAConfigMap needs tls.enabled") {
		t.Fatalf("rendered without tls.enabled: %v\n%.300s", err, out)
	}
}

// clientCAEnv is the core's env with the client CA set, for TestFullCoversEveryCoreVariable.
func clientCAEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, append(append([]string(nil), tlsOn...), "--set", "tls.clientCAConfigMap=peers-ca")...)
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
