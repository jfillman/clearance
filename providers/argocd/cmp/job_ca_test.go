package main

import (
	"strings"
	"testing"
	"time"
)

func TestWaitJobMountsTheCAOnlyWhenConfigured(t *testing.T) {
	cfg := Config{WaitImage: "registry.test/wait@sha256:abc", CoreURL: "https://core.test:8443", Destination: "prod", WaitTimeout: time.Hour}
	job, err := WaitJob(cfg, "ch-1")
	if err != nil {
		t.Fatal(err)
	}
	spec := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if len(spec["volumes"].([]any)) != 1 {
		t.Fatal("no CA configured: only the token volume")
	}
	cfg.WaitCAConfigMap = "clearance-ca"
	job, _ = WaitJob(cfg, "ch-1")
	spec = job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	vols := spec["volumes"].([]any)
	mounts := spec["containers"].([]any)[0].(map[string]any)["volumeMounts"].([]any)
	if len(vols) != 2 || len(mounts) != 2 || vols[1].(map[string]any)["name"] != WaitCAVolume ||
		mounts[1].(map[string]any)["mountPath"] != "/etc/clearance-ca" {
		t.Fatalf("%v %v", vols, mounts)
	}
}

func TestParseConfigCASettings(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := ParseConfig(get(map[string]string{"CLEARANCE_CA_FILE": "/etc/clearance-ca/ca.crt", "CLEARANCE_WAIT_CA_CONFIGMAP": "clearance-ca"}))
	if c.CAFile != "/etc/clearance-ca/ca.crt" || c.WaitCAConfigMap != "clearance-ca" {
		t.Fatalf("%+v", c)
	}
	_ = err // other required settings are absent: only the two fields are under test
	// otherwise valid settings: only the ConfigMap name decides
	valid := func(name string) map[string]string {
		return map[string]string{"ARGOCD_APP_NAME": "gate-api-prod", "ARGOCD_APP_NAMESPACE": "app-gate-api-prod", "ARGOCD_APP_REVISION": strings.Repeat("a", 40),
			"ARGOCD_APP_SOURCE_REPO_URL": "git@github.com:Jfillman/gitops-gate-api.git", "PARAM_APP": "gate-api", "PARAM_ENV": "prod", "PARAM_CLUSTER": "hangar-prod",
			"PARAM_CHARTREPO": "https://github.com/jfillman/airframe.git", "PARAM_CHARTREVISION": "v0.3.168", "PARAM_CHARTPATH": "charts/airframe-application",
			"CLEARANCE_CHART_REPOS": "https://github.com/jfillman/airframe.git", "CLEARANCE_URL": "http://clearance.test", "CLEARANCE_WAIT_CA_CONFIGMAP": name}
	}
	for _, ok := range []string{"clearance-ca", "clearance.ca", "a.b-c.d"} {
		if _, err := ParseConfig(get(valid(ok))); err != nil {
			t.Fatalf("%q must be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{"Bad Name", "-x", "x.", "a..b", strings.Repeat("a", 254)} {
		_, err := ParseConfig(get(valid(bad)))
		if err == nil || !strings.Contains(err.Error(), "CLEARANCE_WAIT_CA_CONFIGMAP") {
			t.Fatalf("%q: want the ConfigMap-name error, got %v", bad, err)
		}
	}
}

// CLEARANCE_POD_IDS: fixed (and unset) keeps uid and gid 65532; platform omits runAsUser, runAsGroup and fsGroup from the pod
// and the container and keeps every other hardening setting.
func TestWaitJobPodIDs(t *testing.T) {
	build := func(ids string) (pod, ctr map[string]any) {
		cfg := Config{WaitImage: "registry.test/wait@sha256:abc", CoreURL: "https://core.test:8443", Destination: "prod", WaitTimeout: time.Hour, PodIDs: ids}
		job, err := WaitJob(cfg, "ch-1")
		if err != nil {
			t.Fatal(err)
		}
		pod = job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		return pod, pod["containers"].([]any)[0].(map[string]any)
	}
	for _, ids := range []string{"", PodIDsFixed} {
		pod, _ := build(ids)
		sc := pod["securityContext"].(map[string]any)
		if sc["runAsUser"] != 65532 || sc["runAsGroup"] != 65532 {
			t.Fatalf("ids %q: %v", ids, sc)
		}
	}
	pod, ctr := build(PodIDsPlatform)
	for name, sc := range map[string]map[string]any{"pod": pod["securityContext"].(map[string]any), "container": ctr["securityContext"].(map[string]any)} {
		for _, k := range []string{"runAsUser", "runAsGroup", "fsGroup"} {
			if _, ok := sc[k]; ok {
				t.Errorf("platform: the %s securityContext sets %s", name, k)
			}
		}
	}
	psc, csc := pod["securityContext"].(map[string]any), ctr["securityContext"].(map[string]any)
	if psc["runAsNonRoot"] != true || psc["seccompProfile"].(map[string]any)["type"] != "RuntimeDefault" ||
		csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false ||
		csc["capabilities"].(map[string]any)["drop"].([]any)[0] != "ALL" {
		t.Fatalf("platform dropped a hardening setting: %v %v", psc, csc)
	}
}

func TestParseConfigPodIDs(t *testing.T) {
	get := func(v string) func(string) string {
		return func(k string) string {
			if k == PodIDsEnv {
				return v
			}
			return ""
		}
	}
	for v, want := range map[string]string{"": PodIDsFixed, "fixed": PodIDsFixed, "platform": PodIDsPlatform} {
		if c, _ := ParseConfig(get(v)); c.PodIDs != want {
			t.Errorf("%q: PodIDs %q, want %q", v, c.PodIDs, want)
		}
	}
	_, err := ParseConfig(get("bogus"))
	if err == nil || !strings.Contains(err.Error(), PodIDsEnv) {
		t.Fatalf("a bad %s was not refused: %v", PodIDsEnv, err)
	}
}

// CF-13: the wait Job carries CLEARANCE_STATUS_URL only when the sidecar is given one, after the two variables it always has.
func TestWaitJobCarriesTheStatusURLOnlyWhenConfigured(t *testing.T) {
	envOf := func(cfg Config) []any {
		job, err := WaitJob(cfg, "ch-1")
		if err != nil {
			t.Fatal(err)
		}
		return job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["env"].([]any)
	}
	cfg := Config{WaitImage: "registry.test/wait@sha256:abc", CoreURL: "https://core.test:8443", Destination: "prod", WaitTimeout: time.Hour}
	if e := envOf(cfg); len(e) != 2 {
		t.Fatalf("no status URL configured: the two variables as before, got %v", e)
	}
	cfg.StatusURL = "http://core-status.clearance.svc:8080"
	e := envOf(cfg)
	if len(e) != 3 || e[0].(map[string]any)["name"] != "CLEARANCE_URL" || e[1].(map[string]any)["name"] != "CLEARANCE_TOKEN_FILE" ||
		e[2].(map[string]any)["name"] != "CLEARANCE_STATUS_URL" || e[2].(map[string]any)["value"] != cfg.StatusURL {
		t.Fatalf("%v", e)
	}
}

func TestParseConfigStatusURL(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	valid := func(u string) map[string]string {
		return map[string]string{"ARGOCD_APP_NAME": "gate-api-prod", "ARGOCD_APP_NAMESPACE": "app-gate-api-prod", "ARGOCD_APP_REVISION": strings.Repeat("a", 40),
			"ARGOCD_APP_SOURCE_REPO_URL": "git@github.com:Jfillman/gitops-gate-api.git", "PARAM_APP": "gate-api", "PARAM_ENV": "prod", "PARAM_CLUSTER": "cluster-a",
			"PARAM_CHARTREPO": "https://github.com/jfillman/airframe.git", "PARAM_CHARTREVISION": "v0.3.168", "PARAM_CHARTPATH": "charts/airframe-application",
			"CLEARANCE_CHART_REPOS": "https://github.com/jfillman/airframe.git", "CLEARANCE_URL": "http://clearance.test", "CLEARANCE_STATUS_URL": u}
	}
	c, err := ParseConfig(get(valid("http://clearance-status.clearance.svc:8080")))
	if err != nil || c.StatusURL != "http://clearance-status.clearance.svc:8080" {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := ParseConfig(get(valid(""))); err != nil || c.StatusURL != "" {
		t.Fatalf("unset must stay valid: %+v %v", c, err)
	}
	for _, bad := range []string{"clearance-status", "ftp://x.test", "http://", "http://s.test:8080?x=1", "http://s.test:8080?", "http://s.test:8080#f", "http://s.test:8080#", "http://u:p@s.test:8080"} {
		if _, err := ParseConfig(get(valid(bad))); err == nil || !strings.Contains(err.Error(), "CLEARANCE_STATUS_URL") {
			t.Fatalf("%q: want the status URL error, got %v", bad, err)
		}
	}
}
