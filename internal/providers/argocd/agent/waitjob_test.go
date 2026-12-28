package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

var testPin = WaitPin{Image: "ghcr.io/jfillman/clearance-wait@sha256:abc", URL: "http://clearance.hangar-dev.local",
	HostAlias: "192.168.1.75=clearance.hangar-dev.local"}

// liveWaitSpec is the spec of a real wait Job read back from hangar-prod (release ch-1dda08661ae5b7b1), defaults and
// generated selector included, with the image shortened.
const liveWaitSpec = `{
 "activeDeadlineSeconds": 86700, "backoffLimit": 0, "completionMode": "NonIndexed", "completions": 1, "manualSelector": false,
 "parallelism": 1, "podReplacementPolicy": "TerminatingOrFailed",
 "selector": {"matchLabels": {"batch.kubernetes.io/controller-uid": "x"}}, "suspend": false,
 "template": {"metadata": {"labels": {"clearance.hangar.io/injected": "wait"}}, "spec": {
  "automountServiceAccountToken": false, "dnsPolicy": "ClusterFirst", "restartPolicy": "Never", "schedulerName": "default-scheduler",
  "terminationGracePeriodSeconds": 30,
  "hostAliases": [{"hostnames": ["clearance.hangar-dev.local"], "ip": "192.168.1.75"}],
  "securityContext": {"runAsGroup": 65532, "runAsNonRoot": true, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
  "volumes": [{"name": "clearance-token", "projected": {"defaultMode": 420, "sources": [
    {"serviceAccountToken": {"audience": "clearance", "expirationSeconds": 3600, "path": "clearance"}}]}}],
  "containers": [{"name": "wait", "image": "ghcr.io/jfillman/clearance-wait@sha256:abc", "imagePullPolicy": "IfNotPresent",
   "args": ["--change", "ch-1dda08661ae5b7b1", "--timeout", "24h0m0s"],
   "env": [{"name": "CLEARANCE_URL", "value": "http://clearance.hangar-dev.local"},
           {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}],
   "resources": {"limits": {"memory": "64Mi"}, "requests": {"cpu": "5m", "memory": "16Mi"}},
   "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true},
   "terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "FallbackToLogsOnError",
   "volumeMounts": [{"mountPath": "/var/run/secrets/tokens", "name": "clearance-token", "readOnly": true}]}]}}}`

func waitObject(t *testing.T, mutate func(spec map[string]any, o *ObjectDetail)) ObjectDetail {
	t.Helper()
	var spec map[string]any
	if err := json.Unmarshal([]byte(liveWaitSpec), &spec); err != nil {
		t.Fatal(err)
	}
	o := ObjectDetail{Object: Object{APIVersion: "batch/v1", Kind: "Job", Namespace: "app-gate-api-prod", Name: waitname.For("gate-api", "prod", "example-cluster"),
		Labels:      map[string]string{"clearance.hangar.io/injected": "wait"},
		Annotations: map[string]string{"argocd.argoproj.io/hook": "PreSync"}}}
	if mutate != nil {
		mutate(spec, &o)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	o.Spec = raw
	return o
}

func podOf(spec map[string]any) map[string]any { return child(child(spec, "template"), "spec") }
func ctrOf(spec map[string]any) map[string]any {
	return items(podOf(spec), "containers")[0].(map[string]any)
}

// trustArgs are what a plugin with two trusted keys adds (cmp/job.go, waitJobFor).
func trustArgs() []any {
	return []any{"--tree", strings.Repeat("c", 64), "--app", "gate-api", "--env", "prod", "--cluster", "example-cluster", "--repo", "example/gitops.gate-api",
		"--issuer", "https://clearance.example.test/core", "--trusted-key-thumbprints", strings.Repeat("A", 43) + "," + strings.Repeat("-", 43)}
}

func TestIsWaitJobAcceptsTheTrustArguments(t *testing.T) {
	o := waitObject(t, func(s map[string]any, _ *ObjectDetail) {
		ctrOf(s)["args"] = append(items(ctrOf(s), "args"), trustArgs()...)
	})
	if !isWaitJob(o, testPin) {
		t.Fatal("the Job of a plugin with a trusted key is reported as out-of-band")
	}
}

func TestIsWaitJobAcceptsTheInjectedJob(t *testing.T) {
	if !isWaitJob(waitObject(t, nil), testPin) {
		t.Fatal("the Job as it runs on the cluster must be recognised")
	}
	// The plugin also names a sync wave (cmp/job.go, WaitWave); an older one does not.
	if !isWaitJob(waitObject(t, func(_ map[string]any, o *ObjectDetail) { o.Annotations["argocd.argoproj.io/sync-wave"] = "-1000000000" }), testPin) {
		t.Fatal("the Job with its sync wave must be recognised")
	}
}

// readsItsChange makes a hook's spec the ordinary Job's (cmp/syncjob.go): the change, and the tree when there is one, come from the ConfigMap.
func readsItsChange(s map[string]any) {
	c := ctrOf(s)
	items(c, "args")[1] = "$(CLEARANCE_WAIT_CHANGE)"
	if a := items(c, "args"); len(a) > 4 {
		a[5] = "$(CLEARANCE_WAIT_TREE)"
	}
	env := items(c, "env")
	c["env"] = append(append(env[:2:2], fromConfigMap("CLEARANCE_WAIT_CHANGE", "change"), fromConfigMap("CLEARANCE_WAIT_TREE", "tree")), env[2:]...)
}

func fromConfigMap(name, key string) any {
	return map[string]any{"name": name, "valueFrom": map[string]any{"configMapKeyRef": map[string]any{
		"name": waitname.ForSync("gate-api", "prod", "example-cluster"), "key": key}}}
}

func refOf(s map[string]any, i int) map[string]any {
	return child(child(items(ctrOf(s), "env")[i].(map[string]any), "valueFrom"), "configMapKeyRef")
}

// asSync makes o the form that is no hook.
func asSync(s map[string]any, o *ObjectDetail) {
	readsItsChange(s)
	o.Name = waitname.ForSync("gate-api", "prod", "example-cluster")
	o.Annotations = map[string]string{"argocd.argoproj.io/sync-wave": "-1000000000", "argocd.argoproj.io/sync-options": "Force=true,Replace=true"}
}

func TestIsWaitJobAcceptsTheFormThatIsNoHook(t *testing.T) {
	if !isWaitJob(waitObject(t, asSync), testPin) {
		t.Fatal("the ordinary wait Job must be recognised")
	}
	trusted := func(s map[string]any, o *ObjectDetail) {
		ctrOf(s)["args"] = append(items(ctrOf(s), "args"), trustArgs()...)
		asSync(s, o)
	}
	if !isWaitJob(waitObject(t, trusted), testPin) {
		t.Fatal("the ordinary wait Job of a plugin with a trusted key must be recognised")
	}
	if isWaitJob(waitObject(t, func(s map[string]any, o *ObjectDetail) {
		trusted(s, o)
		items(ctrOf(s), "args")[5] = strings.Repeat("c", 64)
	}), testPin) {
		t.Error("its tree written out: recognised")
	}
	if isWaitJob(waitObject(t, func(s map[string]any, _ *ObjectDetail) { readsItsChange(s) }), testPin) {
		t.Error("a hook that reads its change: recognised")
	}
	status := testPin
	status.StatusURL = "http://status.example.test"
	withStatus := func(s map[string]any, o *ObjectDetail) {
		ctrOf(s)["env"] = append(items(ctrOf(s), "env"), map[string]any{"name": "CLEARANCE_STATUS_URL", "value": status.StatusURL})
		asSync(s, o)
	}
	if !isWaitJob(waitObject(t, withStatus), status) || isWaitJob(waitObject(t, withStatus), testPin) {
		t.Error("the ordinary Job with a status URL: want it recognised with that pin only")
	}
	for what, mutate := range map[string]func(s map[string]any, o *ObjectDetail){
		"the hook's name":                func(_ map[string]any, o *ObjectDetail) { o.Name = waitname.For("gate-api", "prod", "example-cluster") },
		"another name":                   func(_ map[string]any, o *ObjectDetail) { o.Name = "clearance-awaiting-approval-sync-x" },
		"no sync wave":                   func(_ map[string]any, o *ObjectDetail) { delete(o.Annotations, "argocd.argoproj.io/sync-wave") },
		"another sync wave":              func(_ map[string]any, o *ObjectDetail) { o.Annotations["argocd.argoproj.io/sync-wave"] = "0" },
		"a PreSync hook":                 func(_ map[string]any, o *ObjectDetail) { o.Annotations["argocd.argoproj.io/hook"] = "PreSync" },
		"another hook":                   func(_ map[string]any, o *ObjectDetail) { o.Annotations["argocd.argoproj.io/hook"] = "Sync" },
		"an empty hook":                  func(_ map[string]any, o *ObjectDetail) { o.Annotations["argocd.argoproj.io/hook"] = "" },
		"a Helm hook":                    func(_ map[string]any, o *ObjectDetail) { o.Annotations["helm.sh/hook"] = "pre-install" },
		"no label":                       func(_ map[string]any, o *ObjectDetail) { o.Labels = nil },
		"another image":                  func(s map[string]any, _ *ObjectDetail) { ctrOf(s)["image"] = "ghcr.io/evil/wait@sha256:abc" },
		"a service account":              func(s map[string]any, _ *ObjectDetail) { podOf(s)["serviceAccountName"] = "admin" },
		"ttlSecondsAfterFinished":        func(s map[string]any, _ *ObjectDetail) { s["ttlSecondsAfterFinished"] = float64(1) },
		"a change written out":           func(s map[string]any, _ *ObjectDetail) { items(ctrOf(s), "args")[1] = "ch-1" },
		"another variable as its change": func(s map[string]any, _ *ObjectDetail) { items(ctrOf(s), "args")[1] = "$(CLEARANCE_WAIT_TREE)" },
		"a variable as its timeout":      func(s map[string]any, _ *ObjectDetail) { items(ctrOf(s), "args")[3] = "$(CLEARANCE_WAIT_CHANGE)" },
		"no variable for its tree":       func(s map[string]any, _ *ObjectDetail) { ctrOf(s)["env"] = items(ctrOf(s), "env")[:3] },
		"neither variable":               func(s map[string]any, _ *ObjectDetail) { ctrOf(s)["env"] = items(ctrOf(s), "env")[:2] },
		"the two in the other order": func(s map[string]any, _ *ObjectDetail) {
			e := items(ctrOf(s), "env")
			e[2], e[3] = e[3], e[2]
		},
		"a value beside the reference": func(s map[string]any, _ *ObjectDetail) { items(ctrOf(s), "env")[2].(map[string]any)["value"] = "ch-1" },
		"a value from a Secret": func(s map[string]any, _ *ObjectDetail) {
			items(ctrOf(s), "env")[2].(map[string]any)["valueFrom"] = map[string]any{"secretKeyRef": refOf(s, 3)}
		},
		"an optional reference": func(s map[string]any, _ *ObjectDetail) { refOf(s, 2)["optional"] = true },
		"another key":           func(s map[string]any, _ *ObjectDetail) { refOf(s, 3)["key"] = "change" },
		"two ConfigMaps": func(s map[string]any, _ *ObjectDetail) {
			refOf(s, 3)["name"] = "clearance-awaiting-approval-sync-0000000000"
		},
		"another ConfigMap": func(s map[string]any, _ *ObjectDetail) { refOf(s, 2)["name"], refOf(s, 3)["name"] = "mine", "mine" },
	} {
		if isWaitJob(waitObject(t, func(s map[string]any, o *ObjectDetail) { asSync(s, o); mutate(s, o) }), testPin) {
			t.Errorf("%s: recognised", what)
		}
	}
	if isWaitJob(waitObject(t, func(_ map[string]any, o *ObjectDetail) {
		o.Name = waitname.ForSync("gate-api", "prod", "example-cluster")
	}), testPin) {
		t.Error("a hook with the other form's name is recognised")
	}
}

func TestIsWaitDataIsExactlyTheConfigMap(t *testing.T) {
	yes, no := true, false
	object := func(mutate func(o *ObjectDetail)) ObjectDetail {
		o := ObjectDetail{Object: Object{APIVersion: "v1", Kind: "ConfigMap", Name: waitname.ForSync("gate-api", "prod", "example-cluster"),
			Labels: map[string]string{"clearance.hangar.io/injected": "wait"}, Annotations: map[string]string{"argocd.argoproj.io/sync-wave": waitname.DataWave}},
			Content: Content{Data: map[string]string{"change": "ch-1", "tree": strings.Repeat("c", 64)}}}
		if mutate != nil {
			mutate(&o)
		}
		return o
	}
	if !IsWaitObject(object(nil), testPin) || !IsWaitObject(object(func(o *ObjectDetail) { o.Content.Immutable = &no }), testPin) {
		t.Fatal("the ConfigMap of the ordinary Job must be recognised")
	}
	if IsWaitObject(object(nil), WaitPin{}) {
		t.Error("no pinned image is no exemption")
	}
	for what, mutate := range map[string]func(o *ObjectDetail){
		"immutable":   func(o *ObjectDetail) { o.Content.Immutable = &yes },
		"binaryData":  func(o *ObjectDetail) { o.Content.BinaryData = map[string]json.RawMessage{"x": nil} },
		"no data":     func(o *ObjectDetail) { o.Content.Data = nil },
		"a third key": func(o *ObjectDetail) { o.Content.Data["x"] = "y" },
		"no tree":     func(o *ObjectDetail) { delete(o.Content.Data, "tree") },
		"another key": func(o *ObjectDetail) {
			delete(o.Content.Data, "tree")
			o.Content.Data["root"] = strings.Repeat("c", 64)
		},
		"a tree that is no hash": func(o *ObjectDetail) { o.Content.Data["tree"] = "c" },
		"a variable as change":   func(o *ObjectDetail) { o.Content.Data["change"] = "$(CLEARANCE_URL)" },
		"another name":           func(o *ObjectDetail) { o.Name = "app-config" },
		"the hook's name":        func(o *ObjectDetail) { o.Name = waitname.For("gate-api", "prod", "example-cluster") },
		"the Job's wave":         func(o *ObjectDetail) { o.Annotations["argocd.argoproj.io/sync-wave"] = waitname.Wave },
		"no wave":                func(o *ObjectDetail) { o.Annotations = nil },
		"a hook":                 func(o *ObjectDetail) { o.Annotations["argocd.argoproj.io/hook"] = "PreSync" },
		"a Helm hook":            func(o *ObjectDetail) { o.Annotations["helm.sh/hook"] = "pre-install" },
		"no label":               func(o *ObjectDetail) { o.Labels = nil },
		"a Secret":               func(o *ObjectDetail) { o.Kind = "Secret" },
	} {
		if IsWaitObject(object(mutate), testPin) {
			t.Errorf("%s: recognised", what)
		}
	}
}

// The fixed name of releases before 0.71.0 was recognised up to 0.72.0, for a wait Job still running during the upgrade. It is out-of-band
// now, for the scan and for grant-expiry's replay.
func TestIsWaitJobRefusesTheOldFixedName(t *testing.T) {
	o := waitObject(t, func(_ map[string]any, o *ObjectDetail) { o.Name = "clearance-awaiting-approval" })
	if isWaitJob(o, testPin) {
		t.Fatal("the scan still accepts the old name")
	}
	if IsWaitObject(o, testPin) {
		t.Fatal("grant-expiry's replay still accepts the old name")
	}
}

func TestIsWaitJobRefusesAnythingElse(t *testing.T) {
	type m = map[string]any
	cases := map[string]func(s m, o *ObjectDetail){
		"another name":       func(_ m, o *ObjectDetail) { o.Name = "something-else" },
		"a non-hex suffix":   func(_ m, o *ObjectDetail) { o.Name = "clearance-awaiting-approval-x" },
		"a 9-character hash": func(_ m, o *ObjectDetail) { o.Name = "clearance-awaiting-approval-012345678" },
		"an 11-char hash":    func(_ m, o *ObjectDetail) { o.Name = "clearance-awaiting-approval-0123456789a" },
		"upper-case hex":     func(_ m, o *ObjectDetail) { o.Name = "clearance-awaiting-approval-ABCDEF0123" },
		"another kind":       func(_ m, o *ObjectDetail) { o.Kind = "CronJob" },
		"no injected label":  func(_ m, o *ObjectDetail) { delete(o.Labels, "clearance.hangar.io/injected") },
		"not a PreSync hook": func(_ m, o *ObjectDetail) { o.Annotations["argocd.argoproj.io/hook"] = "PostSync" },
		"another image":      func(s m, _ *ObjectDetail) { ctrOf(s)["image"] = "ghcr.io/evil/wait@sha256:abc" },
		"a command":          func(s m, _ *ObjectDetail) { ctrOf(s)["command"] = []any{"/bin/sh"} },
		"another core":       func(s m, _ *ObjectDetail) { items(ctrOf(s), "env")[0].(m)["value"] = "http://evil" },
		"an extra env": func(s m, _ *ObjectDetail) {
			ctrOf(s)["env"] = append(items(ctrOf(s), "env"), m{"name": "X", "value": "y"})
		},
		"env from a secret": func(s m, _ *ObjectDetail) {
			items(ctrOf(s), "env")[0].(m)["valueFrom"] = m{"secretKeyRef": m{"name": "s", "key": "k"}}
		},
		"some of the trust arguments": func(s m, _ *ObjectDetail) { ctrOf(s)["args"] = append(items(ctrOf(s), "args"), trustArgs()[:12]...) },
		"the trust arguments in another order": func(s m, _ *ObjectDetail) {
			a := trustArgs()
			a[2], a[3], a[4], a[5] = a[4], a[5], a[2], a[3]
			ctrOf(s)["args"] = append(items(ctrOf(s), "args"), a...)
		},
		"a trust argument that is another flag": func(s m, _ *ObjectDetail) {
			a := trustArgs()
			a[8], a[9] = "--url", "http://evil.example.test"
			ctrOf(s)["args"] = append(items(ctrOf(s), "args"), a...)
		},
		"no thumbprint": func(s m, _ *ObjectDetail) {
			a := trustArgs()
			a[13] = ""
			ctrOf(s)["args"] = append(items(ctrOf(s), "args"), a...)
		},
		"a variable in a trust argument": func(s m, _ *ObjectDetail) {
			a := trustArgs()
			a[11] = "$(CLEARANCE_URL)"
			ctrOf(s)["args"] = append(items(ctrOf(s), "args"), a...)
		},
		"more after the trust arguments": func(s m, _ *ObjectDetail) {
			ctrOf(s)["args"] = append(append(items(ctrOf(s), "args"), trustArgs()...), "--x")
		},
		"extra args":    func(s m, _ *ObjectDetail) { ctrOf(s)["args"] = append(items(ctrOf(s), "args"), "--x") },
		"bad change id": func(s m, _ *ObjectDetail) { items(ctrOf(s), "args")[1] = "$(evil)" },
		"privilege":     func(s m, _ *ObjectDetail) { child(ctrOf(s), "securityContext")["allowPrivilegeEscalation"] = true },
		"capabilities kept": func(s m, _ *ObjectDetail) {
			child(child(ctrOf(s), "securityContext"), "capabilities")["drop"] = []any{}
		},
		"writable root":     func(s m, _ *ObjectDetail) { child(ctrOf(s), "securityContext")["readOnlyRootFilesystem"] = false },
		"a service account": func(s m, _ *ObjectDetail) { podOf(s)["serviceAccountName"] = "admin" },
		"token automount":   func(s m, _ *ObjectDetail) { podOf(s)["automountServiceAccountToken"] = true },
		"an init container": func(s m, _ *ObjectDetail) { podOf(s)["initContainers"] = []any{m{"name": "x"}} },
		"two containers": func(s m, _ *ObjectDetail) {
			podOf(s)["containers"] = append(items(podOf(s), "containers"), m{"name": "x"})
		},
		"host network":       func(s m, _ *ObjectDetail) { podOf(s)["hostNetwork"] = true },
		"root":               func(s m, _ *ObjectDetail) { child(podOf(s), "securityContext")["runAsUser"] = float64(0) },
		"another host alias": func(s m, _ *ObjectDetail) { items(podOf(s), "hostAliases")[0].(m)["ip"] = "10.0.0.1" },
		"no host alias":      func(s m, _ *ObjectDetail) { delete(podOf(s), "hostAliases") },
		"another audience": func(s m, _ *ObjectDetail) {
			tok := child(items(child(items(podOf(s), "volumes")[0].(m), "projected"), "sources")[0].(m), "serviceAccountToken")
			tok["audience"] = "kubernetes"
		},
		"a second volume":  func(s m, _ *ObjectDetail) { podOf(s)["volumes"] = append(items(podOf(s), "volumes"), m{"name": "x"}) },
		"another mount":    func(s m, _ *ObjectDetail) { items(ctrOf(s), "volumeMounts")[0].(m)["mountPath"] = "/tmp" },
		"a job field":      func(s m, _ *ObjectDetail) { s["ttlSecondsAfterFinished"] = float64(1) },
		"more completions": func(s m, _ *ObjectDetail) { s["completions"] = float64(5) },
		"suspended":        func(s m, _ *ObjectDetail) { s["suspend"] = true },
		"no containers":    func(s m, _ *ObjectDetail) { delete(podOf(s), "containers") },
		"no template":      func(s m, _ *ObjectDetail) { delete(s, "template") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if isWaitJob(waitObject(t, mutate), testPin) {
				t.Fatal("must be reported, not skipped as the wait Job")
			}
		})
	}
}

func TestIsWaitJobNeedsAPinAndASpec(t *testing.T) {
	if isWaitJob(waitObject(t, nil), WaitPin{}) {
		t.Fatal("no pinned image is no exemption")
	}
	o := waitObject(t, nil)
	o.Spec = nil
	if isWaitJob(o, testPin) {
		t.Fatal("no spec to check is no exemption")
	}
	noAlias := testPin
	noAlias.HostAlias = ""
	if isWaitJob(waitObject(t, nil), noAlias) {
		t.Fatal("a host alias where none is pinned is no exemption")
	}
}

func TestIsWaitJobWithTheOptionalCAMount(t *testing.T) {
	pin := testPin
	pin.CAConfigMap = "clearance-ca"
	withCA := func(spec map[string]any, _ *ObjectDetail) {
		pod := podOf(spec)
		pod["volumes"] = append(items(pod, "volumes"), map[string]any{"name": "clearance-ca",
			"configMap": map[string]any{"name": "clearance-ca", "defaultMode": float64(420), "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}})
		c := ctrOf(spec)
		c["volumeMounts"] = append(items(c, "volumeMounts"), map[string]any{"name": "clearance-ca", "mountPath": "/etc/clearance-ca", "readOnly": true})
	}
	if !isWaitJob(waitObject(t, withCA), pin) {
		t.Fatal("the Job with the pinned CA mount must be recognised")
	}
	if isWaitJob(waitObject(t, withCA), testPin) {
		t.Fatal("a CA mount the pin does not name must not be exempt")
	}
	if isWaitJob(waitObject(t, nil), pin) {
		t.Fatal("a pinned CA mount that is missing must not be exempt")
	}
	for name, mut := range map[string]func(map[string]any){
		"another ConfigMap": func(s map[string]any) {
			items(podOf(s), "volumes")[1].(map[string]any)["configMap"].(map[string]any)["name"] = "other"
		},
		"a writable mount": func(s map[string]any) { items(ctrOf(s), "volumeMounts")[1].(map[string]any)["readOnly"] = false },
		"another path":     func(s map[string]any) { items(ctrOf(s), "volumeMounts")[1].(map[string]any)["mountPath"] = "/etc/ssl" },
	} {
		o := waitObject(t, func(spec map[string]any, d *ObjectDetail) { withCA(spec, d); mut(spec) })
		if isWaitJob(o, pin) {
			t.Errorf("%s must not be exempt", name)
		}
	}
}

// I-59: during a wait-image rollover a held Job may still run the previous image. With a previous pin either image is
// expected; a third image is out-of-band; unset, the previous image is out-of-band as before.
func TestIsWaitJobAcceptsThePreviousImageForOneRelease(t *testing.T) {
	const prev = "ghcr.io/example/clearance-wait@sha256:def"
	onImage := func(img string) ObjectDetail {
		return waitObject(t, func(s map[string]any, _ *ObjectDetail) { ctrOf(s)["image"] = img })
	}
	pin := testPin
	pin.PreviousImage = prev
	if !isWaitJob(onImage(testPin.Image), pin) {
		t.Error("the current image must be accepted with a previous pin set")
	}
	if !isWaitJob(onImage(prev), pin) {
		t.Error("the previous image must be accepted")
	}
	if isWaitJob(onImage("ghcr.io/example/clearance-wait@sha256:999"), pin) {
		t.Error("a third image must be out-of-band")
	}
	if isWaitJob(onImage(prev), testPin) {
		t.Error("with no previous pin the previous image must still be out-of-band")
	}
	if isWaitJob(onImage(""), pin) {
		t.Error("an empty image must not match an unset previous pin")
	}
	if !isWaitJob(waitObject(t, nil), testPin) {
		t.Error("unset must behave as before")
	}
}

// CF-17: during a core URL rollover a held Job may still carry the previous URL. With a previous pin the Job on it is not
// reported; with none it is (as before); a third URL is still reported.
func TestIsWaitJobAcceptsThePreviousURLForOneRelease(t *testing.T) {
	const prev = "http://clearance-old.example.test"
	onURL := func(u string) ObjectDetail {
		return waitObject(t, func(s map[string]any, _ *ObjectDetail) {
			ctrOf(s)["env"].([]any)[0].(map[string]any)["value"] = u
		})
	}
	pin := testPin
	pin.PreviousURL = prev
	if !isWaitJob(onURL(testPin.URL), pin) {
		t.Error("the current URL must be accepted with a previous pin set")
	}
	if !isWaitJob(onURL(prev), pin) {
		t.Error("the previous URL must be accepted")
	}
	if isWaitJob(onURL(prev), testPin) {
		t.Error("with no previous pin the previous URL must still be out-of-band")
	}
	if isWaitJob(onURL("http://unrelated.example.test"), pin) {
		t.Error("a third URL must be out-of-band")
	}
	if isWaitJob(onURL(""), pin) {
		t.Error("an empty URL must not match an unset previous pin")
	}
}

// podSecurity.ids=platform: the Job sets no runAsUser, runAsGroup or fsGroup (the platform assigns them). The scan keys off
// the label, the hook and the pinned image and URL, so it skips that form exactly as it skips the fixed one, and a Job that
// sets any fixed ID is not the gate's under the platform pin (nor a platform-form Job under the fixed pin).
func TestIsWaitJobPlatformIDs(t *testing.T) {
	platform := testPin
	platform.PlatformIDs = true
	noIDs := func(spec map[string]any, _ *ObjectDetail) {
		sc := child(podOf(spec), "securityContext")
		delete(sc, "runAsUser")
		delete(sc, "runAsGroup")
	}
	if !isWaitJob(waitObject(t, noIDs), platform) {
		t.Fatal("the platform-form Job (no runAsUser, runAsGroup or fsGroup) must be skipped under the platform pin")
	}
	if isWaitJob(waitObject(t, noIDs), testPin) {
		t.Fatal("a Job with no IDs must not be skipped under the fixed pin")
	}
	if isWaitJob(waitObject(t, nil), platform) {
		t.Fatal("a Job that sets uid and gid 65532 must not be skipped under the platform pin")
	}
	for name, set := range map[string]map[string]any{
		"runAsUser 65532":  {"runAsUser": float64(65532)},
		"runAsUser 1000":   {"runAsUser": float64(1000)},
		"runAsGroup 65532": {"runAsGroup": float64(65532)},
		"fsGroup 65532":    {"fsGroup": float64(65532)},
	} {
		o := waitObject(t, func(spec map[string]any, d *ObjectDetail) {
			noIDs(spec, d)
			for k, v := range set {
				child(podOf(spec), "securityContext")[k] = v
			}
		})
		if isWaitJob(o, platform) {
			t.Errorf("%s must not be skipped under the platform pin", name)
		}
	}
	// The rest of the hardening is held in both forms.
	for name, mut := range map[string]func(map[string]any){
		"runAsNonRoot false": func(s map[string]any) { child(podOf(s), "securityContext")["runAsNonRoot"] = false },
		"seccomp Unconfined": func(s map[string]any) {
			child(child(podOf(s), "securityContext"), "seccompProfile")["type"] = "Unconfined"
		},
		"a writable root": func(s map[string]any) { child(ctrOf(s), "securityContext")["readOnlyRootFilesystem"] = false },
	} {
		o := waitObject(t, func(spec map[string]any, d *ObjectDetail) { noIDs(spec, d); mut(spec) })
		if isWaitJob(o, platform) {
			t.Errorf("%s must not be skipped under the platform pin", name)
		}
	}
}

// CF-13: the optional third variable, CLEARANCE_STATUS_URL, is exempt only with exactly the pinned value.
func TestIsWaitJobWithTheOptionalStatusURL(t *testing.T) {
	const status = "http://clearance-status.hangar-dev.local:8080"
	pin := testPin
	pin.StatusURL = status
	withStatus := func(v string) func(map[string]any, *ObjectDetail) {
		return func(spec map[string]any, _ *ObjectDetail) {
			c := ctrOf(spec)
			c["env"] = append(items(c, "env"), map[string]any{"name": "CLEARANCE_STATUS_URL", "value": v})
		}
	}
	if !isWaitJob(waitObject(t, withStatus(status)), pin) {
		t.Fatal("the Job with the pinned status URL must be recognised")
	}
	if !isWaitJob(waitObject(t, nil), pin) {
		t.Fatal("a Job without a status URL (made before it was set) is still the gate's own")
	}
	if isWaitJob(waitObject(t, withStatus(status)), testPin) {
		t.Fatal("a status URL where none is pinned must not be exempt")
	}
	if isWaitJob(waitObject(t, withStatus("http://elsewhere.example.test:8080")), pin) {
		t.Fatal("another status URL must not be exempt")
	}
	if isWaitJob(waitObject(t, withStatus("")), pin) {
		t.Fatal("an empty status URL must not be exempt")
	}
	fourth := func(spec map[string]any, d *ObjectDetail) {
		withStatus(status)(spec, d)
		c := ctrOf(spec)
		c["env"] = append(items(c, "env"), map[string]any{"name": "X", "value": "y"})
	}
	if isWaitJob(waitObject(t, fourth), pin) {
		t.Fatal("a fourth variable must not be exempt")
	}
	other := func(spec map[string]any, _ *ObjectDetail) {
		c := ctrOf(spec)
		c["env"] = append(items(c, "env"), map[string]any{"name": "CLEARANCE_STATUS", "value": status})
	}
	if isWaitJob(waitObject(t, other), pin) {
		t.Fatal("a third variable of another name must not be exempt")
	}
}
