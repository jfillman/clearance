package charttest

import (
	"encoding/json"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

// exemptOf evaluates the variable exempt of the rendered clearance-protected-writes policy, and the variables it reads, over an object.
// It is a quick check of the expressions; the whole matrix runs against a real API server in providers/argocd/crd/test_admission.py.
func exemptOf(t *testing.T, render string) func(object obj) bool {
	t.Helper()
	var policy obj
	for k, d := range decodeDocs(t, render) {
		if strings.HasPrefix(k, "ValidatingAdmissionPolicy/") && strings.Contains(k, "clearance-protected-writes") {
			policy = d
		}
	}
	env, err := cel.NewEnv(cel.Variable("object", cel.DynType), cel.Variable("variables", cel.DynType), ext.Strings(), cel.HomogeneousAggregateLiterals())
	if err != nil {
		t.Fatal(err)
	}
	type variable struct {
		name string
		prg  cel.Program
	}
	var vars []variable
	list, _ := get(policy, "spec", "variables").([]any)
	for _, v := range list {
		name, expr := v.(obj)["name"].(string), v.(obj)["expression"].(string)
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("%s: %v", name, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		vars = append(vars, variable{name, prg})
		if name == "exempt" {
			break
		}
	}
	if len(vars) == 0 || vars[len(vars)-1].name != "exempt" {
		t.Fatal("the policy has no variable exempt")
	}
	return func(object obj) bool {
		t.Helper()
		values := obj{}
		for _, v := range vars {
			out, _, err := v.prg.Eval(map[string]any{"object": object, "variables": values})
			if err != nil {
				t.Fatalf("%s: %v", v.name, err)
			}
			values[v.name] = out
		}
		b, ok := values["exempt"].(interface{ Value() any }).Value().(bool)
		return ok && b
	}
}

// waitJobJSON is the hook as the plugin makes it, without its annotations.
const waitJobJSON = `{"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "NAME", "namespace": "prot", "labels": {"clearance.hangar.io/injected": "wait"}, "annotations": {}},
	 "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 3900, "template": {"metadata": {"labels": {"clearance.hangar.io/injected": "wait"}}, "spec": {
	  "restartPolicy": "Never", "automountServiceAccountToken": false,
	  "securityContext": {"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
	  "volumes": [{"name": "clearance-token", "projected": {"sources": [{"serviceAccountToken": {"audience": "clearance", "expirationSeconds": 3600, "path": "clearance"}}]}}],
	  "containers": [{"name": "wait", "image": "registry.invalid/clearance-wait@sha256:0000000000000000000000000000000000000000000000000000000000000000",
	   "imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "FallbackToLogsOnError", "args": ["--change", "ch-1", "--timeout", "1h0m0s"],
	   "env": [{"name": "CLEARANCE_URL", "value": "http://clearance-core.invalid:8080"}, {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}],
	   "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
	   "volumeMounts": [{"name": "clearance-token", "mountPath": "/var/run/secrets/tokens", "readOnly": true}]}]}}}}`

// waitJobObject is the hook, or with reads the ordinary Job, with CLEARANCE_STATUS_URL when status is not empty.
func waitJobObject(t *testing.T, reads bool, status string) obj {
	t.Helper()
	name, ann := waitname.For("app", "prod", "example-cluster"), obj{"argocd.argoproj.io/hook": "PreSync"}
	if reads {
		name, ann = waitname.ForSync("app", "prod", "example-cluster"), obj{"argocd.argoproj.io/sync-wave": waitname.Wave}
	}
	var o obj
	if err := json.Unmarshal([]byte(strings.Replace(waitJobJSON, "NAME", name, 1)), &o); err != nil {
		t.Fatal(err)
	}
	o["metadata"].(obj)["annotations"] = ann
	c := get(o, "spec", "template", "spec", "containers", 0).(obj)
	if reads {
		c["args"].([]any)[1] = "$(CLEARANCE_WAIT_CHANGE)"
		for _, v := range [][2]string{{"CLEARANCE_WAIT_CHANGE", "change"}, {"CLEARANCE_WAIT_TREE", "tree"}} {
			c["env"] = append(c["env"].([]any), obj{"name": v[0], "valueFrom": obj{"configMapKeyRef": obj{"name": name, "key": v[1]}}})
		}
	}
	if status != "" {
		c["env"] = append(c["env"].([]any), obj{"name": "CLEARANCE_STATUS_URL", "value": status})
	}
	return o
}

func TestTheAdmissionPolicyExemptsTheWait(t *testing.T) {
	const hook, wave = "argocd.argoproj.io/hook", "argocd.argoproj.io/sync-wave"
	hookName, syncName := waitname.For("app", "prod", "example-cluster"), waitname.ForSync("app", "prod", "example-cluster")
	job := func(name string, ann obj, mutate func(o obj)) obj {
		var o obj
		if err := json.Unmarshal([]byte(strings.Replace(waitJobJSON, "NAME", name, 1)), &o); err != nil {
			t.Fatal(err)
		}
		o["metadata"].(obj)["annotations"] = ann
		if mutate != nil {
			mutate(o)
		}
		return o
	}
	ctr := func(o obj) obj { return get(o, "spec", "template", "spec", "containers", 0).(obj) }
	from := func(name, key string) obj {
		return obj{"name": name, "valueFrom": obj{"configMapKeyRef": obj{"name": syncName, "key": key}}}
	}
	// reads makes the Job the ordinary one's: its change and tree come from the ConfigMap.
	reads := func(mutate func(o obj)) func(o obj) {
		return func(o obj) {
			c := ctr(o)
			c["args"].([]any)[1] = "$(CLEARANCE_WAIT_CHANGE)"
			c["env"] = append(c["env"].([]any), from("CLEARANCE_WAIT_CHANGE", "change"), from("CLEARANCE_WAIT_TREE", "tree"))
			if mutate != nil {
				mutate(o)
			}
		}
	}
	ref := func(o obj, i int) obj { return get(ctr(o)["env"].([]any)[i], "valueFrom", "configMapKeyRef").(obj) }
	trusted := func(tree string) func(o obj) {
		return func(o obj) {
			ctr(o)["args"] = append(ctr(o)["args"].([]any), "--tree", tree, "--app", "app", "--env", "prod", "--cluster", "example-cluster", "--repo", "example/gitops",
				"--issuer", "https://clearance.example.test/core", "--trusted-key-thumbprints", strings.Repeat("A", 43))
		}
	}
	data := func(mutate func(o, md, data obj)) obj {
		d := obj{"change": "ch-1", "tree": strings.Repeat("c", 64)}
		md := obj{"name": syncName, "namespace": "prot", "labels": obj{"clearance.hangar.io/injected": "wait"}, "annotations": obj{wave: waitname.DataWave}}
		o := obj{"apiVersion": "v1", "kind": "ConfigMap", "metadata": md, "data": d}
		if mutate != nil {
			mutate(o, md, d)
		}
		return o
	}
	image := func(o obj) { get(o, "spec", "template", "spec", "containers", 0).(obj)["image"] = "busybox" }
	for _, r := range []struct {
		name string
		set  []string
	}{{"legacy", nil}, {"domain", []string{"--set", "productDomain=clearance.example", "--set", "domainMigration.step=3"}}} {
		exempt := exemptOf(t, admissionRender(t, r.set...))
		for _, c := range []struct {
			what string
			o    obj
			want bool
		}{
			{"the hook", job(hookName, obj{hook: "PreSync", wave: waitname.Wave}, nil), true},
			{"the hook of an older plugin, without a wave", job(hookName, obj{hook: "PreSync"}, nil), true},
			{"the hook with another image", job(hookName, obj{hook: "PreSync"}, image), false},
			{"another hook", job(hookName, obj{hook: "Sync", wave: waitname.Wave}, nil), false},
			{"the ordinary Job", job(syncName, obj{wave: waitname.Wave, "argocd.argoproj.io/sync-options": "Force=true,Replace=true"}, reads(nil)), true},
			{"the ordinary Job with another image", job(syncName, obj{wave: waitname.Wave}, reads(image)), false},
			{"the ordinary Job without a wave", job(syncName, obj{}, reads(nil)), false},
			{"the ordinary Job in another wave", job(syncName, obj{wave: "0"}, reads(nil)), false},
			{"the ordinary Job as a Helm hook", job(syncName, obj{wave: waitname.Wave, "helm.sh/hook": "pre-install"}, reads(nil)), false},
			{"the ordinary Job as another hook", job(syncName, obj{wave: waitname.Wave, hook: "Sync"}, reads(nil)), false},
			{"no hook, under the hook's name", job(hookName, obj{wave: waitname.Wave}, nil), false},
			{"no hook, a longer name", job(syncName+"0", obj{wave: waitname.Wave}, reads(nil)), false},
			{"no hook, a name that only holds the right one", job("x-"+syncName, obj{wave: waitname.Wave}, reads(nil)), false},
			{"the ordinary Job without the label", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { delete(o["metadata"].(obj), "labels") })), false},
			{"the ordinary Job with ttlSecondsAfterFinished", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { o["spec"].(obj)["ttlSecondsAfterFinished"] = 1 })), false},
			{"the ordinary Job with a trusted key", job(syncName, obj{wave: waitname.Wave}, reads(trusted("$(CLEARANCE_WAIT_TREE)"))), true},
			{"the hook with a trusted key", job(hookName, obj{hook: "PreSync", wave: waitname.Wave}, trusted(strings.Repeat("c", 64))), true},
			{"the ordinary Job with its change written out", job(syncName, obj{wave: waitname.Wave}, nil), false},
			{"the ordinary Job with a written change and the two variables", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ctr(o)["args"].([]any)[1] = "ch-1" })), false},
			{"the ordinary Job with its tree written out", job(syncName, obj{wave: waitname.Wave}, reads(trusted(strings.Repeat("c", 64)))), false},
			{"the ordinary Job with the change as its tree", job(syncName, obj{wave: waitname.Wave}, reads(trusted("$(CLEARANCE_WAIT_CHANGE)"))), false},
			{"the ordinary Job with a variable in another argument", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ctr(o)["args"].([]any)[3] = "$(CLEARANCE_WAIT_TREE)" })), false},
			{"the hook with the two variables", job(hookName, obj{hook: "PreSync", wave: waitname.Wave}, reads(nil)), false},
			{"the hook with a variable as its change", job(hookName, obj{hook: "PreSync", wave: waitname.Wave}, func(o obj) { ctr(o)["args"].([]any)[1] = "$(CLEARANCE_WAIT_CHANGE)" }), false},
			{"the ordinary Job without the variable of its tree", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ctr(o)["env"] = ctr(o)["env"].([]any)[:3] })), false},
			{"the ordinary Job with another variable", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ctr(o)["env"].([]any)[2].(obj)["name"] = "CLEARANCE_CA_FILE" })), false},
			{"the ordinary Job with the two variables in the other order", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { e := ctr(o)["env"].([]any); e[2], e[3] = e[3], e[2] })), false},
			{"the ordinary Job with an optional reference", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ref(o, 2)["optional"] = true })), false},
			{"the ordinary Job with another key", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ref(o, 3)["key"] = "change" })), false},
			{"the ordinary Job with another ConfigMap", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ref(o, 2)["name"], ref(o, 3)["name"] = "mine", "mine" })), false},
			{"the ordinary Job with two ConfigMaps", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ref(o, 3)["name"] = "clearance-awaiting-approval-sync-0000000000" })), false},
			{"the ordinary Job with a value from a Secret", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) {
				ctr(o)["env"].([]any)[2].(obj)["valueFrom"] = obj{"secretKeyRef": obj{"name": syncName, "key": "change"}}
			})), false},
			{"the ordinary Job with a core URL from the ConfigMap", job(syncName, obj{wave: waitname.Wave}, reads(func(o obj) { ctr(o)["env"].([]any)[0] = from("CLEARANCE_URL", "change") })), false},
			{"the ConfigMap", data(nil), true},
			{"the ConfigMap, immutable: false", data(func(o, _, _ obj) { o["immutable"] = false }), true},
			{"the ConfigMap, immutable", data(func(o, _, _ obj) { o["immutable"] = true }), false},
			{"the ConfigMap with binaryData", data(func(o, _, _ obj) { o["binaryData"] = obj{"x": "eA=="} }), false},
			{"the ConfigMap with a third key", data(func(_, _, d obj) { d["x"] = "y" }), false},
			{"the ConfigMap without its tree", data(func(_, _, d obj) { delete(d, "tree") }), false},
			{"the ConfigMap with another key for its tree", data(func(_, _, d obj) { d["root"] = d["tree"]; delete(d, "tree") }), false},
			{"the ConfigMap without data", data(func(o, _, _ obj) { delete(o, "data") }), false},
			{"the ConfigMap with a variable as its change", data(func(_, _, d obj) { d["change"] = "$(CLEARANCE_URL)" }), false},
			{"the ConfigMap with an empty change", data(func(_, _, d obj) { d["change"] = "" }), false},
			{"the ConfigMap with a tree that is no hash", data(func(_, _, d obj) { d["tree"] = "sha256:" + strings.Repeat("c", 57) }), false},
			{"the ConfigMap under another name", data(func(_, md, _ obj) { md["name"] = "app-config" }), false},
			{"the ConfigMap under the hook's name", data(func(_, md, _ obj) { md["name"] = hookName }), false},
			{"the ConfigMap in the Job's wave", data(func(_, md, _ obj) { md["annotations"] = obj{wave: waitname.Wave} }), false},
			{"the ConfigMap without a wave", data(func(_, md, _ obj) { md["annotations"] = obj{} }), false},
			{"the ConfigMap as a hook", data(func(_, md, _ obj) { md["annotations"].(obj)[hook] = "PreSync" }), false},
			{"the ConfigMap as a Helm hook", data(func(_, md, _ obj) { md["annotations"].(obj)["helm.sh/hook"] = "pre-install" }), false},
			{"the ConfigMap without the label", data(func(_, md, _ obj) { delete(md, "labels") }), false},
			{"a Secret of the same form", data(func(o, _, _ obj) { o["kind"] = "Secret" }), false},
		} {
			if got := exempt(c.o); got != c.want {
				t.Errorf("%s: %s: exempt %v, want %v", r.name, c.what, got, c.want)
			}
		}
	}
}
