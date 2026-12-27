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
	env, err := cel.NewEnv(cel.Variable("object", cel.DynType), cel.Variable("variables", cel.DynType), ext.Strings())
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

func TestTheAdmissionPolicyExemptsBothWaitJobs(t *testing.T) {
	const wait = `{"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "NAME", "namespace": "prot", "labels": {"clearance.hangar.io/injected": "wait"}, "annotations": {}},
	 "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 3900, "template": {"metadata": {"labels": {"clearance.hangar.io/injected": "wait"}}, "spec": {
	  "restartPolicy": "Never", "automountServiceAccountToken": false,
	  "securityContext": {"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
	  "volumes": [{"name": "clearance-token", "projected": {"sources": [{"serviceAccountToken": {"audience": "clearance", "expirationSeconds": 3600, "path": "clearance"}}]}}],
	  "containers": [{"name": "wait", "image": "registry.invalid/clearance-wait@sha256:0000000000000000000000000000000000000000000000000000000000000000",
	   "imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "FallbackToLogsOnError", "args": ["--change", "ch-1", "--timeout", "1h0m0s"],
	   "env": [{"name": "CLEARANCE_URL", "value": "http://clearance-core.invalid:8080"}, {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}],
	   "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
	   "volumeMounts": [{"name": "clearance-token", "mountPath": "/var/run/secrets/tokens", "readOnly": true}]}]}}}}`
	const hook, wave = "argocd.argoproj.io/hook", "argocd.argoproj.io/sync-wave"
	hookName, syncName := waitname.For("app", "prod", "example-cluster"), waitname.ForSync("app", "prod", "example-cluster")
	job := func(name string, ann obj, mutate func(o obj)) obj {
		var o obj
		if err := json.Unmarshal([]byte(strings.Replace(wait, "NAME", name, 1)), &o); err != nil {
			t.Fatal(err)
		}
		o["metadata"].(obj)["annotations"] = ann
		if mutate != nil {
			mutate(o)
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
			{"the ordinary Job", job(syncName, obj{wave: waitname.Wave, "argocd.argoproj.io/sync-options": "Force=true,Replace=true"}, nil), true},
			{"the ordinary Job with another image", job(syncName, obj{wave: waitname.Wave}, image), false},
			{"the ordinary Job without a wave", job(syncName, obj{}, nil), false},
			{"the ordinary Job in another wave", job(syncName, obj{wave: "0"}, nil), false},
			{"the ordinary Job as a Helm hook", job(syncName, obj{wave: waitname.Wave, "helm.sh/hook": "pre-install"}, nil), false},
			{"the ordinary Job as another hook", job(syncName, obj{wave: waitname.Wave, hook: "Sync"}, nil), false},
			{"no hook, under the hook's name", job(hookName, obj{wave: waitname.Wave}, nil), false},
			{"no hook, a longer name", job(syncName+"0", obj{wave: waitname.Wave}, nil), false},
			{"no hook, a name that only holds the right one", job("x-"+syncName, obj{wave: waitname.Wave}, nil), false},
			{"the ordinary Job without the label", job(syncName, obj{wave: waitname.Wave}, func(o obj) { delete(o["metadata"].(obj), "labels") }), false},
			{"the ordinary Job with ttlSecondsAfterFinished", job(syncName, obj{wave: waitname.Wave}, func(o obj) { o["spec"].(obj)["ttlSecondsAfterFinished"] = 1 }), false},
		} {
			if got := exempt(c.o); got != c.want {
				t.Errorf("%s: %s: exempt %v, want %v", r.name, c.what, got, c.want)
			}
		}
	}
}
