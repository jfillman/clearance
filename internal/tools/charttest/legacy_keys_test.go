package charttest

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// SEP-18 (D-1): the gate's remaining keys follow domainMigration.step on the charts. Per step:
//   - the grant-expiry webhook has one entry per key of the namespace label; the primary key's entry keeps its name (the
//     legacy name through step 2, grant-expiry.<domain> at step 3), the other selects only what the first does not;
//   - the pod's gate-rule checksum annotation is written under the legacy prefix at 1, both at 2, the domain's at 3;
//   - at step 3 the admission policy is bound once per key (fail closed);
//   - observe-k8s takes its own step, required with a new domain, and passes it to the collector.

func TestTheWebhookHasOneEntryPerKey(t *testing.T) {
	type entry struct{ name, sel string }
	const old, nu = "clearance.hangar.io", "clearance.example"
	only := func(on, off string) string {
		if off == "" {
			return "map[matchLabels:map[" + on + "/protected:true]]"
		}
		return "map[matchExpressions:[map[key:" + off + "/protected operator:NotIn values:[true]]] matchLabels:map[" + on + "/protected:true]]"
	}
	for step, want := range map[string][]entry{
		"":  {{old, only(old, "")}},
		"1": {{old, only(old, "")}, {"grant-expiry." + nu, only(nu, old)}},
		"2": {{old, only(old, "")}, {"grant-expiry." + nu, only(nu, old)}},
		"3": {{"grant-expiry." + nu, only(nu, "")}, {old, only(old, nu)}},
	} {
		args := []string{"--set", "grantExpiry.enabled=true"}
		if step != "" {
			args = append(args, "--set", "productDomain="+nu, "--set", "domainMigration.step="+step)
		}
		var vwc obj
		for _, o := range renderAgent(t, args...) {
			if o["kind"] == "ValidatingWebhookConfiguration" {
				vwc = o
			}
		}
		hooks, _ := get(vwc, "webhooks").([]any)
		var got []entry
		for _, h := range hooks {
			got = append(got, entry{fmt.Sprint(get(h, "name")), fmt.Sprint(get(h, "namespaceSelector"))})
			if strings.Count(fmt.Sprint(get(h, "name")), ".") < 2 {
				t.Errorf("step %q: webhook name %v has fewer than three segments", step, get(h, "name"))
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("step %q: entries %v, want %v", step, got, want)
		}
		// Both entries are the same webhook but for the name and the selector.
		if len(hooks) == 2 {
			a, b := deepCopy(hooks[0]).(obj), deepCopy(hooks[1]).(obj)
			for _, h := range []obj{a, b} {
				delete(h, "name")
				delete(h, "namespaceSelector")
			}
			if !reflect.DeepEqual(a, b) {
				t.Errorf("step %q: the two entries differ beyond the name and selector", step)
			}
		}
	}
}

func TestTheChecksumAnnotationFollowsTheStep(t *testing.T) {
	gate := []string{"-f", agentChartDir + "/ci/gaterule-values.yaml"}
	for step, want := range map[string][]string{"": {"clearance.hangar.io"}, "1": {"clearance.hangar.io"},
		"2": {"clearance.example", "clearance.hangar.io"}, "3": {"clearance.example"}} {
		args := gate
		if step != "" {
			args = append(append([]string{}, gate...), "--set", "productDomain=clearance.example", "--set", "domainMigration.step="+step)
		}
		ann, _ := get(find(renderAgent(t, args...), "Deployment", "clearance-argocd-agent"), "spec", "template", "metadata", "annotations").(obj)
		var keys []string
		for k, v := range ann {
			if strings.HasSuffix(k, "/gate-rule-checksum") {
				keys = append(keys, strings.TrimSuffix(k, "/gate-rule-checksum"))
				if len(fmt.Sprint(v)) != 64 {
					t.Errorf("step %q: %s = %v", step, k, v)
				}
			}
		}
		if len(keys) != len(want) {
			t.Errorf("step %q: checksum prefixes %v, want %v", step, keys, want)
		}
		for _, w := range want {
			if ann[w+"/gate-rule-checksum"] == nil {
				t.Errorf("step %q: no %s checksum: %v", step, w, keys)
			}
		}
	}
}

func TestStepThreeBindsTheGateOncePerKey(t *testing.T) {
	docs := decodeDocs(t, admissionRender(t, "--set", "productDomain=clearance.example", "--set", "domainMigration.step=3"))
	p := docs["ValidatingAdmissionPolicy/<nil>/clearance-protected-writes.clearance.example"]
	if p == nil || get(p, "spec", "matchConstraints", "namespaceSelector") != nil {
		t.Fatalf("the policy keeps a selector of its own: %v", get(p, "spec", "matchConstraints"))
	}
	first := docs["ValidatingAdmissionPolicyBinding/<nil>/clearance-protected-writes.clearance.example"]
	second := docs["ValidatingAdmissionPolicyBinding/<nil>/clearance-protected-writes-legacy-label.clearance.example"]
	if fmt.Sprint(get(first, "spec", "matchResources", "namespaceSelector")) != "map[matchLabels:map[clearance.example/protected:true]]" ||
		fmt.Sprint(get(second, "spec", "matchResources", "namespaceSelector")) != "map[matchExpressions:[map[key:clearance.example/protected operator:NotIn values:[true]]] matchLabels:map[clearance.hangar.io/protected:true]]" {
		t.Fatalf("the bindings: %v / %v", get(first, "spec", "matchResources"), get(second, "spec", "matchResources"))
	}
	for _, f := range []string{"policyName", "validationActions", "paramRef"} {
		if !reflect.DeepEqual(get(first, "spec", f), get(second, "spec", f)) {
			t.Errorf("the two bindings differ in %s", f)
		}
	}
	// The wait Job's exemption takes its label under either prefix.
	wp := fmt.Sprint(get(p, "spec", "variables"))
	if !strings.Contains(wp, "'clearance.example/injected' in object.metadata.labels") || !strings.Contains(wp, "'clearance.hangar.io/injected' in object.metadata.labels") {
		t.Errorf("the wait Job's label: %s", wp)
	}
	// With the legacy domain the policy is as before: its own selector, one binding.
	legacy := decodeDocs(t, admissionRender(t))
	if fmt.Sprint(get(legacy["ValidatingAdmissionPolicy/<nil>/clearance-protected-writes"], "spec", "matchConstraints", "namespaceSelector")) != "map[matchLabels:map[clearance.hangar.io/protected:true]]" ||
		legacy["ValidatingAdmissionPolicyBinding/<nil>/clearance-protected-writes-legacy-label"] != nil {
		t.Error("the legacy render changed")
	}
}

func TestObserveK8sTakesItsOwnStep(t *testing.T) {
	envOf := func(args ...string) map[string]string {
		out, err := helmObserve(t, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return env(container(t, find(decodeAll(t, out), "Deployment", "clearance-observe-k8s")))
	}
	for _, step := range []string{"1", "2", "3"} {
		e := envOf("--set", "productDomain=clearancehq.dev", "--set", "domainMigration.step="+step)
		if e["CLEARANCE_DOMAIN_STEP"] != step || e["CLEARANCE_PRODUCT_DOMAIN"] != "clearancehq.dev" {
			t.Errorf("step %s: env %v", step, e)
		}
	}
	// No default step with a new domain: the render refuses, saying which to write.
	if out, err := helmObserve(t, "--set", "productDomain=clearancehq.dev", "--set", "domainMigration.step="); err == nil ||
		!strings.Contains(out, "domainMigration: {step: 3}") {
		t.Errorf("an empty step rendered: %v\n%s", err, out)
	}
	if _, err := helmObserve(t, "--set", "productDomain=clearancehq.dev", "--set", "domainMigration.step=4"); err == nil {
		t.Error("step 4 rendered")
	}
	// The legacy domain, and a custom grantAPI's group, take no step: nothing is added.
	for _, args := range [][]string{{"--set", "productDomain=clearance.hangar.io", "--set", "domainMigration.step="},
		{"--set", "productDomain=grants.example", "--set", "grantAPI=grants.example/v1", "--set", "domainMigration.step="}} {
		if e := envOf(args...); e["CLEARANCE_DOMAIN_STEP"] != "" {
			t.Errorf("%v: env %v", args, e)
		}
	}
}
