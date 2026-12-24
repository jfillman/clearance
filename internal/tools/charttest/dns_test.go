package charttest

import (
	"fmt"
	"os"
	"testing"
)

// OpenShift support: the DNS egress rule opens networkPolicy.dns.ports (default 53) to the DNS pods, and the OpenShift overlay
// sets openshift-dns with 53 and 5353. 5353 must never reach any other namespace.

// egressRules returns every egress rule of every NetworkPolicy in the render, with the policy's name.
func egressRules(objs []obj) []struct {
	policy string
	rule   map[string]any
} {
	var out []struct {
		policy string
		rule   map[string]any
	}
	for _, o := range objs {
		if o["kind"] != "NetworkPolicy" {
			continue
		}
		name, _ := get(o, "metadata", "name").(string)
		rules, _ := get(o, "spec", "egress").([]any)
		for _, r := range rules {
			if m, ok := r.(map[string]any); ok {
				out = append(out, struct {
					policy string
					rule   map[string]any
				}{name, m})
			}
		}
	}
	return out
}

// rulePorts returns the set of "PROTO/port" the rule opens.
func rulePorts(rule map[string]any) map[string]bool {
	set := map[string]bool{}
	ports, _ := rule["ports"].([]any)
	for _, p := range ports {
		m, _ := p.(map[string]any)
		set[fmt.Sprintf("%v/%v", m["protocol"], m["port"])] = true
	}
	return set
}

// peerNamespace is the kubernetes.io/metadata.name a peer selects, "" when it selects no namespace by name.
func peerNamespace(peer any) string {
	s, _ := get(peer, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name").(string)
	return s
}

// withWeb enables the web UI so its NetworkPolicy renders.
var withWeb = []string{"--set", "web.enabled=true", "--set", "web.publicURL=https://c.example.test", "--set", "web.issuer=https://i.example.test", "--set", "web.clientSecret.existingSecret=s"}

func openshiftRender(t *testing.T) []obj {
	return render(t, append([]string{"-f", valuesFile("verify-values.yaml"), "-f", valuesFile("overlay-openshift.yaml")}, withWeb...)...)
}

// webDNSPorts returns the ports of the DNS rule (to peers in namespace ns) of the web policy.
func webDNSPorts(t *testing.T, objs []obj, ns string) map[string]bool {
	t.Helper()
	for _, o := range objs {
		if o["kind"] != "NetworkPolicy" || get(o, "metadata", "labels", "app.kubernetes.io/component") != "web" {
			continue
		}
		for _, r := range egressRules([]obj{o}) {
			if to, _ := r.rule["to"].([]any); len(to) == 1 && peerNamespace(to[0]) == ns {
				return rulePorts(r.rule)
			}
		}
	}
	t.Fatalf("the web policy has no DNS rule to %s", ns)
	return nil
}

func TestWebDNSRule(t *testing.T) {
	got := webDNSPorts(t, openshiftRender(t), "openshift-dns")
	if len(got) != 4 || !got["UDP/53"] || !got["TCP/53"] || !got["UDP/5353"] || !got["TCP/5353"] {
		t.Errorf("web DNS rule on OpenShift opens %v, want UDP and TCP on 53 and 5353", got)
	}
	got = webDNSPorts(t, render(t, append([]string{"-f", valuesFile("verify-values.yaml")}, withWeb...)...), "kube-system")
	if len(got) != 2 || !got["UDP/53"] || !got["TCP/53"] {
		t.Errorf("web DNS rule by default opens %v, want UDP and TCP 53", got)
	}
}

// A release upgraded with --reuse-values has no networkPolicy.dns.ports: the rule must still be 53, never an empty list (all ports).
func TestDNSPortsAbsentKeeps53(t *testing.T) {
	dir := t.TempDir()
	f := dir + "/v.yaml"
	if err := os.WriteFile(f, []byte("networkPolicy:\n  dns:\n    ports: null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-f", valuesFile("verify-values.yaml"), "-f", f}, withWeb...)
	objs := render(t, args...)
	n := 0
	for _, r := range egressRules(objs) {
		if to, _ := r.rule["to"].([]any); len(to) == 1 && peerNamespace(to[0]) == "kube-system" {
			n++
			if got := rulePorts(r.rule); len(got) != 2 || !got["UDP/53"] || !got["TCP/53"] {
				t.Errorf("%s: with ports unset the DNS rule opens %v, want UDP and TCP 53", r.policy, got)
			}
		}
	}
	if n == 0 {
		t.Fatal("no DNS rule rendered")
	}
}

func TestOpenShiftDNSRule(t *testing.T) {
	found := 0
	for _, r := range egressRules(openshiftRender(t)) {
		to, _ := r.rule["to"].([]any)
		if len(to) != 1 || peerNamespace(to[0]) != "openshift-dns" {
			continue
		}
		found++
		got := rulePorts(r.rule)
		want := []string{"UDP/53", "TCP/53", "UDP/5353", "TCP/5353"}
		if len(got) != len(want) {
			t.Errorf("%s: DNS rule opens %v, want exactly %v", r.policy, got, want)
		}
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s: DNS rule lacks %s (has %v)", r.policy, w, got)
			}
		}
	}
	// the core, api, web, grc? (grc is off in this render) and the test pod: at least the core, the api and the web UI.
	if found < 3 {
		t.Fatalf("found %d egress rules to openshift-dns, want one in each of the core, api and web policies at least", found)
	}
}

func TestOpenShiftDNSNever5353ElsewhereAndDefaultIs53(t *testing.T) {
	seen := 0
	for _, r := range egressRules(openshiftRender(t)) {
		if !rulePorts(r.rule)["UDP/5353"] && !rulePorts(r.rule)["TCP/5353"] {
			continue
		}
		seen++
		to, _ := r.rule["to"].([]any)
		for _, peer := range to {
			if ns := peerNamespace(peer); ns != "openshift-dns" {
				t.Errorf("%s: port 5353 is open to %v (namespace %q), only openshift-dns may have it", r.policy, peer, ns)
			}
		}
		if len(to) == 0 {
			t.Errorf("%s: a rule opens 5353 to every peer", r.policy)
		}
	}
	if seen == 0 {
		t.Fatal("no rule opens 5353 at all: the negative check saw nothing")
	}

	// The default: 53 only, to kube-system, and no 5353 anywhere.
	n := 0
	for _, r := range egressRules(render(t, "-f", valuesFile("verify-values.yaml"))) {
		got := rulePorts(r.rule)
		if got["UDP/5353"] || got["TCP/5353"] {
			t.Errorf("%s: the default render opens 5353", r.policy)
		}
		if to, _ := r.rule["to"].([]any); len(to) == 1 && peerNamespace(to[0]) == "kube-system" {
			n++
			if len(got) != 2 || !got["UDP/53"] || !got["TCP/53"] {
				t.Errorf("%s: the default DNS rule opens %v, want UDP/53 and TCP/53", r.policy, got)
			}
		}
	}
	if n == 0 {
		t.Fatal("the default render has no DNS rule to kube-system")
	}
}

// Helm merges maps key by key, so an OpenShift podSelector that only adds the OpenShift label would also keep the default
// k8s-app: kube-dns. The overlay and the docs example null that key; the rendered selector is exactly the OpenShift one.
func TestOpenShiftDNSSelectorHasNoDefaultLabel(t *testing.T) {
	want := map[string]any{"dns.operator.openshift.io/daemonset-dns": "default"}
	for name, files := range map[string][]string{
		"ci overlay":   {valuesFile("overlay-openshift.yaml")},
		"docs example": {"../../../docs/examples/openshift/clearance-values.yaml"},
	} {
		args := []string{"-f", valuesFile("verify-values.yaml")}
		for _, f := range files {
			args = append(args, "-f", f)
		}
		n := 0
		for _, o := range render(t, append(args, withWeb...)...) {
			if o["kind"] != "NetworkPolicy" {
				continue
			}
			rules, _ := get(o, "spec", "egress").([]any)
			for _, r := range rules {
				to, _ := r.(map[string]any)["to"].([]any)
				if len(to) != 1 || peerNamespace(to[0]) != "openshift-dns" {
					continue
				}
				n++
				got, _ := get(to[0], "podSelector", "matchLabels").(map[string]any)
				if len(got) != len(want) || got["dns.operator.openshift.io/daemonset-dns"] != "default" {
					t.Errorf("%s: %v DNS podSelector is %v, want exactly %v", name, get(o, "metadata", "name"), got, want)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: no DNS rule to openshift-dns rendered", name)
		}
	}
}

// CF-37: the example values admit the PreSync wait Job to the core by pod label from any namespace (reachability only; the
// key follows productDomain).
func TestOpenShiftExampleAdmitsTheWaitJob(t *testing.T) {
	args := append([]string{"-f", valuesFile("verify-values.yaml"), "-f", "../../../docs/examples/openshift/clearance-values.yaml"}, withWeb...)
	found := false
	for _, o := range render(t, args...) {
		if o["kind"] != "NetworkPolicy" || get(o, "metadata", "labels", "app.kubernetes.io/component") != "core" {
			continue // only the core's own policy: the same peer on the api's would not let the Job reach the core
		}
		rules, _ := get(o, "spec", "ingress").([]any)
		for _, r := range rules {
			from, _ := r.(map[string]any)["from"].([]any)
			for _, p := range from {
				ns, hasNS := get(p, "namespaceSelector").(map[string]any)
				lbl, _ := get(p, "podSelector", "matchLabels").(map[string]any)
				if hasNS && len(ns) == 0 && len(lbl) == 1 && lbl["clearancehq.dev/injected"] == "wait" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("the example's core policy has no peer for the wait Job (namespaceSelector {} with podSelector clearancehq.dev/injected: wait)")
	}
}
