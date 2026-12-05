package charttest

import (
	"fmt"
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

func openshiftRender(t *testing.T) []obj {
	return render(t, "-f", valuesFile("verify-values.yaml"), "-f", valuesFile("overlay-openshift.yaml"))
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
