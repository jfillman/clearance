package charttest

import "testing"

// CF-16: OpenShift's DNS pods listen on 5353 behind the Service's 53, and a NetworkPolicy is checked after that mapping, so
// every chart's DNS egress rule (to every namespace's pods) allows UDP and TCP on both 53 and 5353.

// wantDNSPorts asserts each of the policies in objs has exactly one rule to namespaceSelector {} and that it opens 53 and 5353.
func wantDNSPorts(t *testing.T, chart string, objs []obj, policies int) {
	t.Helper()
	seen := 0
	for _, o := range objs {
		if o["kind"] != "NetworkPolicy" {
			continue
		}
		seen++
		name, _ := get(o, "metadata", "name").(string)
		found := 0
		for _, r := range egressRules([]obj{o}) {
			to, _ := r.rule["to"].([]any)
			if len(to) != 1 {
				continue
			}
			sel, _ := get(to[0], "namespaceSelector").(map[string]any)
			if sel == nil || len(sel) != 0 {
				continue
			}
			found++
			ports := rulePorts(r.rule)
			for _, p := range []string{"UDP/53", "TCP/53", "UDP/5353", "TCP/5353"} {
				if !ports[p] {
					t.Errorf("%s: policy %s: the DNS rule lacks %s (has %v)", chart, name, p, ports)
				}
			}
			if len(ports) != 4 {
				t.Errorf("%s: policy %s: the DNS rule opens %v, want exactly 53 and 5353 over UDP and TCP", chart, name, ports)
			}
		}
		if found != 1 {
			t.Errorf("%s: policy %s has %d DNS rules, want 1", chart, name, found)
		}
	}
	if seen != policies {
		t.Errorf("%s: %d NetworkPolicies rendered, want %d", chart, seen, policies)
	}
}

func TestEveryChartsDNSEgressAllows5353(t *testing.T) {
	t.Run("clearance-argocd-agent", func(t *testing.T) {
		// The agent's policy and the grant-expiry webhook's.
		wantDNSPorts(t, "clearance-argocd-agent", renderAgent(t, "-f", "../../../charts/clearance-argocd-agent/ci/grant-expiry-values.yaml"), 2)
	})
	t.Run("clearance-observe-k8s", func(t *testing.T) {
		wantDNSPorts(t, "clearance-observe-k8s", renderObserve(t, "--set", "networkPolicy.enabled=true",
			"--set", "networkPolicy.controlPlaneCIDRs={10.0.0.0/24}", "--set", "networkPolicy.apiServerCIDRs={10.0.0.1/32}",
			"--set", "networkPolicy.clearanceCIDRs={192.0.2.10/32}"), 1)
	})
	t.Run("clearance-observe-aws", func(t *testing.T) {
		text, err := observeHelm(t, "-f", "../../../charts/clearance-observe-aws/ci/minimal-values.yaml", "--set", "networkPolicy.enabled=true")
		if err != nil {
			t.Fatal(text)
		}
		var objs []obj
		for _, o := range decodeDocs(t, text) {
			objs = append(objs, o)
		}
		wantDNSPorts(t, "clearance-observe-aws", objs, 1)
	})
}
