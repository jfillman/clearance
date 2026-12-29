package charttest

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// openRules returns, for each rule of the NetworkPolicies in text, a line when its to, from or ports is there and empty:
// such a rule matches every address or port. It also returns how many rules it read.
func openRules(t *testing.T, text string) (open []string, rules int) {
	t.Helper()
	for _, o := range decodeAll(t, text) {
		if o["kind"] != "NetworkPolicy" {
			continue
		}
		name, _ := get(o, "metadata", "name").(string)
		for direction, key := range map[string]string{"ingress": "from", "egress": "to"} {
			list, _ := get(o, "spec", direction).([]any)
			for _, r := range list {
				rules++
				rule, _ := r.(map[string]any)
				for _, k := range []string{key, "ports"} {
					if v, there := rule[k]; there {
						if l, _ := v.([]any); len(l) == 0 {
							open = append(open, name+": an "+direction+" rule with an empty "+k)
						}
					}
				}
			}
		}
	}
	return open, rules
}

// #794: no chart renders a NetworkPolicy rule whose peers or ports are there and empty, with any of its ci values.
func TestNoPolicyRuleHasAnEmptyList(t *testing.T) {
	charts, err := filepath.Glob("../../../charts/*/Chart.yaml")
	if err != nil || len(charts) < 5 {
		t.Fatalf("%d charts (%v)", len(charts), err)
	}
	for _, c := range charts {
		dir := filepath.Dir(c)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			files, _ := filepath.Glob(filepath.Join(dir, "ci", "*-values.yaml"))
			total := 0
			for _, f := range files {
				args := []string{"template", "t", dir, "--namespace", "clearance-system", "-f", f}
				if filepath.Base(dir) == "clearance-witness" { // its ci values leave the policy off
					args = append(args, "--set", "networkPolicy.enabled=true", "--set", "networkPolicy.from[0].podSelector.matchLabels.app=core")
				}
				out, err := runHelm(helmBin(t), args...)
				if err != nil {
					t.Fatalf("%s: %s", f, out)
				}
				open, rules := openRules(t, out)
				total += rules
				for _, o := range open {
					t.Errorf("%s: %s", filepath.Base(f), o)
				}
			}
			if total == 0 {
				t.Error("no NetworkPolicy rule rendered: the check is vacuous")
			}
		})
	}
	// The check itself finds one.
	if open, _ := openRules(t, "kind: NetworkPolicy\nmetadata: {name: x}\nspec:\n  egress:\n    - to:\n      ports: [{port: 443}]\n"); len(open) != 1 {
		t.Errorf("an empty to is not found: %v", open)
	}
}

func TestAnEmptyAddressListIsRefused(t *testing.T) {
	both := []string{"clearanceCIDRs", "clearancePorts"}
	for _, c := range peersCharts {
		lists := both
		switch c.name {
		case "clearance-argocd-agent":
			lists = append([]string{"apiServerCIDRs"}, both...)
		case "clearance-observe-k8s":
			lists = append([]string{"controlPlaneCIDRs", "apiServerCIDRs"}, both...)
		}
		t.Run(c.name, func(t *testing.T) {
			for _, l := range lists {
				for _, empty := range []string{"[]", "null"} {
					out, err := renderPoliciesWith(t, c.dir, c.ns, "--set-json", "networkPolicy."+l+"="+empty)
					if err == nil || !strings.Contains(out, "networkPolicy."+l) || !strings.Contains(out, " every ") {
						t.Errorf("%s=%s: want a refusal that names it and says what an empty list allows: %v\n%s", l, empty, err, out)
					}
				}
				if l == "clearancePorts" {
					continue
				}
				// Set, the rule has exactly the addresses given.
				out, err := renderPoliciesWith(t, c.dir, c.ns, "--set-json", "networkPolicy."+l+`=["198.51.100.1/32","198.51.100.2/32"]`)
				if err != nil {
					t.Fatal(out)
				}
				if n := strings.Count(out, "cidr: 198.51.100.1/32"); n != 1 || n != strings.Count(out, "cidr: 198.51.100.2/32") {
					t.Errorf("%s: want each address given once:\n%s", l, out)
				}
			}
			out, err := renderPoliciesWith(t, c.dir, c.ns, "--set-json", "networkPolicy.clearanceCIDRs=[]",
				"--set-json", `networkPolicy.clearancePeers=[{"podSelector":{"matchLabels":{"app":"core"}}}]`)
			if err != nil {
				t.Fatalf("clearancePeers alone is refused: %s", out)
			}
			found := false
			for _, o := range decodeAll(t, out) {
				rules, _ := get(o, "spec", "egress").([]any)
				want := []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "core"}}}}
				if len(rules) > 0 && reflect.DeepEqual(any(get(rules[len(rules)-1], "to")), any(want)) {
					found = true
				}
			}
			if !found {
				t.Errorf("clearancePeers alone is not the whole of the core's rule:\n%s", out)
			}
			// With the policy off, an empty list is what the default is.
			if out, err := renderPoliciesWith(t, c.dir, c.ns, "--set", "networkPolicy.enabled=false", "--set-json", "networkPolicy.clearanceCIDRs=[]"); err != nil || out != "" {
				t.Errorf("policy off: %v\n%s", err, out)
			}
		})
	}
}
