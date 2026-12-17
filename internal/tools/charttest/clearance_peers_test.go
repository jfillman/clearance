package charttest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// CF-29: networkPolicy.clearancePeers in the agent, observe-k8s and observe-aws charts. A NetworkPolicy is checked after a
// Service address is translated to a pod address, so an ipBlock with a Service ClusterIP never matches an in-cluster core;
// clearancePeers selects the core and api pods by label instead. Empty (the default), the policies are the ones main rendered.

// peersCharts are the three charts with the value, each rendered over every values file in its ci directory.
var peersCharts = []struct{ name, dir, ns, golden string }{
	{"clearance-argocd-agent", "../../../charts/clearance-argocd-agent", "clearance-system", "testdata/cf29-argocd-agent-policies.golden.yaml"},
	{"clearance-observe-k8s", "../../../charts/clearance-observe-k8s", "clearance-system", "testdata/cf29-observe-k8s-policies.golden.yaml"},
	{"clearance-observe-aws", "../../../charts/clearance-observe-aws", "clearance", "testdata/cf29-observe-aws-policies.golden.yaml"},
}

// policyDocs returns the NetworkPolicy documents of a render, as Helm wrote them, in Helm's order.
func policyDocs(text string) []string {
	var out []string
	for _, d := range strings.Split(text, "\n---\n") {
		if strings.Contains(d, "\nkind: NetworkPolicy\n") {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "---")))
		}
	}
	return out
}

// renderPolicies renders a chart over each of its ci/*-values.yaml files (the overlays on top of minimal-values.yaml)
// and returns the NetworkPolicy documents, each file's under a "# values:" header.
func renderPolicies(t *testing.T, dir, ns string) (string, int) {
	t.Helper()
	bin := helmBin(t)
	files, err := filepath.Glob(filepath.Join(dir, "ci", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("%s: no ci values files (%v): the check is vacuous", dir, err)
	}
	var b strings.Builder
	n := 0
	for _, f := range files {
		args := []string{"template", "t", dir, "--namespace", ns}
		if base := filepath.Base(f); strings.HasPrefix(base, "overlay-") {
			args = append(args, "-f", filepath.Join(dir, "ci", "minimal-values.yaml"))
		}
		args = append(args, "-f", f)
		out, err := runHelm(bin, args...)
		if err != nil {
			t.Fatalf("helm %v: %v\n%s", args, err, out)
		}
		docs := policyDocs(out)
		n += len(docs)
		fmt.Fprintf(&b, "# values: %s\n", filepath.Base(f))
		for _, d := range docs {
			b.WriteString("---\n" + d + "\n")
		}
	}
	return b.String(), n
}

func TestNetworkPoliciesAreByteIdenticalWithoutClearancePeers(t *testing.T) {
	for _, c := range peersCharts {
		t.Run(c.name, func(t *testing.T) {
			got, n := renderPolicies(t, c.dir, c.ns)
			if n == 0 {
				t.Fatal("no NetworkPolicy rendered: the comparison is vacuous")
			}
			if os.Getenv("UPDATE_CF29") != "" {
				if err := os.WriteFile(c.golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(c.golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("the NetworkPolicies with today's values differ from %s (main's render, Helm v3.21.3)", c.golden)
			}
			// An explicitly empty list is the same as unset.
			empty, _ := renderPoliciesWith(t, c.dir, c.ns, "--set-json", "networkPolicy.clearancePeers=[]")
			if empty == "" || empty != firstMinimal(t, c.dir, c.ns) {
				t.Error("clearancePeers=[] renders differently from unset")
			}
		})
	}
}

// renderPoliciesWith renders minimal-values.yaml and args, and returns the NetworkPolicy documents.
func renderPoliciesWith(t *testing.T, dir, ns string, args ...string) (string, error) {
	t.Helper()
	a := append([]string{"template", "t", dir, "--namespace", ns, "-f", filepath.Join(dir, "ci", "minimal-values.yaml")}, args...)
	out, err := runHelm(helmBin(t), a...)
	if err != nil {
		return out, err
	}
	return strings.Join(policyDocs(out), "\n---\n"), nil
}

func firstMinimal(t *testing.T, dir, ns string) string {
	t.Helper()
	s, err := renderPoliciesWith(t, dir, ns)
	if err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return s
}

func TestClearancePeersRenderIntoTheClearanceRule(t *testing.T) {
	peers := `networkPolicy.clearancePeers=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"clearance"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"clearance"}}},{"podSelector":{"matchLabels":{"app.kubernetes.io/component":"api"}}}]`
	for _, c := range peersCharts {
		t.Run(c.name, func(t *testing.T) {
			out, err := runHelm(helmBin(t), "template", "t", c.dir, "--namespace", c.ns,
				"-f", filepath.Join(c.dir, "ci", "minimal-values.yaml"), "--set-json", peers, "--set-json", "networkPolicy.clearancePorts=[8080,8081]")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			objs := decodeAll(t, out)
			found := 0
			for _, r := range egressRules(objs) {
				ports := rulePorts(r.rule)
				if !ports["TCP/8080"] {
					continue
				}
				found++
				to, _ := r.rule["to"].([]any)
				if len(to) != 3 {
					t.Fatalf("the clearance rule has %d peers, want the ipBlock and the two selectors: %v", len(to), to)
				}
				if get(to[0], "ipBlock", "cidr") != "192.168.1.72/32" {
					t.Errorf("the ipBlock entry is not first: %v", to[0])
				}
				want0 := map[string]any{
					"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "clearance"}},
					"podSelector":       map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "clearance"}},
				}
				want1 := map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/component": "api"}}}
				if !reflect.DeepEqual(to[1], want0) || !reflect.DeepEqual(to[2], want1) {
					t.Errorf("the peers rendered as %v and %v", to[1], to[2])
				}
				if len(ports) != 2 || !ports["TCP/8081"] {
					t.Errorf("the clearance rule opens %v, want TCP 8080 and 8081", ports)
				}
			}
			if found != 1 {
				t.Fatalf("%d clearance rules, want 1", found)
			}
		})
	}
}

func TestTheSchemaRefusesAPeerWithNoSelectorOrAnIPBlock(t *testing.T) {
	bad := map[string]string{
		"no selector":                      `[{}]`,
		"an ipBlock":                       `[{"ipBlock":{"cidr":"10.0.0.0/8"}}]`,
		"a selector and an ipBlock":        `[{"podSelector":{},"ipBlock":{"cidr":"10.0.0.0/8"}}]`,
		"a non-object":                     `["10.0.0.0/8"]`,
		"a selector that is not an object": `[{"podSelector":"app=clearance"}]`,
	}
	for _, c := range peersCharts {
		for name, v := range bad {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				out, err := renderPoliciesWith(t, c.dir, c.ns, "--set-json", "networkPolicy.clearancePeers="+v)
				if err == nil {
					t.Fatalf("rendered: %s", out)
				}
				if !strings.Contains(out, "clearancePeers") {
					t.Errorf("refused, but not by the clearancePeers schema: %s", out)
				}
			})
		}
		t.Run(c.name+"/a namespace selector alone renders", func(t *testing.T) {
			if out, err := renderPoliciesWith(t, c.dir, c.ns, "--set-json", `networkPolicy.clearancePeers=[{"namespaceSelector":{}}]`); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}

// runHelm runs helm with args and returns stdout, or stderr when it fails.
func runHelm(bin string, args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, withLegacyDomain(args)...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return errb.String(), err
	}
	return out.String(), nil
}
