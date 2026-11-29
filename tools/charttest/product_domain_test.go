package charttest

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jfillman/clearance/providers/argocd/crd"
)

// The chart's copy of the ClearanceGrant CRD is the provider's file, byte for byte (the chart cannot read outside its
// directory): N-7's product-domain CRD is rendered from it.
func TestTheChartsCRDCopyIsTheProvidersFile(t *testing.T) {
	chart, err := os.ReadFile(agentChartDir + "/files/clearancegrant-crd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(chart, crd.LegacyCRD) {
		t.Fatal("charts/clearance-argocd-agent/files/clearancegrant-crd.yaml differs from providers/argocd/crd/clearancegrant-crd.yaml: copy it again")
	}
}

// N-7: with no product domain nothing of the migration renders (the golden render above holds the rest); with one,
// the CRD under the domain's group (kept on uninstall and never pruned), the agent's and the webhook's flags, the RBAC
// for the domain's grants, and at step 3 only the guarded removal's two rules.
func TestTheProductDomainRenders(t *testing.T) {
	plain := renderAgent(t, "--set", "grantExpiry.enabled=true")
	for _, o := range plain {
		if o["kind"] == "CustomResourceDefinition" || strings.Contains(fmt.Sprint(o), "--product-domain") || strings.Contains(fmt.Sprint(o), "--domain-step") {
			t.Fatalf("no domain rendered a product-domain object: %v", get(o, "metadata", "name"))
		}
	}
	for _, step := range []string{"1", "2", "3"} {
		objs := renderAgent(t, "--set", "productDomain=clearance.example", "--set", "domainMigration.step="+step, "--set", "grantExpiry.enabled=true",
			"--set", "optIn.enabled=true")
		c := find(objs, "CustomResourceDefinition", "clearancegrants.clearance.example")
		if c == nil || get(c, "spec", "group") != "clearance.example" || get(c, "metadata", "annotations", "helm.sh/resource-policy") != "keep" ||
			!strings.Contains(fmt.Sprint(get(c, "metadata", "annotations", "argocd.argoproj.io/sync-options")), "Prune=false") {
			t.Fatalf("step %s: the product-domain CRD: %v", step, c)
		}
		if strings.Contains(fmt.Sprint(c), "clearance.hangar.io") {
			t.Fatalf("step %s: a legacy name in the product-domain CRD", step)
		}
		dep := find(objs, "Deployment", "t-clearance-argocd-agent")
		if dep == nil {
			dep = find(objs, "Deployment", "clearance-argocd-agent")
		}
		args := fmt.Sprint(get(dep, "spec", "template", "spec", "containers", 0, "args"))
		if !strings.Contains(args, "--product-domain=clearance.example") || !strings.Contains(args, "--domain-step="+step) {
			t.Fatalf("step %s: agent args %s", step, args)
		}
		var role obj
		for _, o := range objs {
			if o["kind"] == "ClusterRole" && strings.Contains(fmt.Sprint(get(o, "rules")), "clearancegrants/status") {
				role = o
			}
		}
		rules := fmt.Sprint(get(role, "rules"))
		if !strings.Contains(rules, "clearance.example") {
			t.Fatalf("step %s: no RBAC for the domain's grants: %s", step, rules)
		}
		removal := strings.Contains(rules, "validatingadmissionpolicies") && strings.Contains(rules, "clearancegrants.clearance.hangar.io") &&
			strings.Contains(rules, "delete")
		if removal != (step == "3") {
			t.Fatalf("step %s: the removal's rules rendered %v: %s", step, removal, rules)
		}
		// The opt-in's schema check reads the primary group's CRD: the legacy one at step 1, the domain's from step 2.
		wantCRD := "clearancegrants.clearance.hangar.io"
		if step != "1" {
			wantCRD = "clearancegrants.clearance.example"
		}
		if !strings.Contains(rules, wantCRD) {
			t.Fatalf("step %s: the opt-in's CRD get names %s: %s", step, wantCRD, rules)
		}
	}
	for _, bad := range [][]string{{"productDomain=Clearance.Example"}, {"productDomain=example"}, {"productDomain=clearance.example", "domainMigration.step=4"}} {
		var args []string
		for _, b := range bad {
			args = append(args, "--set", b)
		}
		if _, err := helmAgent(t, args...); err == nil {
			t.Errorf("%v rendered", bad)
		}
	}
}
