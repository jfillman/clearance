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

// dropDomainSetting removes the setting itself from a render: the --product-domain flag and the CLEARANCE_PRODUCT_DOMAIN
// variable. It returns how many it removed.
func dropDomainSetting(v any) (any, int) {
	n := 0
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			nv, c := dropDomainSetting(val)
			x[k], n = nv, n+c
		}
		return x, n
	case []any:
		out := make([]any, 0, len(x))
		for _, val := range x {
			if s, ok := val.(string); ok && strings.HasPrefix(s, "--product-domain=") {
				n++
				continue
			}
			if get(val, "name") == "CLEARANCE_PRODUCT_DOMAIN" {
				n++
				continue
			}
			nv, c := dropDomainSetting(val)
			out, n = append(out, nv), n+c
		}
		return out, n
	}
	return v, 0
}

// The legacy domain set by name renders what an unset domain does, for every chart and every file in its ci/, apart from
// the setting itself, which the programs get so that they do not warn. Files that set another domain are left out, and a
// chart with no productDomain must hold no trace of one.
func TestTheLegacyDomainByNameRendersAsUnset(t *testing.T) {
	const legacy = "clearance.hangar.io"
	for _, c := range allCharts {
		files, err := filepath.Glob(filepath.Join("../../../charts", c.name, "ci", "*.yaml"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no ci values files", c.name)
		}
		values, err := os.ReadFile(filepath.Join("../../../charts", c.name, "values.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(values), "\nproductDomain:") {
			if c.name != "clearance-observe-aws" && c.name != "clearance-witness" {
				t.Errorf("%s has no productDomain", c.name)
			}
			out, err := exec.Command("grep", "-rlE", "productDomain|product-domain|PRODUCT_DOMAIN", filepath.Join("../../../charts", c.name)).Output()
			if len(out) > 0 {
				t.Errorf("%s has no productDomain value and names one (%v):\n%s", c.name, err, out)
			}
			continue
		}
		compared := 0
		for _, f := range files {
			name := c.name + " " + filepath.Base(f)
			args := []string{"-f", f}
			switch base := filepath.Base(f); {
			case base == "overlay-openshift.yaml": // layered as CI layers them
				args = []string{"-f", filepath.Join(filepath.Dir(f), "verify-values.yaml"), "-f", f}
			case strings.HasPrefix(base, "overlay-"):
				args = []string{"-f", filepath.Join(filepath.Dir(f), "minimal-values.yaml"), "-f", f}
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains("\n"+string(b), "\nproductDomain:") {
				if !strings.Contains(string(b), "\nproductDomain: clearance.example\n") {
					t.Errorf("%s sets a domain this test does not know", name)
				}
				continue
			}
			unset, err := helmChart(t, c.name, c.namespace, args...)
			if err != nil {
				t.Errorf("%s: %v\n%s", name, err, unset)
				continue
			}
			named, err := helmChart(t, c.name, c.namespace, append(args, "--set", "productDomain="+legacy)...)
			if err != nil {
				t.Errorf("%s with the legacy domain by name: %v\n%s", name, err, named)
				continue
			}
			want, got := decodeAll(t, unset), decodeAll(t, named)
			settings := 0
			for i := range want {
				if _, n := dropDomainSetting(want[i]); n != 0 {
					t.Errorf("%s: an unset domain renders the setting", name)
				}
			}
			for i := range got {
				_, n := dropDomainSetting(got[i])
				settings += n
			}
			if settings == 0 {
				t.Errorf("%s: the legacy domain by name does not reach the program, which would warn that none is set", name)
			}
			if len(want) == 0 || !reflect.DeepEqual(want, got) {
				t.Errorf("%s: the legacy domain by name does not render as an unset one", name)
			}
			compared++
		}
		if compared == 0 {
			t.Errorf("%s: nothing was compared", c.name)
		}
	}
}

// The same at every migration step, with the admission policy on, and when grantAPI names another group: the legacy
// domain is never a migration.
func TestTheLegacyDomainByNameIsNoMigration(t *testing.T) {
	for _, extra := range [][]string{{"--set", "domainMigration.step=1"}, {"--set", "domainMigration.step=2"}, {"--set", "domainMigration.step=3"},
		{"--set", "grantAPI=grants.example/v1"}} {
		args := append([]string{"-f", agentChartDir + "/ci/admission-values.yaml", "--set", "grantExpiry.enabled=true"}, extra...)
		want, got := renderAgent(t, args...), renderAgent(t, append(args, "--set", "productDomain=clearance.hangar.io")...)
		for i := range got {
			dropDomainSetting(got[i])
		}
		if len(want) == 0 || !reflect.DeepEqual(want, got) {
			t.Errorf("%v: the legacy domain by name does not render as an unset one", extra)
		}
	}
}

// The install notes of each chart that reads the product domain warn when none is set and say what to set, and are silent
// when one is. helm template does not print NOTES, so a copy of the chart renders them into a ConfigMap.
func TestNotesWarnWhenNoProductDomainIsSet(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	for chart, want := range map[string][]string{
		"clearance":              {"set productDomain to the legacy domain", "docs/upgrade.md"},
		"clearance-argocd-agent": {"\n  productDomain: clearance.hangar.io\n", "\n  CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io\n", "docs/upgrade.md"},
		"clearance-observe-k8s":  {"\n  productDomain: clearance.hangar.io\n", "docs/upgrade.md"},
	} {
		dir := filepath.Join(t.TempDir(), chart)
		if out, err := exec.Command("cp", "-R", filepath.Join("../../../charts", chart), dir).CombinedOutput(); err != nil {
			t.Fatalf("cp: %v\n%s", err, out)
		}
		notes := filepath.Join(dir, "templates", "NOTES.txt")
		body, err := os.ReadFile(notes)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(notes); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{
			"_probe.tpl":    "{{ define \"probe.notes\" }}" + string(body) + "{{ end }}",
			"zz-probe.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: probe}\ndata:\n  notes: {{ include \"probe.notes\" . | quote }}\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, "templates", name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for domain, warns := range map[string]bool{"": true, "clearance.hangar.io": false, "clearance.example": false} {
			out, err := exec.Command(bin, "template", "t", dir, "--namespace", "clearance-system", "--show-only", "templates/zz-probe.yaml",
				"-f", filepath.Join(dir, "ci", "minimal-values.yaml"), "--set", "productDomain="+domain).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", chart, err, out)
			}
			text, _ := get(decodeAll(t, string(out))[0], "data", "notes").(string)
			if got := strings.Count(text, "WARNING: productDomain is not set. Its default becomes clearancehq.dev"); got != map[bool]int{true: 1}[warns] {
				t.Errorf("%s with domain %q: %d warning(s)\n%s", chart, domain, got, text)
			}
			for _, w := range want {
				if warns && !strings.Contains(text, w) {
					t.Errorf("%s: the notes lack %q:\n%s", chart, w, text)
				}
			}
		}
	}
}
