package charttest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/product"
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

// N-7: with the legacy domain nothing of the migration renders (the golden render above holds the rest); with another,
// the CRD under the domain's group (kept on uninstall and never pruned), the agent's and the webhook's flags, the RBAC
// for the domain's grants, and at step 3 only the guarded removal's two rules.
func TestTheProductDomainRenders(t *testing.T) {
	plain := renderAgent(t, "--set", "grantExpiry.enabled=true")
	for _, o := range plain {
		s := strings.ReplaceAll(fmt.Sprint(o), "--product-domain=clearance.hangar.io", "")
		if o["kind"] == "CustomResourceDefinition" || strings.Contains(s, "--product-domain") || strings.Contains(s, "--domain-step") {
			t.Fatalf("the legacy domain rendered a product-domain object: %v", get(o, "metadata", "name"))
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
	for _, bad := range [][]string{{"productDomain=Clearance.Example"}, {"productDomain=example"}, {"productDomain=clearance.example", "domainMigration.step=4"},
		{"productDomain=clearance.example"}, {"productDomain=clearance.example", "domainMigration.step=0"}, {"grantAPI=no-version"}} {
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

// domainCases are the values files of the three charts that read the product domain, each with the -f arguments CI renders
// it with (an overlay over its base file). Files that set a domain other than the new install's are left out of the
// comparisons with the previous release (domain-values.yaml and full-values.yaml set clearance.example).
type domainCase struct {
	chart, ns, name string
	args            []string
	custom          bool
}

func domainCases(t *testing.T) []domainCase {
	t.Helper()
	var out []domainCase
	for _, c := range allCharts {
		if !domainCharts[c.name] {
			continue
		}
		files, err := filepath.Glob(filepath.Join("../../../charts", c.name, "ci", "*.yaml"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no ci values files", c.name)
		}
		for _, f := range files {
			args := []string{"-f", f}
			switch base := filepath.Base(f); {
			case base == "overlay-openshift.yaml": // layered as CI layers them
				args = []string{"-f", filepath.Join(filepath.Dir(f), "verify-values.yaml"), "-f", f}
			case strings.HasPrefix(base, "overlay-"):
				args = []string{"-f", filepath.Join(filepath.Dir(f), "minimal-values.yaml"), "-f", f}
			}
			out = append(out, domainCase{chart: c.name, ns: c.namespace, name: c.name + "/" + filepath.Base(f), args: args,
				custom: c.name != "clearance"})
		}
	}
	return out
}

// SEP-5: each of the three charts refuses to render, every ci/ file of it, when productDomain is empty, and the error holds
// both lines: the new install's and the existing install's. The agent chart's new-install line names the step too. A
// grantAPI in the legacy group is no group of the install's own, and does not help.
func TestTheChartsRefuseAnUnnamedDomain(t *testing.T) {
	n := 0
	for _, c := range domainCases(t) {
		for _, extra := range [][]string{{"--set", "productDomain="}, {"--set", "productDomain=", "--set", "grantAPI=clearance.hangar.io/v1"}} {
			if !c.custom && len(extra) > 2 {
				continue
			}
			out, err := helmChart(t, c.chart, c.ns, append(c.args[:len(c.args):len(c.args)], extra...)...)
			if err == nil {
				t.Errorf("%s %v rendered", c.name, extra)
				continue
			}
			legacy := "an existing install:  productDomain: " + product.LegacyDomain
			want := []string{"productDomain is not set", "a new install:        productDomain: clearancehq.dev", legacy, "docs/upgrade.md"}
			if c.chart == "clearance-argocd-agent" {
				want = append(want, "domainMigration: {step: 3}")
			}
			for _, w := range want {
				if !strings.Contains(out, w) {
					t.Errorf("%s %v: the error lacks %q:\n%s", c.name, extra, w, out)
				}
			}
			n++
		}
	}
	if n < 25 {
		t.Errorf("only %d refusals checked", n)
	}
}

// SEP-5: a new domain alone does not render the agent chart: domainMigration.step has no default, and the error says which
// to write. The legacy domain, and the group of a custom grantAPI as the domain, need no step.
func TestTheAgentChartRefusesANewDomainWithoutAStep(t *testing.T) {
	for _, d := range []string{"clearancehq.dev", "clearance.example"} {
		for _, step := range []string{"domainMigration.step=", "domainMigration.step=null"} {
			out, err := helmAgent(t, "--set", "productDomain="+d, "--set", step)
			if err == nil {
				t.Errorf("%s with %s rendered", d, step)
				continue
			}
			for _, w := range []string{"domainMigration.step is not set", "domainMigration: {step: 3}", "domainMigration: {step: 1}", d} {
				if !strings.Contains(out, w) {
					t.Errorf("%s %s: the error lacks %q:\n%s", d, step, w, out)
				}
			}
		}
	}
	for _, args := range [][]string{{"--set", "productDomain=clearance.hangar.io"}, {"--set", "productDomain=grants.example", "--set", "grantAPI=grants.example/v1"},
		{"--set", "productDomain=", "--set", "grantAPI=grants.example/v1"}} {
		if out, err := helmAgent(t, append(args, "--set", "domainMigration.step=")...); err != nil {
			t.Errorf("%v with no step: %v\n%s", args, err, out)
		}
	}
}

// SEP-5: a new install, as the ci files and the install guides write it, gets only the new names: the agent chart renders
// clearancegrants.clearancehq.dev and the policies named for it, and nothing that installs or names a legacy CRD beyond the
// legacy group's RBAC (step 3 retires it, guarded); the core and the collector take the domain.
func TestANewInstallTakesTheNewNames(t *testing.T) {
	objs := decodeAll(t, mustRender(t, "clearance-argocd-agent", "clearance-system", "-f", agentChartDir+"/ci/minimal-values.yaml",
		"-f", agentChartDir+"/ci/admission-values.yaml", "--set", "productDomain=clearancehq.dev", "--set", "grantExpiry.enabled=true"))
	var crds, policies []string
	for _, o := range objs {
		switch o["kind"] {
		case "CustomResourceDefinition":
			crds = append(crds, fmt.Sprint(get(o, "metadata", "name")))
		case "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding":
			policies = append(policies, fmt.Sprint(get(o, "metadata", "name")))
		}
	}
	if !reflect.DeepEqual(crds, []string{"clearancegrants.clearancehq.dev"}) {
		t.Errorf("CRDs %v, want only clearancegrants.clearancehq.dev", crds)
	}
	if len(policies) != 10 { // SEP-18: the protected-writes and protected-namespace policies have a second binding, for the legacy label
		t.Errorf("policies %v", policies)
	}
	for _, p := range policies {
		if !strings.HasSuffix(p, ".clearancehq.dev") {
			t.Errorf("policy %s is not named for the domain", p)
		}
	}
	for _, name := range []string{"clearance-argocd-agent", "clearance-grant-expiry"} {
		d := find(objs, "Deployment", name)
		args := fmt.Sprint(get(d, "spec", "template", "spec", "containers", 0, "args"))
		if !strings.Contains(args, "--product-domain=clearancehq.dev") || !strings.Contains(args, "--domain-step=3") {
			t.Errorf("%s args: %s", name, args)
		}
	}
	core := find(decodeAll(t, mustRender(t, "clearance", "clearance", "-f", chartDir+"/ci/minimal-values.yaml", "--set", "productDomain=clearancehq.dev")),
		"Deployment", "t-clearance-core")
	if !strings.Contains(fmt.Sprint(get(core, "spec", "template", "spec", "containers", 0, "env")), "map[name:CLEARANCE_PRODUCT_DOMAIN value:clearancehq.dev]") {
		t.Errorf("core env: %v", get(core, "spec", "template", "spec", "containers", 0, "env"))
	}
	obs := decodeAll(t, mustRender(t, "clearance-observe-k8s", "clearance-system", "-f", observeChartDir+"/ci/minimal-values.yaml", "--set", "productDomain=clearancehq.dev"))
	dep := find(obs, "Deployment", "clearance-observe-k8s")
	if s := fmt.Sprint(get(dep, "spec", "template", "spec", "containers", 0)); !strings.Contains(s, "--grant-api=clearancehq.dev/v1") ||
		!strings.Contains(s, "map[name:CLEARANCE_PRODUCT_DOMAIN value:clearancehq.dev]") {
		t.Errorf("observe-k8s container: %s", s)
	}
	rules, _ := get(find(obs, "ConfigMap", "clearance-observe-k8s-rules"), "data", "observe-rules.yaml").(string)
	if !strings.Contains(rules, "grant: clearancehq.dev/grant") || !strings.Contains(rules, "rendered: clearancehq.dev/rendered") {
		t.Errorf("observe-k8s rules:\n%s", rules)
	}
}

func mustRender(t *testing.T, chart, ns string, args ...string) string {
	t.Helper()
	out, err := helmChart(t, chart, ns, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", chart, args, err, out)
	}
	return out
}

// previousRenders is the previous release's renders, as hashes of the decoded documents (canonicalJSON): the comparison
// below holds the chart to them without a copy of the previous charts in the repository.
const previousRenders = "testdata/previous-release-renders.json"

// canonical is the hash of a render's decoded documents, apart from the product-domain setting itself. The documents are
// sorted first: helm 3 and helm 4 order a render's documents differently, and the hash must not depend on the helm.
func canonical(t *testing.T, render string) string {
	t.Helper()
	var each []string
	for _, d := range decodeAll(t, render) {
		if d = withoutLaterChanges(d); d == nil {
			continue
		}
		v, _ := dropDomainSetting(d)
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		each = append(each, string(b))
	}
	sort.Strings(each)
	sum := sha256.Sum256([]byte(strings.Join(each, "\n")))
	return hex.EncodeToString(sum[:])
}

// withoutLaterChanges takes out of a rendered document what other changes added to the charts after the previous release,
// so the comparison below holds only this change to it. Each entry names the change; the list is emptied when the
// recorded release moves on. SC-7: the collector's --detail-namespaces flag. trusted keys: the
// wait Job's trusted-key arguments in the admission rule, and its second form (the Job that is no hook, with its ConfigMap).
// #682: Argo CD's keep annotation on the volume claims.
// clearance-protected-namespace: the policy and its bindings (nil: a document that the previous release did not have), and the
// webhook's rule for a Namespace.
// #838: the condition that lets a dry run through (TestADryRunIsLetThroughWhereArgoCDWrites holds it).
func withoutLaterChanges(d obj) obj {
	if name, _ := get(d, "metadata", "name").(string); strings.HasPrefix(name, "clearance-protected-namespace") {
		return nil
	}
	if d["kind"] == "ValidatingWebhookConfiguration" {
		d = deepCopy(d).(obj)
		hooks, _ := d["webhooks"].([]any)
		for _, h := range hooks {
			w, _ := h.(obj)
			if rules, _ := w["rules"].([]any); len(rules) == 2 && fmt.Sprint(get(rules[1], "resources")) == "[namespaces]" {
				w["rules"] = rules[:1]
			}
		}
		dropDryRunCondition(d)
		return d
	}
	if d["kind"] == "PersistentVolumeClaim" {
		d = deepCopy(d).(obj)
		if a, _ := get(d, "metadata", "annotations").(obj); a["argocd.argoproj.io/sync-options"] == "Prune=false,Delete=false" {
			delete(a, "argocd.argoproj.io/sync-options")
		}
		return d
	}
	if d["kind"] == "ValidatingAdmissionPolicy" {
		d = deepCopy(d).(obj)
		withoutTheOrdinaryJob(d)
		vars, _ := get(d, "spec", "variables").([]any)
		for _, v := range vars {
			if o, _ := v.(obj); o != nil && o["name"] == "exempt" {
				e, _ := o["expression"].(string)
				o["expression"] = withoutTrustArgs(e)
			}
		}
		dropDryRunCondition(d)
		return d
	}
	if d["kind"] != "Deployment" || get(d, "metadata", "name") != "clearance-observe-k8s" {
		return d
	}
	d = deepCopy(d).(obj)
	ctr, _ := get(d, "spec", "template", "spec", "containers", 0).(obj)
	args, _ := ctr["args"].([]any)
	var rest []any
	for _, a := range args {
		if s, _ := a.(string); !strings.HasPrefix(s, "--detail-namespaces=") {
			rest = append(rest, a)
		}
	}
	ctr["args"] = rest
	return d
}

// SEP-5 Done-when: with the legacy domain named, and with a custom grantAPI alone, each chart renders the objects the
// previous release rendered (0.74.0, with no domain set), apart from the setting itself; NOTES are not compared (helm template
// does not print them). Every ci/ file of the three charts is checked, except the two that set another domain.
//
// The previous renders are kept as hashes in testdata/previous-release-renders.json. To compare against the previous charts
// themselves (and see which object differs), extract them and point the test at them:
//
//	git archive v0.74.0 charts | tar -x -C /tmp/prev
//	CLEARANCE_PREVIOUS_CHARTS=/tmp/prev/charts go test ./internal/tools/charttest -run TestTheLegacyDomainAndACustomGrantAPIRenderThePreviousRelease
//
// CHARTTEST_UPDATE=1 with it rewrites the hashes from the previous charts' renders.
func TestTheLegacyDomainAndACustomGrantAPIRenderThePreviousRelease(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	var stored struct {
		Release string            `json:"release"`
		Renders map[string]string `json:"renders"`
	}
	b, err := os.ReadFile(previousRenders)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	prevDir := os.Getenv("CLEARANCE_PREVIOUS_CHARTS")
	update := prevDir != "" && os.Getenv("CHARTTEST_UPDATE") == "1"
	if update {
		stored.Renders = map[string]string{}
	}
	compared := 0
	for _, c := range domainCases(t) {
		// ci/keysets-values.yaml now lists its other cluster in foreignClusters, which renders another variable than the
		// block it used to set. The comparison keeps the file as the previous release had it, old names and all.
		if last := len(c.args) - 1; strings.HasSuffix(c.args[last], "clearance/ci/keysets-values.yaml") {
			c.args = append(c.args[:last:last], "testdata/previous-release-keysets-values.yaml")
		}
		if b, _ := os.ReadFile(c.args[len(c.args)-1]); strings.Contains(string(b), "\nproductDomain: clearance.example\n") {
			continue
		}
		type form struct {
			name     string
			prev, at []string
		}
		forms := []form{{"legacy", []string{"--set", "productDomain="}, []string{"--set", "productDomain=clearance.hangar.io"}}}
		if c.custom {
			custom := []string{"--set", "productDomain=", "--set", "grantAPI=grants.example/v1"}
			forms = append(forms, form{"custom grantAPI", custom, custom},
				form{"custom grantAPI named as the domain", custom, []string{"--set", "productDomain=grants.example", "--set", "grantAPI=grants.example/v1"}})
		}
		for _, f := range forms {
			key := c.name + " " + f.name
			got, err := helmChart(t, c.chart, c.ns, append(c.args[:len(c.args):len(c.args)], f.at...)...)
			if err != nil {
				t.Errorf("%s: %v\n%s", key, err, got)
				continue
			}
			// withoutLaterChanges takes this annotation out, so a claim that lost it would compare equal.
			for k, d := range decodeDocs(t, got) {
				if d["kind"] == "PersistentVolumeClaim" && get(d, "metadata", "annotations", "argocd.argoproj.io/sync-options") != "Prune=false,Delete=false" {
					t.Errorf("%s: %s does not have Argo CD's keep annotation", key, k)
				}
			}
			if prevDir != "" {
				cmd := exec.Command(bin, append([]string{"template", "t", filepath.Join(prevDir, c.chart), "--namespace", c.ns}, append(c.args[:len(c.args):len(c.args)], f.prev...)...)...)
				var out, errb bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &errb
				if err := cmd.Run(); err != nil {
					t.Fatalf("%s: the previous chart: %v\n%s", key, err, errb.String())
				}
				if update {
					stored.Renders[key] = canonical(t, out.String())
				}
				want, have := decodeDocs(t, out.String()), withoutDomainSetting(decodeDocs(t, got))
				for k := range have {
					if have[k] = withoutLaterChanges(have[k]); have[k] == nil {
						delete(have, k)
					}
				}
				for k, w := range want {
					if !reflect.DeepEqual(w, have[k]) {
						t.Errorf("%s: %s differs from the previous release's", key, k)
					}
				}
				for k := range have {
					if want[k] == nil {
						t.Errorf("%s: %s is not in the previous release's render", key, k)
					}
				}
			}
			if want, ok := stored.Renders[key]; !ok {
				t.Errorf("%s: no previous render is recorded (CHARTTEST_UPDATE=1 with CLEARANCE_PREVIOUS_CHARTS)", key)
			} else if canonical(t, got) != want {
				t.Errorf("%s: the render is not the previous release's (%s)", key, stored.Release)
			}
			compared++
		}
	}
	if compared < 40 {
		t.Errorf("only %d renders compared", compared)
	}
	if update {
		stored.Release = "0.74.0"
		b, err := json.MarshalIndent(stored, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(previousRenders, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The comparison above can fail: a render that differs (another domain: the collector's group and names) does not hash as
// the legacy one.
func TestThePreviousReleaseComparisonCanFail(t *testing.T) {
	legacy := mustRender(t, "clearance-observe-k8s", "clearance-system", "-f", observeChartDir+"/ci/minimal-values.yaml", "--set", "productDomain=clearance.hangar.io")
	other := mustRender(t, "clearance-observe-k8s", "clearance-system", "-f", observeChartDir+"/ci/minimal-values.yaml", "--set", "productDomain=clearancehq.dev")
	if canonical(t, legacy) == canonical(t, other) {
		t.Fatal("two domains hash alike: the comparison cannot fail")
	}
}

// With the legacy domain named, the step means nothing: every step renders as none. A custom grantAPI's group named as the
// domain renders exactly what the custom grantAPI alone does (the setting included: the programs get no domain), and the
// legacy domain beside a custom grantAPI only adds the setting.
func TestTheLegacyDomainByNameIsNoMigration(t *testing.T) {
	base := []string{"-f", agentChartDir + "/ci/admission-values.yaml", "--set", "grantExpiry.enabled=true", "--set", "productDomain=clearance.hangar.io"}
	want := renderAgent(t, append(base, "--set", "domainMigration.step=")...)
	for _, step := range []string{"1", "2", "3"} {
		if got := renderAgent(t, append(base, "--set", "domainMigration.step="+step)...); len(want) == 0 || !reflect.DeepEqual(want, got) {
			t.Errorf("the legacy domain at step %s does not render as with no step", step)
		}
	}
	custom := []string{"-f", agentChartDir + "/ci/admission-values.yaml", "--set", "grantExpiry.enabled=true", "--set", "grantAPI=grants.example/v1"}
	alone := renderAgent(t, append(custom, "--set", "productDomain=")...)
	if got := renderAgent(t, append(custom, "--set", "productDomain=grants.example")...); len(alone) == 0 || !reflect.DeepEqual(alone, got) {
		t.Error("the custom grantAPI's group named as the domain does not render what the custom grantAPI alone does")
	}
	named := renderAgent(t, append(custom, "--set", "productDomain=clearance.hangar.io")...)
	n := 0
	for i := range named {
		var c int
		var v any
		v, c = dropDomainSetting(named[i])
		named[i], _ = v.(obj)
		n += c
	}
	if n == 0 || !reflect.DeepEqual(alone, named) {
		t.Errorf("the legacy domain beside a custom grantAPI: %d settings, or more than the setting differs", n)
	}
}

// The install notes of each chart that reads the product domain name the domain the install uses; the agent chart's give
// the plugin sidecar its lines. helm template does not print NOTES, so a copy of the chart renders them into a ConfigMap.
func TestNotesNameTheProductDomain(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	for _, c := range []struct {
		chart string
		args  []string
		wants []string
	}{
		{"clearance", []string{"--set", "productDomain=clearance.hangar.io"}, []string{"Product domain: clearance.hangar.io (the legacy names)."}},
		{"clearance", []string{"--set", "productDomain=clearancehq.dev"}, []string{"Product domain: clearancehq.dev."}},
		{"clearance-argocd-agent", []string{"--set", "productDomain=clearance.hangar.io"}, []string{"Product domain: clearance.hangar.io (the legacy names).",
			"\n  CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io\n"}},
		{"clearance-argocd-agent", []string{"--set", "productDomain=clearancehq.dev", "--set", "domainMigration.step=3"}, []string{"Product domain: clearancehq.dev, migration step 3.",
			"\n  CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev\n  CLEARANCE_DOMAIN_STEP=3\n"}},
		{"clearance-argocd-agent", []string{"--set", "productDomain=", "--set", "grantAPI=grants.example/v1"}, []string{"none named: grantAPI keeps the install's own group, grants.example.",
			"\n  CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io\n"}},
		{"clearance-observe-k8s", []string{"--set", "productDomain=clearance.hangar.io"}, []string{"Product domain: clearance.hangar.io (the legacy names); the collector reads its grants at clearance.hangar.io/v1."}},
		{"clearance-observe-k8s", []string{"--set", "productDomain=clearancehq.dev"}, []string{"Product domain: clearancehq.dev; the collector reads its grants at clearancehq.dev/v1."}},
	} {
		dir := filepath.Join(t.TempDir(), c.chart)
		if out, err := exec.Command("cp", "-R", filepath.Join("../../../charts", c.chart), dir).CombinedOutput(); err != nil {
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
		args := append([]string{"template", "t", dir, "--namespace", "clearance-system", "--show-only", "templates/zz-probe.yaml",
			"-f", filepath.Join(dir, "ci", "minimal-values.yaml")}, c.args...)
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", c.chart, c.args, err, out)
		}
		text, _ := get(decodeAll(t, string(out))[0], "data", "notes").(string)
		for _, w := range c.wants {
			if !strings.Contains(text, w) {
				t.Errorf("%s %v: the notes lack %q:\n%s", c.chart, c.args, w, text)
			}
		}
		if strings.Contains(text, "WARNING: productDomain") {
			t.Errorf("%s %v: the notes still warn", c.chart, c.args)
		}
	}
}

// SEP-5: the core and observe-k8s charts write the legacy domain in their product-domain.yaml (namecheck counts both in
// its allowlist, so the later move finds them); each literal is internal/product.LegacyDomain.
func TestTheChartsLegacyDomainIsTheProducts(t *testing.T) {
	for _, f := range []string{"../../../charts/clearance/templates/product-domain.yaml", observeChartDir + "/templates/product-domain.yaml"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `define "`) || !strings.Contains(string(b), "-}}"+product.LegacyDomain+"{{-") {
			t.Errorf("%s does not define the legacy domain as the literal %s", f, product.LegacyDomain)
		}
	}
	out, err := helmChart(t, "clearance-observe-k8s", "clearance-system", "-f", observeChartDir+"/ci/minimal-values.yaml", "--set", "productDomain=clearancehq.dev")
	if err != nil {
		t.Fatalf("observe-k8s with productDomain: %v\n%s", err, out)
	}
	if !strings.Contains(out, product.LegacyDomain+"/grant") {
		t.Errorf("observe-k8s does not strip the legacy stamps (%s/grant):\n%s", product.LegacyDomain, out)
	}
}

// grantAPI's version is a Kubernetes version name (a DNS-1035 label, so v1beta1 or v1-beta); a value without a group or a
// version is refused, on the agent and observe-k8s charts alike.
func TestGrantAPIVersionsMayHoldHyphens(t *testing.T) {
	observe := []string{"-f", observeChartDir + "/ci/minimal-values.yaml", "--set", "productDomain="}
	for _, g := range []string{"grants.example/v1", "grants.example/v1-beta", "grants.example/v1beta1"} {
		if out, err := helmChart(t, "clearance-observe-k8s", "clearance-system", append(observe, "--set", "grantAPI="+g)...); err != nil {
			t.Errorf("observe-k8s refused grantAPI %s: %v\n%s", g, err, out)
		}
		if out, err := helmAgent(t, "--set", "productDomain=", "--set", "grantAPI="+g); err != nil {
			t.Errorf("the agent chart refused grantAPI %s: %v\n%s", g, err, out)
		}
	}
	for _, g := range []string{"grants.example", "grants.example/", "/v1", "grants.example/v1-"} {
		if _, err := helmChart(t, "clearance-observe-k8s", "clearance-system", append(observe, "--set", "grantAPI="+g)...); err == nil {
			t.Errorf("observe-k8s took grantAPI %q", g)
		}
		if _, err := helmAgent(t, "--set", "productDomain=", "--set", "grantAPI="+g); err == nil {
			t.Errorf("the agent chart took grantAPI %q", g)
		}
	}
}
