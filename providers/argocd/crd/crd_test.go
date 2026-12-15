package crd

import (
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/product"
)

func docs(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	var out []map[string]any
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			break
		}
		if m != nil {
			out = append(out, m)
		}
	}
	return out
}

func get(m map[string]any, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, _ := v.(map[string]any)
		v = mm[p]
	}
	return v
}

func TestTheCRDUnderTheProductDomain(t *testing.T) {
	if string(CRD(product.Names{})) != string(LegacyCRD) {
		t.Fatal("the legacy CRD changed")
	}
	n, _ := product.New("clearance.example")
	d := docs(t, CRD(n))
	if len(d) != 1 || get(d[0], "metadata", "name") != "clearancegrants.clearance.example" || get(d[0], "spec", "group") != "clearance.example" ||
		strings.Contains(string(CRD(n)), "hangar") {
		t.Fatalf("%v", d)
	}
}

func TestThePolicyUnderTheProductDomain(t *testing.T) {
	n, _ := product.New("clearance.example")
	for _, step := range []product.Step{1, 2, 3} {
		out, err := Policy(LegacyPolicy, n, step)
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		d := docs(t, out)
		if len(d) != 6 {
			t.Fatalf("step %d: %d documents", step, len(d))
		}
		names := []string{}
		for _, x := range d {
			names = append(names, get(x, "metadata", "name").(string))
		}
		want := "clearance-protected-writes.clearance.example clearance-protected-writes.clearance.example " +
			"clearance-argocd-limits.clearance.example clearance-argocd-limits.clearance.example " +
			"clearance-grant-writer.clearance.example clearance-grant-writer.clearance.example"
		if strings.Join(names, " ") != want || get(d[1], "spec", "policyName") != "clearance-protected-writes.clearance.example" ||
			get(d[3], "spec", "policyName") != "clearance-argocd-limits.clearance.example" ||
			get(d[5], "spec", "policyName") != "clearance-grant-writer.clearance.example" {
			t.Fatalf("step %d names: %v", step, names)
		}
		if get(d[0], "spec", "paramKind", "apiVersion") != "clearance.example/v1" ||
			!strings.Contains(s, `'clearance.example/rendered' in variables.ann`) || strings.Contains(s, "clearance.hangar.io/rendered") ||
			!strings.Contains(s, `matchLabels: {clearance.example/active: "true"}`) || strings.Count(s, `apiGroups: ["clearance.example"]`) != 2 ||
			strings.Count(s, `{apiGroups: ["clearance.hangar.io"], apiVersions: ["*"], operations: ["*"], resources: [clearancegrants, clearancegrants/status]}`) != 1 {
			t.Fatalf("step %d: the names are not all the product domain's:\n%s", step, s)
		}
		// The namespace selector stays the legacy label (not migrated in N-7).
		if !strings.Contains(s, `matchLabels: {clearance.hangar.io/protected: "true"}`) {
			t.Fatalf("step %d: namespace selector", step)
		}
		conds := get(d[0], "spec", "matchConditions").([]any)
		deferred := false
		for _, c := range conds {
			if c.(map[string]any)["name"] == "product-domain-stamp" {
				deferred = true
			}
		}
		// CF-24: the Argo CD limits policy has no param and no stamp: its copy is unchanged but for its name.
		if lc := get(d[2], "spec", "matchConditions").([]any); len(lc) != 1 || get(d[2], "spec", "paramKind") != nil ||
			!strings.Contains(fmt.Sprint(get(d[2], "spec", "variables")), "'clearance.hangar.io/protected'") {
			t.Fatalf("step %d: the limits policy changed beyond its name: %v", step, lc)
		}
		nf := get(d[1], "spec", "paramRef", "parameterNotFoundAction")
		if step <= 2 && (!deferred || nf != "Allow") {
			t.Fatalf("step %d: only stamped objects, and a missing grant governed by the legacy policy: %v %v", step, deferred, nf)
		}
		if step == 3 && (deferred || nf != "Allow") { // the shipped file is Warn (Allow); an installer's Deny render stays Deny
			t.Fatalf("step 3 checks every object: %v %v", deferred, nf)
		}
	}
	// An enforcing installer render keeps Deny at step 3 and gets Allow at 1 and 2.
	deny := []byte(strings.Replace(string(LegacyPolicy), "    parameterNotFoundAction: Allow", "    parameterNotFoundAction: Deny", 1))
	for step, want := range map[product.Step]string{1: "Allow", 2: "Allow", 3: "Deny"} {
		out, err := Policy(deny, n, step)
		if err != nil {
			t.Fatal(err)
		}
		if got := get(docs(t, out)[1], "spec", "paramRef", "parameterNotFoundAction"); got != want {
			t.Errorf("step %d: %v, want %s", step, got, want)
		}
	}
}

// A file that is not the gate's (an anchor missing or doubled) is refused, never half-translated.
func TestThePolicyRefusesAnUnknownFile(t *testing.T) {
	n, _ := product.New("clearance.example")
	for name, src := range map[string]string{
		"empty":          "",
		"no paramKind":   strings.Replace(string(LegacyPolicy), "paramKind: {apiVersion: clearance.hangar.io/", "paramKind: {apiVersion: other.io/", 1),
		"third binding":  string(LegacyPolicy) + "\n---\nmetadata:\n  name: clearance-grant-writer\n",
		"no stamp read":  strings.ReplaceAll(string(LegacyPolicy), "'clearance.hangar.io/rendered'", "'x/rendered'"),
		"already a copy": string(mustPolicy(t, n)),
	} {
		if _, err := Policy([]byte(src), n, 3); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Policy(LegacyPolicy, product.Names{}, 1); err == nil {
		t.Error("no domain: accepted")
	}
}

func mustPolicy(t *testing.T, n product.Names) []byte {
	out, err := Policy(LegacyPolicy, n, 3)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
