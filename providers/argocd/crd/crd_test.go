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
		// SEP-18: steps 1 and 2 add the legacy policy's copy for a namespace labelled only under the domain (two
		// documents, last); step 3 adds the second binding of the protected-writes policy (after the first).
		want := []string{"clearance-protected-writes.clearance.example", "clearance-protected-writes.clearance.example",
			"clearance-argocd-limits.clearance.example", "clearance-argocd-limits.clearance.example",
			"clearance-grant-writer.clearance.example", "clearance-grant-writer.clearance.example",
			"clearance-protected-namespace.clearance.example", "clearance-protected-namespace.clearance.example"}
		if step == 3 {
			want = append(want[:2], append([]string{"clearance-protected-writes-legacy-label.clearance.example"}, want[2:]...)...)
			want = append(want, "clearance-protected-namespace-legacy-label.clearance.example")
		} else {
			want = append(want, "clearance-protected-writes-domain-label.clearance.example", "clearance-protected-writes-domain-label.clearance.example",
				"clearance-protected-namespace-domain-label.clearance.example", "clearance-protected-namespace-domain-label.clearance.example")
		}
		names := []string{}
		for _, x := range d {
			names = append(names, get(x, "metadata", "name").(string))
		}
		if strings.Join(names, " ") != strings.Join(want, " ") || get(d[1], "spec", "policyName") != "clearance-protected-writes.clearance.example" {
			t.Fatalf("step %d names: %v", step, names)
		}
		limits := d[2]
		if step == 3 {
			limits = d[3]
			if get(d[2], "spec", "policyName") != "clearance-protected-writes.clearance.example" {
				t.Fatalf("step 3: the legacy label's binding is not the policy's: %v", d[2])
			}
		}
		main := s
		if step <= 2 {
			main = s[:strings.Index(s, "# SEP-18 steps 1 and 2")]
		}
		// The one place that still names the legacy stamps: the list of what the protected-namespace policy never compares.
		if strings.Count(main, "'clearance.hangar.io/rendered', 'clearance.hangar.io/tree', ") != 1 {
			t.Fatalf("step %d: the legacy stamps are not in the list of ignored annotations", step)
		}
		main = strings.Replace(main, "'clearance.hangar.io/rendered', ", "", 1)
		if get(d[0], "spec", "paramKind", "apiVersion") != "clearance.example/v1" ||
			!strings.Contains(main, `'clearance.example/rendered' in variables.ann`) || strings.Contains(main, "clearance.hangar.io/rendered") ||
			!strings.Contains(main, `matchLabels: {clearance.example/active: "true"}`) || strings.Count(main, `apiGroups: ["clearance.example"]`) != 2 ||
			strings.Count(main, `{apiGroups: ["clearance.hangar.io"], apiVersions: ["*"], operations: ["*"], resources: [clearancegrants, clearancegrants/status]}`) != 1 {
			t.Fatalf("step %d: the names are not all the product domain's:\n%s", step, s)
		}
		// SEP-18: a namespace labelled protected under either key is protected (fail closed).
		sel := func(x map[string]any, path ...string) string { return fmt.Sprint(get(x, path...)) }
		if step <= 2 {
			if got := sel(d[0], "spec", "matchConstraints", "namespaceSelector"); got != "map[matchLabels:map[clearance.hangar.io/protected:true]]" {
				t.Fatalf("step %d: the domain's policy selects %s", step, got)
			}
			cp, cb := d[8], d[9]
			if got := sel(cp, "spec", "matchConstraints", "namespaceSelector"); got != "map[matchExpressions:[map[key:clearance.hangar.io/protected operator:NotIn values:[true]]] matchLabels:map[clearance.example/protected:true]]" {
				t.Fatalf("step %d: the copy selects %s", step, got)
			}
			if get(cp, "spec", "paramKind", "apiVersion") != "clearance.hangar.io/v1" || get(cb, "spec", "policyName") != "clearance-protected-writes-domain-label.clearance.example" ||
				sel(cb, "spec", "paramRef", "selector") != "map[matchLabels:map[clearance.hangar.io/active:true]]" ||
				!strings.Contains(sel(cp, "spec", "variables"), "'clearance.hangar.io/rendered'") {
				t.Fatalf("step %d: the copy is not the legacy policy: %v %v", step, cp, cb)
			}
		} else {
			if get(d[0], "spec", "matchConstraints", "namespaceSelector") != nil ||
				sel(d[1], "spec", "matchResources", "namespaceSelector") != "map[matchLabels:map[clearance.example/protected:true]]" ||
				sel(d[2], "spec", "matchResources", "namespaceSelector") != "map[matchExpressions:[map[key:clearance.example/protected operator:NotIn values:[true]]] matchLabels:map[clearance.hangar.io/protected:true]]" ||
				sel(d[1], "spec", "paramRef") != sel(d[2], "spec", "paramRef") {
				t.Fatalf("step 3: the bindings: %v %v", d[1], d[2])
			}
		}
		// The protected-namespace policy: the domain's stamp and grant, never Deny without a grant, and the label under either key.
		np, nb := d[6], d[7]
		if step == 3 {
			np, nb = d[7], d[8]
			if get(np, "spec", "matchConstraints", "namespaceSelector") != nil ||
				sel(nb, "spec", "matchResources", "namespaceSelector") != sel(d[1], "spec", "matchResources", "namespaceSelector") ||
				sel(d[9], "spec", "matchResources", "namespaceSelector") != sel(d[2], "spec", "matchResources", "namespaceSelector") ||
				get(d[9], "spec", "policyName") != "clearance-protected-namespace.clearance.example" || sel(d[9], "spec", "paramRef") != sel(nb, "spec", "paramRef") {
				t.Fatalf("step 3: the Namespace's bindings: %v %v", nb, d[9])
			}
		} else {
			cp, cb := d[10], d[11]
			if sel(np, "spec", "matchConstraints", "namespaceSelector") != sel(d[0], "spec", "matchConstraints", "namespaceSelector") ||
				sel(cp, "spec", "matchConstraints", "namespaceSelector") != sel(d[8], "spec", "matchConstraints", "namespaceSelector") ||
				get(cp, "spec", "paramKind", "apiVersion") != "clearance.hangar.io/v1" || !strings.Contains(sel(cp, "spec", "matchConditions"), "name:not-a-dry-run") ||
				get(cb, "spec", "policyName") != "clearance-protected-namespace-domain-label.clearance.example" ||
				get(cb, "spec", "paramRef", "parameterNotFoundAction") != "Allow" ||
				!strings.Contains(sel(cp, "spec", "variables"), "expression:'clearance.hangar.io/rendered' name:stamp") {
				t.Fatalf("step %d: the Namespace policy's copy: %v %v", step, cp, cb)
			}
			ignored := ""
			for _, v := range get(cp, "spec", "variables").([]any) {
				if v.(map[string]any)["name"] == "ignored" {
					ignored = v.(map[string]any)["expression"].(string)
				}
			}
			for _, k := range []string{"clearance.example/rendered", "clearance.example/tree", "clearance.example/grant", "clearance.example/release",
				"clearance.hangar.io/tree", "clearance.hangar.io/grant", "clearance.hangar.io/release", "argocd.argoproj.io/tracking-id"} {
				if !strings.Contains(ignored, "'"+k+"'") {
					t.Errorf("step %d: the copy compares %s: %s", step, k, ignored)
				}
			}
		}
		if get(np, "spec", "paramKind", "apiVersion") != "clearance.example/v1" || !strings.Contains(sel(np, "spec", "matchConditions"), "name:not-a-dry-run") || !strings.Contains(sel(np, "spec", "variables"), "expression:'clearance.example/rendered' name:stamp") ||
			get(nb, "spec", "policyName") != "clearance-protected-namespace.clearance.example" || get(nb, "spec", "paramRef", "parameterNotFoundAction") != "Allow" ||
			sel(nb, "spec", "paramRef", "selector") != "map[matchLabels:map[clearance.example/active:true]]" {
			t.Fatalf("step %d: the Namespace policy: %v %v", step, np, nb)
		}
		// The wait Job's label is taken under either prefix.
		if !strings.Contains(main, "'clearance.example/injected' in object.metadata.labels") || !strings.Contains(main, "'clearance.hangar.io/injected' in object.metadata.labels") {
			t.Fatalf("step %d: the wait Job's label", step)
		}
		// CF-24: the Argo CD limits policy has no param and no stamp; SEP-18: it reads the protected label under both.
		if lc := get(limits, "spec", "matchConditions").([]any); len(lc) != 2 || get(limits, "spec", "paramKind") != nil ||
			!strings.Contains(fmt.Sprint(get(limits, "spec", "variables")), "['clearance.example/protected', 'clearance.hangar.io/protected']") {
			t.Fatalf("step %d: the limits policy: %v", step, get(limits, "spec", "variables"))
		}
		// A dry run is let through by every policy on Argo CD's writes, the copy for the domain's label included, and by no other.
		for _, x := range d {
			if x["kind"] != "ValidatingAdmissionPolicy" {
				continue
			}
			name := get(x, "metadata", "name").(string)
			if has := strings.Contains(sel(x, "spec", "matchConditions"), "name:not-a-dry-run"); has == strings.HasPrefix(name, "clearance-grant-writer") {
				t.Fatalf("step %d: %s lets a dry run through: %v", step, name, has)
			}
		}
		conds := get(d[0], "spec", "matchConditions").([]any)
		deferred := false
		for _, c := range conds {
			if c.(map[string]any)["name"] == "product-domain-stamp" {
				deferred = true
			}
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
