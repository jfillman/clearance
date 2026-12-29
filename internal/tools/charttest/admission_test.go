package charttest

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"

	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/providers/argocd/crd"
)

// OS-2: the chart template is the one source of the admission policy, and providers/argocd/crd/admission.yaml (the file
// the policy's envtest suite, the product-domain transform and installers that render the policy themselves read) is
// generated from it.
const (
	admissionFile   = "../../../providers/argocd/crd/admission.yaml"
	admissionValues = "testdata/admission-example-values.yaml"
	admissionHeader = "# GENERATED (OS-2) by `helm template` from charts/clearance-argocd-agent/templates/admission.yaml with\n" +
		"# internal/tools/charttest/testdata/admission-example-values.yaml. Do not edit: change the template, then run\n" +
		"#   UPDATE_ADMISSION=1 go test ./internal/tools/charttest/ -run TestAdmissionPolicyFileIsTheChartsRender\n" +
		"# A test fails when this file and the chart's render differ.\n"
)

var sourceLine = regexp.MustCompile(`(?m)^# Source: .*\n`)

// admissionRender is templates/admission.yaml as one stream: helm's per-document "# Source:" lines removed, and the
// leading separator it adds before the first document.
func admissionRender(t *testing.T, args ...string) string {
	t.Helper()
	out, err := helmAgent(t, append([]string{"-f", admissionValues, "--show-only", "templates/admission.yaml"}, args...)...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	out = sourceLine.ReplaceAllString(out, "")
	return strings.TrimPrefix(out, "---\n")
}

// policyThenBinding puts the documents in the order the file has always had (each policy followed by its binding); Helm
// emits every policy before every binding. Each ends with one newline: how many Helm leaves after the last one differs
// between releases.
func policyThenBinding(t *testing.T, stream string) string {
	t.Helper()
	chunks := strings.Split(stream, "---\n")
	pick := func(kind, name string) string {
		for _, c := range chunks {
			if strings.Contains(c, "\nkind: "+kind+"\n") && strings.Contains(c, "\n  name: "+name+"\n") {
				return strings.TrimRight(c, "\n") + "\n"
			}
		}
		t.Fatalf("no %s %s in the render", kind, name)
		return ""
	}
	p, b := "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"
	return pick(p, "clearance-protected-writes") + "---\n" + pick(b, "clearance-protected-writes") + "---\n" +
		pick(p, "clearance-argocd-limits") + "---\n" + pick(b, "clearance-argocd-limits") + "---\n" +
		pick(p, "clearance-grant-writer") + "---\n" + pick(b, "clearance-grant-writer") + "---\n" +
		pick(p, "clearance-protected-namespace") + "---\n" + pick(b, "clearance-protected-namespace")
}

func TestAdmissionPolicyFileIsTheChartsRender(t *testing.T) {
	want := admissionHeader + admissionRender(t)
	if os.Getenv("UPDATE_ADMISSION") != "" {
		if err := os.WriteFile(admissionFile, []byte(admissionHeader+policyThenBinding(t, admissionRender(t))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(admissionFile)
	if err != nil {
		t.Fatal(err)
	}
	// Decoded, not byte for byte: the order of the documents is Helm's (policies before bindings) and differs between releases.
	if !reflect.DeepEqual(decodeDocs(t, string(got)), decodeDocs(t, want)) || !strings.HasPrefix(string(got), admissionHeader) {
		t.Fatal("providers/argocd/crd/admission.yaml differs from the chart's render with testdata/admission-example-values.yaml: " +
			"regenerate it with UPDATE_ADMISSION=1 go test ./internal/tools/charttest/ -run TestAdmissionPolicyFileIsTheChartsRender")
	}
	// A render that matched because both sides were empty proves nothing.
	if strings.Count(want, "kind: ValidatingAdmissionPolicy\n") != 4 || strings.Count(want, "kind: ValidatingAdmissionPolicyBinding\n") != 4 {
		t.Fatal("the render is not four policies and four bindings")
	}
}

// A dry run is let through by the rules that look at what Argo CD writes, and by those only: each copy of the three policies and
// each entry of the webhook has the condition, under every prefix. A dry run of a grant is refused like the write itself.
// In steps 1 and 2 of a move to a domain the chart renders the webhook alone; the policies are crd.Policy's (its own test).
func TestADryRunIsLetThroughWhereArgoCDWrites(t *testing.T) {
	env, err := cel.NewEnv(cel.Variable("request", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	admits := func(t *testing.T, expr string, req map[string]any) bool {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("%s: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatal(err)
		}
		v, _, err := prg.Eval(map[string]any{"request": req})
		if err != nil {
			t.Fatalf("%s errors on %v: %v", expr, req, err)
		}
		return v.Value() == true
	}
	domain := func(step, policies string) []string {
		return []string{"--set", "productDomain=clearance.example", "--set", "domainMigration.step=" + step, "--set", "admission.enabled=" + policies}
	}
	for name, c := range map[string]struct {
		args                   []string
		argocd, writers, hooks int
	}{"the legacy names": {nil, 3, 1, 1}, "step 1": {domain("1", "false"), 0, 0, 2}, "step 2": {domain("2", "false"), 0, 0, 2},
		"step 3": {domain("3", "true"), 3, 1, 2}} {
		t.Run(name, func(t *testing.T) {
			docs := agentDocs(t, append(append([]string{"-f", admissionValues}, geOn...), c.args...)...)
			argocd, writers := 0, 0
			check := func(where string, conds []any) {
				t.Helper()
				found := 0
				for _, x := range conds {
					if get(x, "name") != "not-a-dry-run" {
						continue
					}
					found++
					e, _ := get(x, "expression").(string)
					if !admits(t, e, map[string]any{}) || !admits(t, e, map[string]any{"dryRun": false}) || admits(t, e, map[string]any{"dryRun": true}) {
						t.Errorf("%s: %q does not hold for a real write, or holds for a dry run", where, e)
					}
				}
				if found != 1 {
					t.Errorf("%s has the condition %d times, want once", where, found)
				}
			}
			for k, d := range docs {
				policy, ok := strings.CutPrefix(k, "ValidatingAdmissionPolicy/<nil>/")
				if !ok {
					continue
				}
				conds, _ := get(d, "spec", "matchConditions").([]any)
				switch {
				case strings.HasPrefix(policy, "clearance-protected-writes"), strings.HasPrefix(policy, "clearance-protected-namespace"),
					strings.HasPrefix(policy, "clearance-argocd-limits"):
					argocd++
					check(policy, conds)
				case strings.HasPrefix(policy, "clearance-grant-writer"):
					writers++
					if s := fmt.Sprint(get(d, "spec")); len(conds) == 0 || strings.Contains(s, "dryRun") {
						t.Errorf("%s: a dry run must be judged like a write: %v", policy, conds)
					}
				default:
					t.Errorf("%s: does it let a dry run through? Add it here", policy)
				}
			}
			hooks, _ := docs["ValidatingWebhookConfiguration/<nil>/clearance-grant-expiry"]["webhooks"].([]any)
			for _, h := range hooks {
				conds, _ := get(h, "matchConditions").([]any)
				check(fmt.Sprintf("the webhook %v", get(h, "name")), conds)
			}
			if argocd != c.argocd || writers != c.writers || len(hooks) != c.hooks {
				t.Fatalf("%d policies on Argo CD's writes, %d on the grants and %d webhook entries, want %d, %d and %d", argocd, writers, len(hooks), c.argocd, c.writers, c.hooks)
			}
		})
	}
}

// The default renders no policy: an installer that renders it itself (Apron today) is unchanged.
func TestAdmissionIsOffByDefault(t *testing.T) {
	for _, o := range renderAgent(t) {
		if k, _ := o["kind"].(string); strings.HasPrefix(k, "ValidatingAdmissionPolicy") {
			t.Fatalf("admission.enabled is false by default, but %s rendered", k)
		}
	}
}

func TestAdmissionModesAndIdentities(t *testing.T) {
	warn := admissionRender(t)
	for _, w := range []string{"validationActions: [Warn, Audit]\n  paramRef", "parameterNotFoundAction: Allow",
		"'system:serviceaccount:argocd-apps:argocd-application-controller'", "'system:serviceaccount:clearance-system:clearance-argocd-agent'",
		"expression: \"false\"\n  validations:"} {
		if !strings.Contains(warn, w) {
			t.Fatalf("Warn render lacks %q", w)
		}
	}
	deny := admissionRender(t, "--set", "gate.enforce=true", "--set", "grantExpiry.enabled=true", "--set", "grantExpiry.enforce=true",
		"--set", "admission.createClock=true", "--set", "argocd.applicationControllerServiceAccount=openshift-gitops/openshift-gitops-argocd-application-controller")
	for _, w := range []string{"validationActions: [Deny, Audit]\n  paramRef", "parameterNotFoundAction: Deny",
		"'system:serviceaccount:openshift-gitops:openshift-gitops-argocd-application-controller'", "expression: \"true\"\n  validations:"} {
		if !strings.Contains(deny, w) {
			t.Fatalf("Deny render lacks %q", w)
		}
	}
	for k, o := range decodeDocs(t, deny) {
		if strings.HasPrefix(k, "ValidatingAdmissionPolicyBinding/") && !strings.Contains(fmt.Sprint(get(o, "spec", "validationActions")), "Deny") ||
			get(o, "spec", "paramRef", "parameterNotFoundAction") == "Allow" && !strings.Contains(k, "/clearance-protected-namespace") {
			t.Fatalf("Deny render: %s still in Warn", k)
		}
	}
}

// The existing guard applies: Deny is refused unless grant expiry enforces, or the risk is accepted.
func TestAdmissionDenyKeepsItsGuard(t *testing.T) {
	if out, err := helmAgent(t, "-f", admissionValues, "--set", "gate.enforce=true"); err == nil || !strings.Contains(out, "gate.enforce: true") {
		t.Fatalf("Deny without an enforcing webhook rendered: %v\n%s", err, out)
	}
	if out, err := helmAgent(t, "-f", admissionValues, "--set", "gate.enforce=true", "--set", "grantExpiry.acceptResidualRisk=true"); err != nil {
		t.Fatalf("acceptResidualRisk did not allow Deny: %v\n%s", err, out)
	}
}

// Negative: no controller identity fails the render and names the value.
func TestAdmissionNeedsTheControllerIdentity(t *testing.T) {
	for _, set := range []string{"argocd.applicationControllerServiceAccount=", "argocd.applicationControllerServiceAccount=no-slash"} {
		out, err := helmAgent(t, "-f", admissionValues, "--set", set)
		if err == nil || !strings.Contains(out, "argocd.applicationControllerServiceAccount") {
			t.Fatalf("%q: want a failure naming the value, got %v\n%s", set, err, out)
		}
	}
	// And a value that would break out of a CEL string literal.
	if out, err := helmAgent(t, "-f", admissionValues, "--set", "waitJob.url=http://x'y"); err == nil || !strings.Contains(out, "waitJob.url") {
		t.Fatalf("a quote in waitJob.url rendered: %v\n%s", err, out)
	}
}

// With no CA ConfigMap and no previous URL the policy carries neither, and still parses.
func TestAdmissionWithoutTheOptionalPins(t *testing.T) {
	out := admissionRender(t, "--set", "waitJob.caConfigMap=", "--set", "waitJob.previousURL=")
	if len(decodeDocs(t, out)) != 8 {
		t.Fatal("not eight documents")
	}
	for _, w := range []string{"clearance-ca", "ca-bundle", "previous"} {
		if strings.Contains(out, w+"'") || strings.Contains(out, "'"+w) {
			t.Fatalf("the no-CA render still pins %q", w)
		}
	}
	if !strings.Contains(out, "volumes.size() in [1] &&") || !strings.Contains(out, "env[0].value == 'http://clearance-core.invalid:8080' &&") {
		t.Fatal("the no-CA, no-previous forms are not rendered")
	}
}

// N-7: with productDomain at step 3 the chart's policy is the one `clearance product-domain policy` makes from the
// legacy file; at steps 1 and 2 (policies beside the legacy ones) the chart refuses.
func TestAdmissionUnderTheProductDomain(t *testing.T) {
	n, err := product.New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := os.ReadFile(admissionFile)
	if err != nil {
		t.Fatal(err)
	}
	want, err := crd.Policy(legacy, n, product.Step3)
	if err != nil {
		t.Fatal(err)
	}
	got := admissionRender(t, "--set", "productDomain=clearance.example", "--set", "domainMigration.step=3")
	if !reflect.DeepEqual(decodeDocs(t, got), decodeDocs(t, string(want))) {
		t.Fatalf("the chart's domain policy differs from crd.Policy's:\n%s", got)
	}
	for _, step := range []string{"1", "2"} {
		if out, err := helmAgent(t, "-f", admissionValues, "--set", "productDomain=clearance.example", "--set", "domainMigration.step="+step); err == nil ||
			!strings.Contains(out, "domainMigration.step: 3") {
			t.Fatalf("step %s rendered: %v\n%s", step, err, out)
		}
	}
}

// podSecurity.ids=platform: the policy's exemption for the wait Job names no user ID (it identifies the Job by its label, the
// PreSync hook and the pins), the agent and the webhook are told the form, and the fixed render is untouched.
func TestAdmissionWaitJobPlatformIDs(t *testing.T) {
	platform := admissionRender(t, "--set", "podSecurity.ids=platform")
	fixed := admissionRender(t, "--set", "podSecurity.ids=fixed")
	if fixed != admissionRender(t) {
		t.Fatal("podSecurity.ids=fixed differs from the default render of the policy")
	}
	if strings.Contains(platform, "65532") || strings.Contains(platform, "runAsUser") && !strings.Contains(platform, "none of runAsUser") {
		t.Fatal("the platform render of the policy still names a user ID")
	}
	for _, w := range []string{"variables.waitpod.securityContext.all(k, k in ['runAsNonRoot', 'seccompProfile'])",
		"object.metadata.labels['clearance.hangar.io/injected'] == 'wait'"} {
		if !strings.Contains(platform, w) {
			t.Fatalf("the platform render lacks %q", w)
		}
	}
	if !strings.Contains(fixed, "runAsUser == 65532") || !strings.Contains(fixed, "runAsGroup == 65532") {
		t.Fatal("the fixed render lost its uid and gid pin")
	}
	for _, f := range []string{"deployment.yaml", "grant-expiry.yaml"} {
		args := []string{"-f", admissionValues, "--show-only", "templates/" + f, "--set", "grantExpiry.enabled=true"}
		on, err := helmAgent(t, append(args, "--set", "podSecurity.ids=platform")...)
		if err != nil || !strings.Contains(on, "--wait-pod-ids=platform") {
			t.Errorf("%s: platform did not pass --wait-pod-ids=platform: %v", f, err)
		}
		off, err := helmAgent(t, args...)
		if err != nil || strings.Contains(off, "--wait-pod-ids") {
			t.Errorf("%s: the default render passes --wait-pod-ids: %v", f, err)
		}
	}
}

// CF-24: clearance-argocd-limits, with no param and the same binding action as the gate, is rendered beside the gate's
// policies, named with the product-domain suffix when one is set. It reads the legacy protected label, and with a domain
// the domain's beside it (SEP-18).
func TestAdmissionArgoCDLimits(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
	}{{"clearance-argocd-limits", nil},
		{"clearance-argocd-limits.clearance.example", []string{"--set", "productDomain=clearance.example", "--set", "domainMigration.step=3"}}} {
		for _, deny := range []bool{false, true} {
			args := c.args
			action := "Warn"
			if deny {
				args = append(append([]string{}, args...), "--set", "gate.enforce=true", "--set", "grantExpiry.enabled=true", "--set", "grantExpiry.enforce=true")
				action = "Deny"
			}
			docs := decodeDocs(t, admissionRender(t, args...))
			p, b := docs["ValidatingAdmissionPolicy/<nil>/"+c.name], docs["ValidatingAdmissionPolicyBinding/<nil>/"+c.name]
			if p == nil || b == nil {
				t.Fatalf("%s (%s): the policy or its binding is not rendered", c.name, action)
			}
			if get(p, "spec", "paramKind") != nil || get(b, "spec", "paramRef") != nil {
				t.Errorf("%s: the policy must take no param", c.name)
			}
			if get(b, "spec", "policyName") != c.name || fmt.Sprint(get(b, "spec", "validationActions")) != "["+action+" Audit]" {
				t.Errorf("%s (%s): binding %v %v", c.name, action, get(b, "spec", "policyName"), get(b, "spec", "validationActions"))
			}
			if get(p, "spec", "failurePolicy") != "Fail" || get(p, "spec", "matchConstraints", "namespaceSelector") != nil {
				t.Errorf("%s: want failurePolicy Fail and no namespaceSelector (a Namespace UPDATE is matched on its new labels)", c.name)
			}
			conds, _ := get(p, "spec", "matchConditions").([]any)
			if len(conds) != 2 {
				t.Fatalf("%s: %d match conditions, want 2 (the user, and no dry run)", c.name, len(conds))
			}
			user, _ := get(conds[0], "expression").(string)
			if !strings.Contains(user, "'system:serviceaccount:argocd-apps:argocd-application-controller'") || !strings.HasPrefix(user, "has(request.userInfo)") {
				t.Errorf("%s: the user condition is %q", c.name, user)
			}
			vars := fmt.Sprint(get(p, "spec", "variables"))
			if c.args == nil && (!strings.Contains(vars, "'clearance.hangar.io/protected'") || strings.Count(vars, "variables.label in ") != 3 || strings.Contains(vars, "clearance.example")) {
				t.Errorf("%s: the variables do not read the legacy protected label: %s", c.name, vars)
			}
			// SEP-18: with a domain the label is read under both prefixes (fail closed), the domain's named in the message.
			if c.args != nil && (!strings.Contains(vars, "['clearance.example/protected', 'clearance.hangar.io/protected']") ||
				strings.Count(vars, "variables.labels.exists(") != 2 || !strings.Contains(vars, "'clearance.example/protected'")) {
				t.Errorf("%s: the variables do not read the protected label under both prefixes: %s", c.name, vars)
			}
			rules := fmt.Sprint(get(p, "spec", "matchConstraints", "resourceRules"))
			for _, w := range []string{"*/*", "endpoints", "endpointslices", "namespaces"} {
				if !strings.Contains(rules, w) {
					t.Errorf("%s: the rules lack %s: %s", c.name, w, rules)
				}
			}
			// A Namespace's delete is matched on the main resource only: the API serves none on its subresources.
			if !strings.Contains(rules, "operations:[DELETE] resources:[namespaces]]") {
				t.Errorf("%s: the rules do not match the DELETE of a Namespace: %s", c.name, rules)
			}
			if vs, _ := get(p, "spec", "validations").([]any); len(vs) != 3 {
				t.Errorf("%s: %d validations, want 3", c.name, len(vs))
			}
		}
	}
}

// clearance-protected-namespace: the gated controllers' UPDATE of a protected Namespace, bound once per key of the label with a
// product domain. Its action follows gate.enforce; without an active grant it allows in Deny too, or nobody could change the Namespace.
func TestAdmissionProtectedNamespace(t *testing.T) {
	for _, c := range []struct {
		suffix   string
		bindings map[string]string // binding -> the key its selector wants
		args     []string
	}{{"", map[string]string{"clearance-protected-namespace": ""}, nil},
		{".clearance.example", map[string]string{"clearance-protected-namespace": "clearance.example/protected", "clearance-protected-namespace-legacy-label": "clearance.hangar.io/protected"},
			[]string{"--set", "productDomain=clearance.example", "--set", "domainMigration.step=3"}}} {
		for _, deny := range []bool{false, true} {
			args, action := append([]string{}, c.args...), "Warn"
			if deny {
				args, action = append(args, "--set", "gate.enforce=true", "--set", "grantExpiry.enabled=true", "--set", "grantExpiry.enforce=true"), "Deny"
			}
			docs := decodeDocs(t, admissionRender(t, args...))
			name := "clearance-protected-namespace" + c.suffix
			p := docs["ValidatingAdmissionPolicy/<nil>/"+name]
			if p == nil {
				t.Fatalf("%s is not rendered", name)
			}
			rules, _ := get(p, "spec", "matchConstraints", "resourceRules").([]any)
			if len(rules) != 1 || fmt.Sprint(get(rules[0], "operations"), get(rules[0], "resources")) != "[UPDATE] [namespaces]" || get(p, "spec", "failurePolicy") != "Fail" {
				t.Errorf("%s: rules %v", name, rules)
			}
			if get(p, "metadata", "annotations", "argocd.argoproj.io/sync-wave") != "1" {
				t.Errorf("%s: the agent comes first", name)
			}
			if conds, _ := get(p, "spec", "matchConditions").([]any); len(conds) != 2 || get(conds[1], "name") != "not-a-dry-run" ||
				get(conds[1], "expression") != "!has(request.dryRun) || request.dryRun != true" {
				t.Errorf("%s: a dry run is not left alone: %v", name, conds)
			}
			if inPolicy := get(p, "spec", "matchConstraints", "namespaceSelector") != nil; inPolicy != (c.suffix == "") {
				t.Errorf("%s: a selector in the policy: %v", name, inPolicy)
			}
			seen := 0
			for k, o := range docs {
				if !strings.HasPrefix(k, "ValidatingAdmissionPolicyBinding/<nil>/clearance-protected-namespace") {
					continue
				}
				seen++
				key, ok := c.bindings[strings.TrimSuffix(get(o, "metadata", "name").(string), c.suffix)]
				if !ok || get(o, "spec", "policyName") != name || fmt.Sprint(get(o, "spec", "validationActions")) != "["+action+" Audit]" ||
					get(o, "spec", "paramRef", "parameterNotFoundAction") != "Allow" {
					t.Errorf("%s (%s): %v", k, action, o)
				}
				if key != "" && get(o, "spec", "matchResources", "namespaceSelector", "matchLabels", key) != "true" {
					t.Errorf("%s does not select %s: %v", k, key, o)
				}
			}
			if seen != len(c.bindings) {
				t.Errorf("%s: %d bindings, want %d", name, seen, len(c.bindings))
			}
		}
	}
}
