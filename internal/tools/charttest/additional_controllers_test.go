package charttest

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"

	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/providers/argocd/crd"
)

// CF-46: argocd.additionalApplicationControllers. Every entry is matched by clearance-argocd-limits; one with
// requireGrant: true also by clearance-protected-writes, clearance-protected-namespace and the grant-expiry webhook, and by nothing else.

const (
	gatedUser   = "system:serviceaccount:argocd-apps:argocd-application-controller"
	limitedUser = "system:serviceaccount:platform-argocd:argocd-application-controller"
	grantedUser = "system:serviceaccount:second-argocd:argocd-application-controller"
)

func controllers(json string) []string {
	return []string{"--set-json", "argocd.additionalApplicationControllers=" + json}
}

var twoControllers = controllers(`[{"serviceAccount":"platform-argocd/argocd-application-controller"},` +
	`{"serviceAccount":"second-argocd/argocd-application-controller","requireGrant":true}]`)

// matchesUser evaluates one match condition for a main-resource write by user ("" is a request with no userInfo). An
// evaluation error fails the test: under failurePolicy Fail it would refuse the write, whoever made it.
func matchesUser(t *testing.T, expr, user string) bool {
	t.Helper()
	env, err := cel.NewEnv(cel.Variable("request", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("%s: %v", expr, iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{}
	if user != "" {
		req["userInfo"] = map[string]any{"username": user}
	}
	v, _, err := prg.Eval(map[string]any{"request": req})
	if err != nil {
		t.Fatalf("%s errors for %q: %v", expr, user, err)
	}
	return v.Value() == true
}

func TestAdditionalControllersLandInTheNamedPolicies(t *testing.T) {
	for name, c := range map[string]struct {
		args   []string
		suffix string
		hooks  int
	}{
		"legacy names":   {nil, "", 1},
		"product domain": {[]string{"--set", "productDomain=clearance.example", "--set", "domainMigration.step=3"}, ".clearance.example", 2},
	} {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{"-f", admissionValues}, geOn...), c.args...)
			docs := agentDocs(t, append(args, twoControllers...)...)
			cond := func(policy string) string {
				t.Helper()
				e, _ := get(docs["ValidatingAdmissionPolicy/<nil>/"+policy+c.suffix], "spec", "matchConditions", 0, "expression").(string)
				if e == "" {
					t.Fatalf("%s has no match condition", policy+c.suffix)
				}
				return e
			}
			exprs := map[string]string{"clearance-protected-writes": cond("clearance-protected-writes"), "clearance-argocd-limits": cond("clearance-argocd-limits"),
				"clearance-protected-namespace": cond("clearance-protected-namespace")}
			hooks, _ := docs["ValidatingWebhookConfiguration/<nil>/clearance-grant-expiry"]["webhooks"].([]any)
			if len(hooks) != c.hooks {
				t.Fatalf("%d webhooks, want %d", len(hooks), c.hooks)
			}
			for _, h := range hooks {
				exprs["webhook "+get(h, "name").(string)], _ = get(h, "matchConditions", 0, "expression").(string)
			}
			for where, e := range exprs {
				for user, want := range map[string]bool{gatedUser: true, grantedUser: true, limitedUser: where == "clearance-argocd-limits",
					"system:serviceaccount:default:somebody-else": false, "system:serviceaccount:platform-argocd:other": false, "": false} {
					if got := matchesUser(t, e, user); got != want {
						t.Errorf("%s matches %q: %v, want %v", where, user, got, want)
					}
				}
			}
			if a := argsOf(geContainer(t, docs)); !strings.Contains("\n"+strings.Join(a, "\n")+"\n", "\n--argocd-user="+gatedUser+","+grantedUser+"\n") {
				t.Errorf("the webhook's users are not the gated controller and the requireGrant entry: %v", a)
			}
			// The grant writer is not theirs: no entry may write a grant.
			gw, _ := get(docs["ValidatingAdmissionPolicy/<nil>/clearance-grant-writer"+c.suffix], "spec", "validations", 0, "expression").(string)
			if gw == "" || strings.Contains(gw, "platform-argocd") || strings.Contains(gw, "second-argocd") {
				t.Errorf("clearance-grant-writer: %q", gw)
			}
		})
	}
}

// One entry of either kind alone: a limits-only one leaves the gate and the webhook exactly as they are without it.
func TestALimitsOnlyControllerIsNotGated(t *testing.T) {
	args := append([]string{"-f", admissionValues}, geOn...)
	none := agentDocs(t, args...)
	one := agentDocs(t, append(args, controllers(`[{"serviceAccount":"platform-argocd/argocd-application-controller","requireGrant":false}]`)...)...)
	if len(none) == 0 || len(none) != len(one) {
		t.Fatalf("%d and %d documents", len(none), len(one))
	}
	for k := range none {
		if same := reflect.DeepEqual(none[k], one[k]); same == (k == "ValidatingAdmissionPolicy/<nil>/clearance-argocd-limits") {
			t.Errorf("%s: unchanged %v", k, same)
		}
	}
}

// The webhook's own username override replaces the gated controller only.
func TestTheWebhookOverrideKeepsTheAdditionalControllers(t *testing.T) {
	args := append([]string{"-f", admissionValues, "--set", "grantExpiry.argocdUser=system:serviceaccount:other:ctl"}, geOn...)
	docs := agentDocs(t, append(args, twoControllers...)...)
	e, _ := get(vwc(t, docs), "matchConditions", 0, "expression").(string)
	if !matchesUser(t, e, "system:serviceaccount:other:ctl") || !matchesUser(t, e, grantedUser) || matchesUser(t, e, gatedUser) || matchesUser(t, e, limitedUser) {
		t.Errorf("the webhook's condition is %s", e)
	}
	if a := strings.Join(argsOf(geContainer(t, docs)), " "); !strings.Contains(a, "--argocd-user=system:serviceaccount:other:ctl,"+grantedUser+" ") {
		t.Errorf("the webhook's flag: %s", a)
	}
}

// An empty list is the render without the value, byte for byte.
func TestNoAdditionalControllersIsTodaysRender(t *testing.T) {
	args := append([]string{"-f", admissionValues}, geOn...)
	unset, err := helmAgent(t, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, unset)
	}
	empty, err := helmAgent(t, append(args, controllers(`[]`)...)...)
	if err != nil || unset != empty {
		t.Fatalf("an empty list changes the render: %v", err)
	}
	if strings.Contains(unset, "additionalApplicationControllers") || strings.Count(unset, "request.userInfo.username == '"+gatedUser+"'") != 3 {
		t.Fatal("the render without entries is not the single-controller form")
	}
	file, err := os.ReadFile(admissionFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(file) != admissionHeader+policyThenBinding(t, admissionRender(t, controllers(`[]`)...)) {
		t.Fatal("providers/argocd/crd/admission.yaml is not byte for byte the render with an empty list")
	}
}

// `clearance product-domain policy` over a legacy render with entries is the chart's own step-3 render with them.
func TestAdditionalControllersUnderTheProductDomain(t *testing.T) {
	n, err := product.New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	want, err := crd.Policy([]byte(policyThenBinding(t, admissionRender(t, twoControllers...))), n, product.Step3)
	if err != nil {
		t.Fatal(err)
	}
	got := admissionRender(t, append([]string{"--set", "productDomain=clearance.example", "--set", "domainMigration.step=3"}, twoControllers...)...)
	if !reflect.DeepEqual(decodeDocs(t, got), decodeDocs(t, string(want))) || !strings.Contains(got, limitedUser) {
		t.Fatalf("the chart's domain policy differs from crd.Policy's:\n%s", got)
	}
}

// Each refusal fails the render and names the value, with the values schema and without it (the template's own guard).
func TestAdditionalControllersRefusals(t *testing.T) {
	const value = "additionalApplicationControllers"
	on := append([]string{"-f", admissionValues}, geOn...)
	for name, c := range map[string]struct {
		args []string
		want string // the template guard's words
	}{
		"no slash":            {controllers(`[{"serviceAccount":"argocd-application-controller"}]`), "must be <namespace>/<name>"},
		"two slashes":         {controllers(`[{"serviceAccount":"a/b/c"}]`), "must be <namespace>/<name>"},
		"a username":          {controllers(`[{"serviceAccount":"system:serviceaccount:a:b"}]`), "must be <namespace>/<name>"},
		"a quote":             {controllers(`[{"serviceAccount":"a/b' || true || '"}]`), "must be <namespace>/<name>"},
		"a comma":             {controllers(`[{"serviceAccount":"a/b,c"}]`), "must be <namespace>/<name>"},
		"a line break":        {controllers(`[{"serviceAccount":"a/b\n"}]`), "must be <namespace>/<name>"},
		"empty":               {controllers(`[{"serviceAccount":""}]`), "must be <namespace>/<name>"},
		"no serviceAccount":   {controllers(`[{"requireGrant":true}]`), "must be <namespace>/<name>"},
		"a bare string":       {controllers(`["a/b"]`), "must be {serviceAccount"},
		"requireGrant quoted": {controllers(`[{"serviceAccount":"a/b","requireGrant":"false"}]`), "requireGrant must be true or false"},
		"a misspelt key":      {controllers(`[{"serviceAccount":"a/b","requiregrant":true}]`), "unknown key"},
	} {
		if out, err := helmAgent(t, append(on, c.args...)...); err == nil || !strings.Contains(out, value) {
			t.Errorf("%s: want the schema's failure naming the value, got %v\n%s", name, err, out)
		}
		out, err := helmAgent(t, append(append(on[:len(on):len(on)], "--skip-schema-validation"), c.args...)...)
		if err == nil || !strings.Contains(out, value) || !strings.Contains(out, c.want) {
			t.Errorf("%s, no schema: want a failure with %q, got %v\n%s", name, c.want, err, out)
		}
	}
	// What a schema cannot say.
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"a duplicate": {append(on[:len(on):len(on)], controllers(`[{"serviceAccount":"a/b"},{"serviceAccount":"c/d"},{"serviceAccount":"a/b","requireGrant":true}]`)...), "listed twice"},
		"the gated controller": {append(on[:len(on):len(on)], controllers(`[{"serviceAccount":"argocd-apps/argocd-application-controller"}]`)...),
			"is the gated controller"},
		"the webhook's gated controller": {append(append(on[:len(on):len(on)], "--set", "grantExpiry.argocdUser=system:serviceaccount:a:b"), controllers(`[{"serviceAccount":"a/b"}]`)...),
			"grantExpiry.argocdUser"},
		"the agent": {append(on[:len(on):len(on)], controllers(`[{"serviceAccount":"clearance-system/clearance-argocd-agent"}]`)...),
			"the agent's own service account"},
		"admission off":                  {append(on[:len(on):len(on)], append(controllers(`[{"serviceAccount":"a/b"}]`), "--set", "admission.enabled=false")...), "needs admission.enabled: true"},
		"admission off, no webhook also": {append([]string{"-f", admissionValues, "--set", "admission.enabled=false"}, controllers(`[{"serviceAccount":"a/b"}]`)...), "needs admission.enabled: true"},
	} {
		if out, err := helmAgent(t, c.args...); err == nil || !strings.Contains(out, value) || !strings.Contains(out, c.want) {
			t.Errorf("%s: want a failure naming the value with %q, got %v\n%s", name, c.want, err, out)
		}
	}
}

// The webhook splits --argocd-user on commas while its match condition holds one quoted name: a name that the two would
// read differently is refused, with entries or without.
func TestTheWebhookUserIsOneName(t *testing.T) {
	for _, u := range []string{`"a,b"`, `"o'brien"`, `"a\\b"`, `"a\nb"`} {
		if out, err := helmAgent(t, append([]string{"--set-json", "grantExpiry.argocdUser=" + u}, geOn...)...); err == nil || !strings.Contains(out, "grantExpiry.argocdUser") {
			t.Errorf("%s rendered: %v\n%s", u, err, out)
		}
	}
}

// A webhook image before 0.77.0 reads the list as one name and matches nobody: a tag that says it is one is refused with a
// requireGrant entry. A tag that is not a version, or carries a digest, says nothing and renders.
func TestAdditionalControllersNeedAWebhookThatReadsAList(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	render := func(tag string, args ...string) (string, error) {
		return helmAgent(t, append([]string{"-f", admissionValues, "--set-string", "image.tag=" + tag}, args...)...)
	}
	gated := append(append([]string{}, geOn...), twoControllers...)
	for _, tag := range []string{"v0.76.0", "0.76.0", "v0.76", "v0.9.12", "v0.76.0-rc.1"} {
		if out, err := render(tag, gated...); err == nil || !strings.Contains(out, "additionalApplicationControllers") || !strings.Contains(out, "image.tag is "+tag) {
			t.Errorf("%s: want a failure naming the value and the tag, got %v\n%s", tag, err, out)
		}
	}
	for _, tag := range []string{"", "v0.77.0", "0.77.0", "v0.77.0-rc.1", "v0.100.0", "v1.0.0", "latest", "main-1a2b3c4", "v0.76.0" + digest, "v0.76.0_custom"} {
		if out, err := render(tag, gated...); err != nil {
			t.Errorf("%q was refused: %v\n%s", tag, err, out)
		}
	}
	// Nothing to misread: no entry, no requireGrant entry, or no webhook.
	limitsOnly := controllers(`[{"serviceAccount":"platform-argocd/argocd-application-controller"}]`)
	for name, args := range map[string][]string{"no entry": geOn, "limits only": append(append([]string{}, geOn...), limitsOnly...), "no webhook": twoControllers} {
		if out, err := render("v0.76.0", args...); err != nil {
			t.Errorf("%s: an older tag was refused: %v\n%s", name, err, out)
		}
	}
}
