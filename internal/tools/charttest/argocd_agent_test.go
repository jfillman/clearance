package charttest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const agentChartDir = "../../../charts/clearance-argocd-agent"

// helmAgent renders charts/clearance-argocd-agent over testdata/argocd-agent-values.yaml (example names only) and args.
func helmAgent(t *testing.T, args ...string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, withLegacyDomain(append([]string{"template", "t", agentChartDir, "--namespace", "clearance-system",
		"-f", "testdata/argocd-agent-values.yaml"}, args...))...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return errb.String(), err
	}
	return out.String(), nil
}

func renderAgent(t *testing.T, args ...string) []obj {
	t.Helper()
	text, err := helmAgent(t, args...)
	if err != nil {
		t.Fatalf("helm template %v: %v\n%s", args, err, text)
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var out []obj
	for {
		var o obj
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decoding the render: %v", err)
		}
		if o != nil {
			out = append(out, o)
		}
	}
	return out
}

// decode reads a render's documents into a map keyed by kind and name.
func decodeDocs(t *testing.T, text string) map[string]obj {
	t.Helper()
	out := map[string]obj{}
	dec := yaml.NewDecoder(strings.NewReader(text))
	for {
		var o obj
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decoding a render: %v", err)
		}
		if o == nil {
			continue
		}
		k := fmt.Sprint(o["kind"], "/", get(o, "metadata", "namespace"), "/", get(o, "metadata", "name"))
		if _, dup := out[k]; dup {
			t.Fatalf("%s is rendered twice", k)
		}
		out[k] = o
	}
	return out
}

// An install that does not turn the opt-in on renders what charts/clearance-argocd-agent on main (2b3d6b7, before
// G-ARGO-10c) rendered over the same values: the golden file is that render. The comparison is of the decoded
// documents, not of bytes, because the order of the documents is Helm's and differs between Helm releases (the byte
// comparison, run by hand with Helm v3.21.3, was equal). Both sides are non-empty, so two renders that failed alike
// cannot pass.
func TestTheAgentChartRendersAsBeforeUnlessTheOptInIsOn(t *testing.T) {
	golden, err := os.ReadFile("testdata/argocd-agent-main.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got, err := helmAgent(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	want, have := decodeDocs(t, string(golden)), withoutDomainSetting(decodeDocs(t, got))
	if len(want) < 8 || len(have) < 8 {
		t.Fatalf("a render is empty or not the chart's: golden %d documents, got %d", len(want), len(have))
	}
	for _, k := range []string{"Deployment/<nil>/clearance-argocd-agent", "ClusterRole/<nil>/clearance-argocd-agent", "Role/argocd/clearance-argocd-agent-applications"} {
		if want[k] == nil || have[k] == nil {
			t.Fatalf("%s is missing from a render", k)
		}
	}
	for k, w := range want {
		if h, ok := have[k]; !ok {
			t.Errorf("%s is in main's render and not in the default one", k)
		} else if !reflect.DeepEqual(w, h) {
			t.Errorf("%s differs from main's", k)
		}
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			t.Errorf("%s is in the default render and not in main's", k)
		}
	}
	// Explicitly off is the same as unset.
	off, err := helmAgent(t, "--set", "optIn.enabled=false")
	if err != nil || !reflect.DeepEqual(withoutDomainSetting(decodeDocs(t, off)), have) {
		t.Fatalf("optIn.enabled=false renders differently from the default: %v", err)
	}
	// The comparison can see a difference: with the opt-in on the render is not main's.
	on, err := helmAgent(t, "--set", "optIn.enabled=true")
	if err != nil || reflect.DeepEqual(decodeDocs(t, on), want) {
		t.Fatalf("the opt-in render equals main's, so this comparison proves nothing: %v", err)
	}
	for _, no := range []string{"--optin", "applicationsets", "resourceNames", "watch, patch"} {
		if strings.Contains(got, no) {
			t.Errorf("the default render has %q", no)
		}
	}
}

func verbsOf(rule any) []string {
	var out []string
	l, _ := get(rule, "verbs").([]any)
	for _, v := range l {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

func TestTheOptInsRBACIsTheNarrowestItNeeds(t *testing.T) {
	objs := renderAgent(t, "--set", "optIn.enabled=true")
	d := find(objs, "Deployment", "clearance-argocd-agent")
	args, _ := get(d, "spec", "template", "spec", "containers", 0, "args").([]any)
	var as []string
	for _, a := range args {
		as = append(as, fmt.Sprint(a))
	}
	for _, want := range []string{"--optin", "--optin-plugin-name=clearance", "--optin-deny=clearance,clearance-*,*-clearance",
		"--optin-namespaces=app-web-prod,app-api-prod", "--optin-interval=30s", "--optin-report-every=5m", "--optin-max-grant-bytes=1500000"} {
		if !slices.Contains(as, want) {
			t.Errorf("args %v lack %s", as, want)
		}
	}
	// Cluster scope: the namespaces the operator named, get and patch, and nothing wider.
	cr := find(objs, "ClusterRole", "clearance-argocd-agent")
	var nsRules int
	for _, r := range rulesOf(cr) {
		res, _ := get(r, "resources").([]any)
		if !slices.Contains(res, any("namespaces")) {
			continue
		}
		nsRules++
		v := verbsOf(r)
		names, _ := get(r, "resourceNames").([]any)
		if len(names) == 0 {
			if fmt.Sprint(v) != "[list]" {
				t.Errorf("an unnamed namespaces rule may only list: %v", v)
			}
			continue
		}
		if fmt.Sprint(v) != "[get patch]" || fmt.Sprint(names) != "[app-web-prod app-api-prod]" {
			t.Errorf("namespaces rule: verbs %v names %v; want get and patch on the two named namespaces only", v, names)
		}
	}
	// And the one CRD it reads, get only.
	crd := 0
	for _, r := range rulesOf(cr) {
		if res, _ := get(r, "resources").([]any); slices.Contains(res, any("customresourcedefinitions")) {
			crd++
			if fmt.Sprint(verbsOf(r)) != "[get]" || fmt.Sprint(get(r, "resourceNames")) != "[clearancegrants.clearance.hangar.io]" {
				t.Errorf("the CRD rule: %v", r)
			}
		}
	}
	if crd != 1 {
		t.Errorf("%d CRD rules", crd)
	}
	if nsRules != 2 {
		t.Errorf("%d namespaces rules, want the existing list and the named get/patch", nsRules)
	}
	// Applications: patch is the only write, and only on applications; applicationsets are read.
	role := find(objs, "Role", "clearance-argocd-agent-applications")
	for _, r := range rulesOf(role) {
		res, _ := get(r, "resources").([]any)
		v := verbsOf(r)
		switch fmt.Sprint(res) {
		case "[applications]":
			if fmt.Sprint(v) != "[get list watch patch]" {
				t.Errorf("applications: %v", v)
			}
		case "[applicationsets]":
			if fmt.Sprint(v) != "[get]" {
				t.Errorf("applicationsets: %v", v)
			}
		default:
			t.Errorf("an unexpected rule in the Applications role: %v", r)
		}
	}
	// No rule anywhere grants a Secret, a wildcard, update or create of an Application, or delete of anything but grants.
	for _, o := range objs {
		if o["kind"] != "Role" && o["kind"] != "ClusterRole" {
			continue
		}
		for _, r := range rulesOf(o) {
			res := fmt.Sprint(get(r, "resources"))
			v := verbsOf(r)
			if strings.Contains(res, "secrets") || strings.Contains(res, "*") || slices.Contains(v, "*") {
				t.Errorf("%v: %v", get(o, "metadata", "name"), r)
			}
			if res == "[applications]" && (slices.Contains(v, "update") || slices.Contains(v, "create") || slices.Contains(v, "delete")) {
				t.Errorf("applications: %v", v)
			}
			if slices.Contains(v, "delete") && res != "[clearancegrants]" {
				t.Errorf("delete on %s", res)
			}
		}
	}
}

func TestTheOptInIsRefusedWithoutNamedNamespaces(t *testing.T) {
	text, err := helmAgent(t, "--set", "optIn.enabled=true", "--set", "protectedNamespaces=null")
	if err == nil || !strings.Contains(text, "optIn.enabled needs protectedNamespaces") {
		t.Fatalf("rendered without the namespaces the agent may label: %v\n%s", err, text)
	}
}

func TestTheOptInDenyListIsNotLabSpecific(t *testing.T) {
	b, err := os.ReadFile(agentChartDir + "/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"192.168.", ".local", "hangar-", "hangar_"} {
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, bad) && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				t.Errorf("values.yaml:%d has %q: %s", i+1, bad, l)
			}
		}
	}
	objs := renderAgent(t, "--set", "optIn.enabled=true", "--set", "optIn.denyApplications={}")
	d := find(objs, "Deployment", "clearance-argocd-agent")
	args := fmt.Sprint(get(d, "spec", "template", "spec", "containers", 0, "args"))
	if !strings.Contains(args, "--optin-deny=") || strings.Contains(args, "--optin-deny=clearance") {
		t.Errorf("an empty deny list is passed as empty: %s", args)
	}
}

// scope: cluster (W-41): no per-namespace Roles, one ClusterRole and ClusterRoleBinding for the workload reads, and (opt-in)
// get and patch on Namespaces with no resourceNames. The default scope renders exactly as before (the golden test above).
func TestClusterScopeGrantsTheSameVerbsThroughClusterRoles(t *testing.T) {
	objs := renderAgent(t, "--set", "scope=cluster", "--set", "protectedNamespaces=null", "--set", "optIn.enabled=true")
	for _, o := range objs {
		if o["kind"] == "Role" && get(o, "metadata", "namespace") != "argocd" && get(o, "metadata", "namespace") != nil {
			t.Errorf("cluster scope still renders a per-namespace Role: %v", get(o, "metadata", "name"))
		}
	}
	// The scan ClusterRole has the very rules the per-namespace scan Role has.
	namespaced := renderAgent(t)
	wantRules := rulesOf(find(namespaced, "Role", "clearance-argocd-agent-scan"))
	scan := find(objs, "ClusterRole", "clearance-argocd-agent-scan")
	if len(wantRules) == 0 || !reflect.DeepEqual(rulesOf(scan), wantRules) {
		t.Errorf("the scan ClusterRole's rules differ from the scan Role's:\n%v\n%v", rulesOf(scan), wantRules)
	}
	crb := find(objs, "ClusterRoleBinding", "clearance-argocd-agent-scan")
	if fmt.Sprint(get(crb, "roleRef", "kind"), "/", get(crb, "roleRef", "name")) != "ClusterRole/clearance-argocd-agent-scan" {
		t.Errorf("the scan ClusterRoleBinding: %v", crb)
	}
	// Namespaces: the unnamed list, and get/patch with no resourceNames, and nothing else (no create, update, delete, watch).
	cr := find(objs, "ClusterRole", "clearance-argocd-agent")
	var verbs []string
	for _, r := range rulesOf(cr) {
		if res, _ := get(r, "resources").([]any); slices.Contains(res, any("namespaces")) {
			if get(r, "resourceNames") != nil {
				t.Errorf("a namespaces rule has resourceNames in cluster scope: %v", r)
			}
			verbs = append(verbs, verbsOf(r)...)
		}
	}
	slices.Sort(verbs)
	if fmt.Sprint(verbs) != "[get list patch]" {
		t.Errorf("namespaces verbs %v, want get, list, patch", verbs)
	}
	// The agent's own args: every namespace is configured; the projects limit is unchanged.
	d := find(objs, "Deployment", "clearance-argocd-agent")
	args, _ := get(d, "spec", "template", "spec", "containers", 0, "args").([]any)
	if !slices.Contains(args, any("--optin-namespaces=*")) || !slices.Contains(args, any("--projects=tenants")) {
		t.Errorf("args %v", args)
	}
}

func TestClusterScopeWithoutTheOptInHasNoNamespaceWrite(t *testing.T) {
	objs := renderAgent(t, "--set", "scope=cluster", "--set", "protectedNamespaces=null")
	for _, r := range rulesOf(find(objs, "ClusterRole", "clearance-argocd-agent")) {
		if res, _ := get(r, "resources").([]any); slices.Contains(res, any("namespaces")) && fmt.Sprint(verbsOf(r)) != "[list]" {
			t.Errorf("namespaces rule %v", r)
		}
	}
}

func TestClusterScopeIsRefusedWithAListOrABadValue(t *testing.T) {
	text, err := helmAgent(t, "--set", "scope=cluster")
	if err == nil || !strings.Contains(text, "scope: cluster takes no protectedNamespaces") {
		t.Fatalf("cluster scope rendered with a list: %v\n%s", err, text)
	}
	text, err = helmAgent(t, "--set", "scope=everything")
	if err == nil || !strings.Contains(text, "scope must be namespaces or cluster") {
		t.Fatalf("a bad scope rendered: %v\n%s", err, text)
	}
}

// I-43: the CA is opt-in. With no tls.caConfigMap and no waitJob.caConfigMap the render has no CA mount, setting or flag;
// with them the agent reads CLEARANCE_CA_FILE and tells the wait Job's validator which ConfigMap to expect.
func TestTheAgentChartCAIsOptIn(t *testing.T) {
	off, err := helmAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"CLEARANCE_CA_FILE", "clearance-ca", "wait-ca-configmap"} {
		if strings.Contains(off, s) {
			t.Errorf("CA off but the render has %q", s)
		}
	}
	on, err := helmAgent(t, "--set", "tls.caConfigMap=clearance-ca", "--set", "waitJob.caConfigMap=clearance-ca")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"name: CLEARANCE_CA_FILE, value: /etc/clearance-ca/ca.crt", "--wait-ca-configmap=clearance-ca",
		"mountPath: /etc/clearance-ca, readOnly: true", "items: [{key: ca.crt, path: ca.crt}]"} {
		if !strings.Contains(on, s) {
			t.Errorf("CA on but the render lacks %q", s)
		}
	}
}

// I-59: waitJob.previousImage is opt-in. Unset, the render has no previous-image flag; set, the agent gets it.
func TestTheAgentChartPreviousWaitImageIsOptIn(t *testing.T) {
	off, err := helmAgent(t, "--set", "waitJob.image=registry.example.test/wait@sha256:00")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(off, "wait-previous-image") {
		t.Error("previousImage unset but the render has the flag")
	}
	on, err := helmAgent(t, "--set", "waitJob.image=registry.example.test/wait@sha256:00",
		"--set", "waitJob.previousImage=registry.example.test/wait@sha256:11")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"--wait-image=registry.example.test/wait@sha256:00", "--wait-previous-image=registry.example.test/wait@sha256:11"} {
		if !strings.Contains(on, s) {
			t.Errorf("previousImage set but the render lacks %q", s)
		}
	}
}

// waitExempt is the exempt expression of the rendered clearance-protected-writes policy.
func waitExempt(t *testing.T, docs map[string]obj) string {
	t.Helper()
	vars, _ := get(docs["ValidatingAdmissionPolicy/<nil>/clearance-protected-writes"], "spec", "variables").([]any)
	for _, v := range vars {
		if e, _ := get(v, "expression").(string); get(v, "name") == "exempt" && e != "" {
			return e
		}
	}
	t.Fatal("the render has no exempt expression")
	return ""
}

// The policy's exemption accepts waitJob.image and waitJob.previousImage, as the webhook and the agent do; what the API server
// answers is proven by the policy's envtest suite (providers/argocd/crd/test_admission.py, run_previous_image).
func TestAdmissionPinsThePreviousWaitImage(t *testing.T) {
	const cur, prev = "registry.example.test/wait@sha256:00", "registry.example.test/wait@sha256:11"
	exempt := func(args ...string) string {
		return waitExempt(t, decodeDocs(t, mustHelmAgent(t, append([]string{"-f", admissionValues}, args...)...)))
	}
	const has = "has(variables.waitctr.image) && "
	on := exempt("--set", "waitJob.image="+cur, "--set", "waitJob.previousImage="+prev)
	if !strings.HasPrefix(on, "'"+cur+"' != '' && ") || !strings.Contains(on, has+"variables.waitctr.image in ['"+cur+"', '"+prev+"'] && ") {
		t.Errorf("the exemption does not accept exactly the two images:\n%s", on)
	}
	// Empty: the one image, and no empty string for a container with no image to match.
	off := exempt("--set", "waitJob.image="+cur, "--set", "waitJob.previousImage=")
	if !strings.Contains(off, has+"variables.waitctr.image == '"+cur+"' && ") || strings.Contains(off, "variables.waitctr.image in ") {
		t.Errorf("an empty previousImage is not the single pinned image:\n%s", off)
	}
	// No waitJob.image is no exemption, whatever previousImage is: the Job's part starts with a false conjunct, and
	// the ConfigMap's needs the variable waitmarked, which ends with the same one.
	none := exempt("--set", "waitJob.image=", "--set", "waitJob.previousImage="+prev)
	if !strings.HasPrefix(none, "'' != '' && ") || strings.Contains(none, prev) {
		t.Errorf("previousImage without image opens an exemption:\n%s", none)
	}
	for _, bad := range []string{"registry.example.test/wait'x", "registry.example.test/wait x", `registry.example.test/wait\\x`} {
		out, err := helmAgent(t, "-f", admissionValues, "--set", "waitJob.previousImage="+bad)
		if err == nil || !strings.Contains(out, "waitJob.previousImage has a character") {
			t.Errorf("waitJob.previousImage=%q: want the guard's refusal, got %v", bad, err)
		}
	}
}

// CF-17: waitJob.previousURL reaches the agent. Unset (or empty) the render has no previous-URL flag on the agent and is
// byte-identical to the render that never mentions the value; set, the agent gets the flag.
func TestTheAgentChartPreviousWaitURLIsOptIn(t *testing.T) {
	base := []string{"--set", "waitJob.image=registry.example.test/wait@sha256:00", "--set", "waitJob.url=http://clearance.example.test"}
	off, err := helmAgent(t, base...)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := helmAgent(t, append([]string{"--set", "waitJob.previousURL="}, base...)...)
	if err != nil {
		t.Fatal(err)
	}
	if off != empty {
		t.Error("an empty previousURL changes the render")
	}
	if off == "" || !strings.Contains(off, "--wait-url=http://clearance.example.test") {
		t.Error("the unset render is empty or lacks the wait URL")
	}
	if strings.Contains(off, "--wait-previous-url") {
		t.Error("previousURL unset but the render has the flag")
	}
	on, err := helmAgent(t, append([]string{"--set", "waitJob.previousURL=http://clearance-old.example.test"}, base...)...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(on, "- --wait-previous-url=http://clearance-old.example.test") {
		t.Error("previousURL set but the agent lacks the flag")
	}
}

// withoutAgentPreviousURL drops --wait-previous-url from the agent Deployment's args: CF-17 added that flag (the golden below
// predates it), so with waitJob.previousURL set the agent differs from the 0.66.0 render by that one argument and no other.
func withoutAgentPreviousURL(docs map[string]obj) map[string]obj {
	c, _ := get(docs["Deployment/<nil>/clearance-argocd-agent"], "spec", "template", "spec", "containers", 0).(obj)
	args, _ := c["args"].([]any)
	kept := make([]any, 0, len(args))
	for _, a := range args {
		if s, _ := a.(string); !strings.HasPrefix(s, "--wait-previous-url=") {
			kept = append(kept, a)
		}
	}
	if c != nil {
		c["args"] = kept
	}
	return docs
}

// withoutArgoCDLimits drops what 0.66.0 did not render: the clearance-argocd-limits policy and binding (CF-24 added them;
// TestAdmissionArgoCDLimits covers them), the clearance-protected-namespace ones (TestAdmissionProtectedNamespace) and the
// webhook's rule for a Namespace, the second.
func withoutArgoCDLimits(docs map[string]obj) map[string]obj {
	delete(docs, "ValidatingAdmissionPolicy/<nil>/clearance-argocd-limits")
	delete(docs, "ValidatingAdmissionPolicyBinding/<nil>/clearance-argocd-limits")
	delete(docs, "ValidatingAdmissionPolicy/<nil>/clearance-protected-namespace")
	delete(docs, "ValidatingAdmissionPolicyBinding/<nil>/clearance-protected-namespace")
	if w, ok := get(docs["ValidatingWebhookConfiguration/<nil>/clearance-grant-expiry"], "webhooks", 0).(obj); ok {
		if rules, _ := w["rules"].([]any); len(rules) == 2 {
			w["rules"] = rules[:1]
		}
	}
	return docs
}

// withoutPreviousImagePin puts the policy's image test back to the one 0.66.0 rendered: since then the exemption also accepts
// waitJob.previousImage, which that render's values set (TestAdmissionPinsThePreviousWaitImage covers it), and the
// arguments a plugin with a trusted key adds to the wait Job (the policy's envtest suite covers them), and the wait Job that is no hook.
func withoutPreviousImagePin(docs map[string]obj) map[string]obj {
	withoutTheOrdinaryJob(docs["ValidatingAdmissionPolicy/<nil>/clearance-protected-writes"])
	vars, _ := get(docs["ValidatingAdmissionPolicy/<nil>/clearance-protected-writes"], "spec", "variables").([]any)
	for _, v := range vars {
		if o, _ := v.(obj); o != nil && o["name"] == "exempt" {
			e, _ := o["expression"].(string)
			o["expression"] = previousImagePin.ReplaceAllString(withoutTrustArgs(e), "variables.waitctr.image == '$1' ")
		}
	}
	return docs
}

// withoutTheOrdinaryJob puts a policy's variables back to the hook alone: without the second form of the Job and without its ConfigMap
// (TestTheAdmissionPolicyExemptsTheWait covers both).
func withoutTheOrdinaryJob(policy obj) {
	vars, _ := get(policy, "spec", "variables").([]any)
	var kept []any
	marked := "" // the label test, which the variable waitpod had itself
	for _, v := range vars {
		o, _ := v.(obj)
		e, _ := o["expression"].(string)
		switch o["name"] {
		case "waitreads", "waitdata":
			continue
		case "waitmarked":
			marked = e[:strings.LastIndex(e, "'")]
			marked = marked[:strings.LastIndex(marked, " && '")]
			continue
		case "waitpod":
			e = strings.Replace(e, "variables.waitmarked && ", marked+" && ", 1)
			o["expression"] = ordinaryWaitJob.ReplaceAllString(e, "'argocd.argoproj.io/hook' in variables.ann && $1 && ")
		case "exempt":
			e = strings.TrimRight(strings.TrimSuffix(e, "|| variables.waitdata"), " \n")
			e = strings.Replace(e, " || (variables.waitreads && e.all(k, k in ['name', 'valueFrom']))", "", 1)
			e = waitReadsData.ReplaceAllString(e, "")
			o["expression"] = waitReadsOr.ReplaceAllString(e, "$1")
		}
		kept = append(kept, v)
	}
	if kept != nil {
		policy["spec"].(obj)["variables"] = kept
	}
}

var (
	waitReadsData = regexp.MustCompile(`(?s)\(!variables\.waitreads \|\|.*?env\[2\]\.valueFrom\.configMapKeyRef\.name == variables\.waitctr\.env\[3\]\.valueFrom\.configMapKeyRef\.name\)\) &&\s`)
	// waitReadsOr is a choice between the two forms: what the hook's form has.
	waitReadsOr = regexp.MustCompile(`\(variables\.waitreads \? [^?:]+ : ((?:[^()]|\([^()]*\))+)\)`)
)

var ordinaryWaitJob = regexp.MustCompile(`(?s)\('argocd\.argoproj\.io/hook' in variables\.ann \? (\S+ == 'PreSync') :.*?-sync-\[0-9a-f\]\{10\}\$'\)\)\) &&\s`)

// withoutTrustArgs takes the arguments a plugin with a trusted key adds out of the wait Job's rule.
func withoutTrustArgs(e string) string {
	e = strings.Replace(e, "variables.waitctr.args.size() in [4, 18] &&", "variables.waitctr.args.size() == 4 &&", 1)
	return waitTrustArgs.ReplaceAllString(e, "")
}

var waitTrustArgs = regexp.MustCompile(`(?s)\(variables\.waitctr\.args\.size\(\) == 4 \|\|\s.*?--trusted-key-thumbprints.*?\)\)\) &&\s+`)

var previousImagePin = regexp.MustCompile(`variables\.waitctr\.image in \['([^']+)', 'registry\.invalid/clearance-wait@sha256:1{64}'\] `)

// withoutDryRunCondition takes the condition that lets a dry run through out of the policy and the webhook: 0.66.0 did not have it
// (TestADryRunIsLetThroughWhereArgoCDWrites covers it).
func withoutDryRunCondition(docs map[string]obj) map[string]obj {
	for _, k := range []string{"ValidatingWebhookConfiguration/<nil>/clearance-grant-expiry", "ValidatingAdmissionPolicy/<nil>/clearance-protected-writes"} {
		dropDryRunCondition(docs[k])
	}
	return docs
}

// dropDryRunCondition does that in one document, in place.
func dropDryRunCondition(d obj) {
	hooks, _ := get(d, "webhooks").([]any)
	for _, x := range append(hooks[:len(hooks):len(hooks)], get(d, "spec")) { // a webhook has one entry per key of the namespace label
		o, _ := x.(obj)
		if conds, ok := o["matchConditions"].([]any); ok {
			o["matchConditions"] = slices.DeleteFunc(conds, func(c any) bool { return get(c, "name") == "not-a-dry-run" })
		}
	}
}

// CF-13: waitJob.statusURL is opt-in. Empty, the agent chart renders what 0.66.0 rendered over the same values (the golden
// file is that render, made from the 0.66.0 chart: admission on with every optional pin, the grant-expiry webhook on).
// The comparison is of the decoded documents (Helm's order differs between releases); both sides are non-empty.
func TestWaitJobStatusURLEmptyRendersAsRelease066(t *testing.T) {
	golden, err := os.ReadFile("testdata/argocd-agent-wait-0.66.0.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-f", admissionValues, "--set", "grantExpiry.enabled=true",
		"--set", "waitJob.previousImage=registry.invalid/clearance-wait@sha256:1111111111111111111111111111111111111111111111111111111111111111",
		"--set", "waitJob.hostAlias=10.9.9.9=core.invalid"}
	got := mustHelmAgent(t, args...)
	want, have := decodeDocs(t, string(golden)), withoutDryRunCondition(withoutPreviousImagePin(withoutArgoCDLimits(withoutAgentPreviousURL(withoutDomainSetting(decodeDocs(t, got))))))
	// The one deliberate difference: the grant-expiry webhook configuration no longer carries the version label
	// (TestGrantExpiryWebhookConfigIndependentOfAppVersion). Nothing else of it may differ.
	if l, ok := get(want["ValidatingWebhookConfiguration/<nil>/clearance-grant-expiry"], "metadata", "labels").(obj); ok {
		delete(l, "app.kubernetes.io/version")
	} else {
		t.Fatal("the golden's grant-expiry webhook configuration has no labels")
	}
	for _, k := range []string{"ValidatingAdmissionPolicy/<nil>/clearance-protected-writes", "Deployment/<nil>/clearance-argocd-agent"} {
		if want[k] == nil || have[k] == nil {
			t.Fatalf("%s is missing from a render (golden %d documents, got %d)", k, len(want), len(have))
		}
	}
	if len(want) < 8 || !strings.Contains(string(golden), "--wait-url=") || !strings.Contains(string(golden), "CLEARANCE_URL") {
		t.Fatal("the golden does not carry the wait Job's pins")
	}
	for k, w := range want {
		if h, ok := have[k]; !ok {
			t.Errorf("%s is in the 0.66.0 render and not in this one", k)
		} else if !reflect.DeepEqual(w, h) {
			t.Errorf("%s differs from the 0.66.0 render", k)
		}
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			t.Errorf("%s is in this render and not in 0.66.0's", k)
		}
	}
	if strings.Contains(got, "STATUS_URL") || strings.Contains(got, "wait-status-url") {
		t.Error("waitJob.statusURL is empty but the render mentions it")
	}
	// Explicitly empty is the same as unset.
	if off := mustHelmAgent(t, append(args, "--set", "waitJob.statusURL=")...); !reflect.DeepEqual(withoutDryRunCondition(withoutPreviousImagePin(withoutArgoCDLimits(withoutAgentPreviousURL(withoutDomainSetting(decodeDocs(t, off)))))), have) {
		t.Error("waitJob.statusURL= differs from unset")
	}
}

// CF-13: with waitJob.statusURL set, the agent and the grant-expiry webhook are given the pin and the admission policy pins the
// Job's CLEARANCE_STATUS_URL to it. That a Job with any other value is refused is proven against a real API server by the
// policy's envtest suite (providers/argocd/crd/test_admission.py, run_status).
func TestWaitJobStatusURLIsPinnedByTheAgentTheWebhookAndThePolicy(t *testing.T) {
	const url = "http://clearance-core-status.example.test:8080"
	docs := decodeDocs(t, mustHelmAgent(t, "-f", admissionValues, "--set", "grantExpiry.enabled=true", "--set", "waitJob.statusURL="+url))
	for _, k := range []string{"Deployment/<nil>/clearance-argocd-agent", "Deployment/<nil>/clearance-grant-expiry"} {
		d := docs[k]
		if d == nil {
			t.Fatalf("%s is not rendered", k)
		}
		if a := argsOf(container(t, d)); !slices.Contains(a, "--wait-status-url="+url) {
			t.Errorf("%s args lack --wait-status-url: %v", k, a)
		}
	}
	exempt := waitExempt(t, docs)
	for _, want := range []string{"variables.waitctr.env.size() in (variables.waitreads ? [4, 5] : [2, 3])", "variables.waitctr.env[variables.waitreads ? 4 : 2].name == 'CLEARANCE_STATUS_URL'",
		"variables.waitctr.env[variables.waitreads ? 4 : 2].value == '" + url + "'"} {
		if !strings.Contains(exempt, want) {
			t.Errorf("the exempt expression lacks %q", want)
		}
	}
	// The hook has it after two variables, the ordinary Job after four.
	exempted := exemptOf(t, mustHelmAgent(t, "-f", admissionValues, "--set", "waitJob.statusURL="+url))
	for _, reads := range []bool{false, true} {
		for v, want := range map[string]bool{"": true, url: true, "http://elsewhere.example.test": false} {
			if got := exempted(waitJobObject(t, reads, v)); got != want {
				t.Errorf("reads its change %v, status URL %q: exempt %v, want %v", reads, v, got, want)
			}
		}
	}
	// A character the policy will not embed in an expression is refused at render time, as for the other pins.
	if _, err := helmAgent(t, "-f", admissionValues, "--set", "waitJob.statusURL=http://x'y"); err == nil {
		t.Error("a quote in waitJob.statusURL rendered")
	}
}

func mustHelmAgent(t *testing.T, args ...string) string {
	t.Helper()
	out, err := helmAgent(t, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return out
}

// CF-39: exceptions.ignoreManagers reaches the agent as one --ignore-manager per manager. Unset (or empty) the render has no
// such flag and is byte-identical to the render that never mentions the value.
func TestTheAgentChartIgnoreManagersIsOptIn(t *testing.T) {
	off, err := helmAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := helmAgent(t, "--set-json", "exceptions.ignoreManagers=[]")
	if err != nil {
		t.Fatal(err)
	}
	if off != empty {
		t.Error("an empty ignoreManagers changes the render")
	}
	if strings.Contains(off, "--ignore-manager") {
		t.Error("ignoreManagers unset but the render has the flag")
	}
	on, err := helmAgent(t, "--set-string", `exceptions.ignoreManagers[0]=openshift.io/image-registry-pull-secrets_service-account-controller`,
		"--set-string", "exceptions.ignoreManagers[1]=service-ca-operator")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`- "--ignore-manager=openshift.io/image-registry-pull-secrets_service-account-controller"`, `- "--ignore-manager=service-ca-operator"`} {
		if !strings.Contains(on, want) {
			t.Errorf("render lacks %q", want)
		}
	}
	if _, err := helmAgent(t, "--set", "exceptions.ignoreManagers=oops"); err == nil {
		t.Error("a non-list ignoreManagers is accepted")
	}
}

// CF-39: a whitespace-only manager name is refused by the schema (the agent rejects it too); a release whose stored values
// lack the exceptions map (helm upgrade --reuse-values from an older chart) still renders.
func TestTheAgentChartIgnoreManagersGuards(t *testing.T) {
	if out, err := helmAgent(t, "--set-string", "exceptions.ignoreManagers[0]= "); err == nil {
		t.Errorf("a whitespace-only manager is accepted: %s", out)
	}
	if out, err := helmAgent(t, "--set-json", "exceptions=null"); err != nil || strings.Contains(out, "--ignore-manager") {
		t.Errorf("a missing exceptions map does not render clean: %v", err)
	}
}

// The agent's own metrics are off by default, and a port puts the listener and the container port in step.
func TestTheAgentsMetricsAreOptIn(t *testing.T) {
	render := func(args ...string) string {
		out, err := helmAgent(t, args...)
		if err != nil {
			t.Fatal(err, out)
		}
		return out
	}
	if out := render(); strings.Contains(out, "--metrics-listen") || strings.Contains(out, "name: metrics") {
		t.Error("the agent serves metrics by default")
	}
	if out := render("--set", "metricsListen=:9103"); !strings.Contains(out, "- --metrics-listen=:9103\n") || !strings.Contains(out, "{name: metrics, containerPort: 9103}") {
		t.Error("metricsListen does not set the listener and the port")
	}
	for _, bad := range []string{":http", "9103", ":0", ":70000"} {
		if out, err := helmAgent(t, "--set-string", "metricsListen="+bad); err == nil || !strings.Contains(out, "metricsListen") {
			t.Errorf("%s: %v %q; want a refusal naming metricsListen", bad, err, out)
		}
	}
}

// A release whose stored values are an older chart's (helm upgrade --reuse-values) has no such maps, and still renders.
func TestTheAgentChartRendersWithoutAnOlderChartsMissingMaps(t *testing.T) {
	for _, k := range []string{"trustedKeys", "metricsListen"} {
		if out, err := helmAgent(t, "--set-json", k+"=null"); err != nil {
			t.Errorf("without %s: %v: %s", k, err, out)
		}
	}
}
