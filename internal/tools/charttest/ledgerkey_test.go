package charttest

import (
	"bytes"
	"os/exec"
	"path/filepath"

	"cel.dev/cel-go/cel"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// C-19: ledger.key became a map. The old values (a string ledger.key, ledger.existingSecret) render byte for byte what the
// previous chart renders, both rendered by the same helm.
func TestOldLedgerKeyValuesRenderTheSameManifests(t *testing.T) {
	old := lastRelease
	// The previous chart reads the old setting names, so it renders its own copy of the same values files.
	previous := func(name string, extra ...string) []string {
		return append([]string{"-f", filepath.Join(lastRelease, "ci", name), "--set", "signing.kms="}, extra...)
	}
	for name, c := range map[string]struct{ before, now []string }{
		"minimal": {previous("minimal-values.yaml"), []string{"-f", valuesFile("minimal-values.yaml")}},
		"full":    {previous("full-values.yaml"), []string{"-f", valuesFile("full-values.yaml"), "-f", lastReleaseForeignClusters}},
		// A string ledger.key other than the default is the item (file name) in the Secret, as it always was.
		"full with a key item": {previous("full-values.yaml", "--set", "ledger.key=my-item"), []string{"-f", valuesFile("full-values.yaml"), "-f", lastReleaseForeignClusters, "--set", "ledger.key=my-item"}},
	} {
		t.Run(name, func(t *testing.T) {
			args := c.now
			want, err := helmDir(t, old, c.before...)
			if err != nil {
				t.Fatalf("previous chart: %v\n%s", err, want)
			}
			got, err := helm(t, args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			if len(want) < 1000 {
				t.Fatal("the previous render is empty: the comparison would be vacuous")
			}
			got = withoutDatabaseKeep(t, withoutBackstageDeprecation(withoutStatusService(t, got)))
			if got != want {
				t.Fatalf("the render differs from the previous chart's (%d bytes against %d)", len(got), len(want))
			}
		})
	}
	// Negative: the comparison can fail (a changed item is a different render).
	want, _ := helmDir(t, old, previous("full-values.yaml")...)
	got, _ := helm(t, "-f", valuesFile("full-values.yaml"), "-f", lastReleaseForeignClusters, "--set", "ledger.key=other-item")
	if got == want {
		t.Fatal("a changed key item rendered the same: the comparison cannot fail")
	}
}

// The map form with source file is the old form, renamed: the same manifests.
func TestTheLedgerKeyMapFormIsTheOldFormRenamed(t *testing.T) {
	base := []string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.enabled=true", "--set", "ledger.witnessPolicy=quorum none"}
	old, err := helm(t, append(slices.Clone(base), "--set", "ledger.existingSecret=my-key", "--set", "ledger.key=my-item")...)
	if err != nil {
		t.Fatal(err)
	}
	neu, err := helm(t, append(slices.Clone(base), "--set", "ledger.key.existingSecret=my-key", "--set", "ledger.key.item=my-item")...)
	if err != nil {
		t.Fatal(err)
	}
	if old != neu || !strings.Contains(neu, "/etc/clearance/ledger/my-item") || !strings.Contains(neu, "secretName: my-key") {
		t.Fatal("the map form renders differently from the old form")
	}
}

func TestAMintedLedgerKeyRendersNoKeyMountAndANamespacedRole(t *testing.T) {
	objs := render(t, "-f", valuesFile("minted-values.yaml"))
	assertHardened(t, objs)
	core := find(objs, "Deployment", "t-clearance-core")
	e := env(container(t, core))
	if e["CLEARANCE_LEDGER_KEY_SOURCE"] != "minted" || e["CLEARANCE_LEDGER_KEY_STORE"] != "secret" || e["CLEARANCE_LEDGER_ORIGIN"] != "example-ledger" ||
		e["CLEARANCE_LEDGER_KEY_SECRET_PREFIX"] != "t-clearance-ledger-key" {
		t.Errorf("ledger env %v", e)
	}
	if _, ok := e["CLEARANCE_LEDGER_KEY_FILE"]; ok {
		t.Error("a minted key sets CLEARANCE_LEDGER_KEY_FILE")
	}
	if _, ok := e["CLEARANCE_LEDGER_RETIRED_KEYS_FILE"]; ok {
		t.Error("a minted key sets CLEARANCE_LEDGER_RETIRED_KEYS_FILE")
	}
	for _, v := range get(core, "spec", "template", "spec", "volumes").([]any) {
		if get(v, "name") == "ledger-key" {
			t.Error("a minted key mounts a key Secret")
		}
	}
	for _, m := range get(container(t, core), "volumeMounts").([]any) {
		if get(m, "name") == "ledger-key" {
			t.Error("a minted key has a key mount")
		}
	}
	role := find(objs, "Role", "t-clearance-ledger-key")
	if role == nil || role["apiVersion"] != "rbac.authorization.k8s.io/v1" {
		t.Fatalf("no Role: %v", kinds(objs))
	}
	rules, _ := role["rules"].([]any)
	if len(rules) != 2 || get(rules[0], "resources", 0) != "secrets" || get(rules[0], "verbs", 0) != "create" || len(get(rules[0], "verbs").([]any)) != 1 ||
		get(rules[0], "resourceNames") != nil || get(rules[1], "resources", 0) != "secrets" || get(rules[1], "verbs", 0) != "get" ||
		len(get(rules[1], "verbs").([]any)) != 1 || get(rules[0], "apiGroups", 0) != "" || get(rules[1], "apiGroups", 0) != "" {
		t.Fatalf("the Role's rules are not exactly create on secrets and get on named secrets: %v", rules)
	}
	// get is limited to the key generations' names: it cannot read another Secret (the API's own credential, say).
	names, _ := get(rules[1], "resourceNames").([]any)
	if len(names) != 16 || names[0] != "t-clearance-ledger-key-1" || names[15] != "t-clearance-ledger-key-16" {
		t.Fatalf("get is limited to %v", names)
	}
	for _, n := range names {
		if !strings.HasPrefix(n.(string), "t-clearance-ledger-key-") {
			t.Errorf("get may read %v", n)
		}
	}
	rb := find(objs, "RoleBinding", "t-clearance-ledger-key")
	subjects, _ := get(rb, "subjects").([]any)
	if rb == nil || get(rb, "roleRef", "kind") != "Role" || len(subjects) != 1 || get(subjects[0], "kind") != "ServiceAccount" ||
		get(subjects[0], "name") != "t-clearance-core" || get(subjects[0], "namespace") != "clearance" {
		t.Errorf("the RoleBinding: %v", rb)
	}
	for _, o := range objs { // nothing cluster-scoped is added for the key
		if (o["kind"] == "ClusterRole" || o["kind"] == "ClusterRoleBinding") && strings.Contains(get(o, "metadata", "name").(string), "ledger") {
			t.Errorf("a cluster-scoped %s for the ledger key", o["kind"])
		}
	}
	// Negative: the file source renders no Role, and the ledger off renders nothing of the key.
	for name, args := range map[string][]string{
		"the file source": {"-f", valuesFile("full-values.yaml")},
		"the ledger off":  {"-f", valuesFile("minimal-values.yaml")},
	} {
		for _, o := range render(t, args...) {
			if o["kind"] == "Role" && strings.Contains(get(o, "metadata", "name").(string), "ledger-key") {
				t.Errorf("%s renders the key Role", name)
			}
		}
	}
}

func TestTheLedgerKeyRefusals(t *testing.T) {
	on := []string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.enabled=true", "--set", "ledger.witnessPolicy=quorum none"}
	minted := append(slices.Clone(on), "--set", "ledger.key.source=minted")
	cases := map[string]struct {
		args []string
		want string
	}{
		"minted with a key Secret":      {append(slices.Clone(minted), "--set", "ledger.key.existingSecret=k"), "key table is the one source of truth"},
		"minted with the old Secret":    {append(slices.Clone(minted), "--set", "ledger.existingSecret=k"), "key table is the one source of truth"},
		"minted with retired keys":      {append(slices.Clone(minted), "--set", "ledger.retiredKeys=x"), "key table is the one source of truth"},
		"a string key with no Secret":   {append(slices.Clone(on), "--set", "ledger.key=item"), "ledger.key.existingSecret"}, // a string with no Secret: the file source needs one
		"minted with another store":     {append(slices.Clone(minted), "--set", "ledger.key.store=kms"), "ledger.key.store is secret"},
		"file with a store":             {append(slices.Clone(on), "--set", "ledger.key.existingSecret=k", "--set", "ledger.key.store=secret"), "go with ledger.key.source minted"},
		"file with an origin":           {append(slices.Clone(on), "--set", "ledger.key.existingSecret=k", "--set", "ledger.key.origin=x"), "go with ledger.key.source minted"},
		"an unknown source":             {append(slices.Clone(on), "--set", "ledger.key.source=generated"), "file or minted"},
		"file with no Secret":           {on, "ledger.key.existingSecret"},
		"minted, ledger off":            {[]string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.key.source=minted"}, "need ledger.enabled"},
		"a store with the ledger off":   {[]string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.key.store=secret"}, "need ledger.enabled"},
		"an origin with the ledger off": {[]string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.key.origin=x"}, "need ledger.enabled"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, c.args...)
			if err == nil || !strings.Contains(out, c.want) {
				t.Fatalf("want a refusal naming %q: err %v\n%s", c.want, err, out)
			}
		})
	}
	// generations bounds the readable names; with the file source it is refused.
	for _, g := range []string{"1001", "-1"} {
		if _, err := helm(t, append(slices.Clone(minted), "--set", "ledger.key.generations="+g)...); err == nil {
			t.Errorf("generations %s rendered", g)
		}
	}
	if out, err := helm(t, append(slices.Clone(on), "--set", "ledger.key.existingSecret=k", "--set", "ledger.key.generations=4")...); err == nil || !strings.Contains(out, "go with ledger.key.source minted") {
		t.Errorf("generations with the file source: %v %s", err, out)
	}
	if out, err := helm(t, append(slices.Clone(minted), "--set", "ledger.key.generations=4")...); err != nil || strings.Count(out, "t-clearance-ledger-key-4") < 1 || strings.Contains(out, "t-clearance-ledger-key-5\"") {
		t.Errorf("four generations: %v", err)
	}
	// Positive: the minted values render.
	if out, err := helm(t, minted...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// C-20: the rotation settings reach the core as environment; unset they add only the generations bound (the Role's reach).
func TestTheLedgerKeyRotationSettings(t *testing.T) {
	e := env(container(t, find(render(t, "-f", valuesFile("minted-values.yaml")), "Deployment", "t-clearance-core")))
	if e["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"] != "30m" || e["CLEARANCE_LEDGER_KEY_MAX_AGE"] != "8760h" {
		t.Errorf("the minted example's rotation settings: %v", e)
	}
	e = env(container(t, find(render(t, "-f", valuesFile("minted-values.yaml"), "--set", "ledger.key.rotationLead=", "--set", "ledger.key.maxAge="), "Deployment", "t-clearance-core")))
	if e["CLEARANCE_LEDGER_KEY_GENERATIONS"] != "16" {
		t.Errorf("the generations bound is %q, want the Role's 16", e["CLEARANCE_LEDGER_KEY_GENERATIONS"])
	}
	for _, k := range []string{"CLEARANCE_LEDGER_KEY_ROTATION_LEAD", "CLEARANCE_LEDGER_KEY_MAX_AGE"} {
		if _, ok := e[k]; ok {
			t.Errorf("%s is set by default: the core's defaults (10m lead, never) apply", k)
		}
	}
	set := render(t, "-f", valuesFile("minted-values.yaml"), "--set", "ledger.key.rotationLead=30m", "--set", "ledger.key.maxAge=8760h", "--set", "ledger.key.generations=4")
	e = env(container(t, find(set, "Deployment", "t-clearance-core")))
	if e["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"] != "30m" || e["CLEARANCE_LEDGER_KEY_MAX_AGE"] != "8760h" || e["CLEARANCE_LEDGER_KEY_GENERATIONS"] != "4" {
		t.Errorf("the rotation env: %v", e)
	}
	// Negatives: with the file source, or the ledger off, each would silently do nothing.
	file := []string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.enabled=true", "--set", "ledger.witnessPolicy=quorum none", "--set", "ledger.key.existingSecret=k"}
	for _, s := range []string{"ledger.key.rotationLead=30m", "ledger.key.maxAge=8760h"} {
		if out, err := helm(t, append(slices.Clone(file), "--set", s)...); err == nil || !strings.Contains(out, "go with ledger.key.source minted") {
			t.Errorf("%s with the file source: %v %s", s, err, out)
		}
		if out, err := helm(t, "-f", valuesFile("minimal-values.yaml"), "--set", s); err == nil || !strings.Contains(out, "need ledger.enabled") {
			t.Errorf("%s with the ledger off: %v %s", s, err, out)
		}
	}
}

// ledger.key.denyTokenSecrets renders a cluster-scoped admission policy that denies the core's ServiceAccount a token Secret;
// it is off unless asked for, and refused where it would do nothing.
func TestTheTokenSecretDenyPolicy(t *testing.T) {
	for _, o := range render(t, "-f", valuesFile("minted-values.yaml")) {
		if strings.HasPrefix(o["kind"].(string), "ValidatingAdmissionPolicy") {
			t.Fatalf("a %s renders by default", o["kind"])
		}
	}
	objs := render(t, "-f", valuesFile("minted-values.yaml"), "--set", "ledger.key.denyTokenSecrets=true")
	var pol, bind obj
	for _, o := range objs {
		switch o["kind"] {
		case "ValidatingAdmissionPolicy":
			pol = o
		case "ValidatingAdmissionPolicyBinding":
			bind = o
		}
	}
	if pol == nil || bind == nil {
		t.Fatalf("policy %v binding %v", pol != nil, bind != nil)
	}
	name := get(pol, "metadata", "name")
	cond := fmt.Sprint(get(pol, "spec", "matchConditions", 0, "expression"))
	val := fmt.Sprint(get(pol, "spec", "validations", 0, "expression"))
	if get(bind, "spec", "policyName") != name || get(bind, "spec", "validationActions", 0) != "Deny" ||
		get(bind, "spec", "matchResources", "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "clearance" {
		t.Errorf("binding %v", bind["spec"])
	}
	// Only CREATE of secrets, only by the core's own ServiceAccount, and every field is has()-guarded.
	if fmt.Sprint(get(pol, "spec", "matchConstraints", "resourceRules", 0, "operations")) != "[CREATE]" ||
		fmt.Sprint(get(pol, "spec", "matchConstraints", "resourceRules", 0, "resources")) != "[secrets]" {
		t.Errorf("rules %v", get(pol, "spec", "matchConstraints"))
	}
	for _, want := range []string{"has(request.userInfo)", "has(request.userInfo.username)", "== 'system:serviceaccount:clearance:t-clearance-core'"} {
		if !strings.Contains(cond, want) {
			t.Errorf("matchCondition %q lacks %q", cond, want)
		}
	}
	if !strings.Contains(val, "has(object.type)") || !strings.Contains(val, "kubernetes.io/service-account-token") {
		t.Errorf("validation %q", val)
	}
	// The expressions COMPILE as CEL (a render-only test cannot see an invalid has()), and behave: the core's create of a token
	// Secret is denied, anything else is allowed, and a request missing any field is neither an error nor a match.
	env, err := cel.NewEnv(cel.Variable("request", cel.DynType), cel.Variable("object", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	prog := func(expr string) cel.Program {
		t.Helper()
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("%q does not compile: %v", expr, iss.Err())
		}
		if ast.OutputType() != cel.BoolType {
			t.Fatalf("%q is not a bool", expr)
		}
		p, err := env.Program(ast)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	eval := func(p cel.Program, req, object map[string]any) bool {
		t.Helper()
		out, _, err := p.Eval(map[string]any{"request": req, "object": object})
		if err != nil {
			t.Fatalf("evaluating over %v %v: %v", req, object, err)
		}
		return out.Value().(bool)
	}
	match, allow := prog(cond), prog(val)
	core := map[string]any{"userInfo": map[string]any{"username": "system:serviceaccount:clearance:t-clearance-core"}}
	if !eval(match, core, nil) || eval(match, map[string]any{"userInfo": map[string]any{"username": "system:serviceaccount:clearance:other"}}, nil) ||
		eval(match, map[string]any{"userInfo": map[string]any{}}, nil) || eval(match, map[string]any{}, nil) {
		t.Error("the match condition does not select exactly the core's ServiceAccount, without an error on a missing field")
	}
	if eval(allow, core, map[string]any{"type": "kubernetes.io/service-account-token"}) || !eval(allow, core, map[string]any{"type": "Opaque"}) ||
		!eval(allow, core, map[string]any{}) {
		t.Error("the validation does not deny exactly a service-account-token Secret")
	}
	// Negative: the compile check fails on an unguarded or invalid has(), the mistake a render cannot show.
	if _, iss := env.Compile("!(has(object) && has(object.type))"); iss.Err() == nil {
		t.Error("has(object) compiled: this test cannot catch the invalid form")
	}
	// Negative: where the key is not minted, or the ledger is off, the setting is refused.
	for name, args := range map[string][]string{
		"the file source": {"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.enabled=true", "--set", "ledger.witnessPolicy=quorum none",
			"--set", "ledger.key.existingSecret=k", "--set", "ledger.key.denyTokenSecrets=true"},
		"the ledger off": {"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.key.denyTokenSecrets=true"},
	} {
		if _, err := helm(t, args...); err == nil {
			t.Errorf("%s: denyTokenSecrets rendered", name)
		}
	}
}

// The cluster-scoped policy's name carries a hash of an unambiguous namespace/release encoding: pairs whose joined names are
// the same do not collide, and a name stays within 63 characters.
func TestTheTokenSecretPolicyNamesDoNotCollide(t *testing.T) {
	policyName := func(release, ns string) string {
		t.Helper()
		bin, err := exec.LookPath("helm")
		if err != nil {
			t.Skip("helm is not on PATH")
		}
		var out, errb bytes.Buffer
		cmd := exec.Command(bin, withLegacyDomain([]string{"template", release, chartDir, "--namespace", ns, "-f", valuesFile("minted-values.yaml"), "--set", "ledger.key.denyTokenSecrets=true"})...)
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v\n%s", err, errb.String())
		}
		for _, d := range decodeDocs(t, out.String()) {
			if d["kind"] == "ValidatingAdmissionPolicy" {
				n := get(d, "metadata", "name").(string)
				if len(n) > 63 {
					t.Errorf("%q is over 63 characters", n)
				}
				return n
			}
		}
		t.Fatal("no policy")
		return ""
	}
	a, b := policyName("service", "team-prod"), policyName("prod-service", "team")
	if a == b {
		t.Fatalf("team-prod/service and team/prod-service share the policy name %q", a)
	}
	long := policyName("a-release-with-a-rather-long-name-indeed", "a-namespace-with-a-rather-long-name-indeed")
	if long == a || len(long) > 63 {
		t.Errorf("%q", long)
	}
}

func TestRequireWitnessAtStart(t *testing.T) {
	const name = "CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START"
	e := env(container(t, find(render(t, "-f", valuesFile("full-values.yaml")), "Deployment", "t-clearance-core")))
	if v, ok := e[name]; ok {
		t.Errorf("by default the chart sets %s=%s", name, v)
	}
	e = env(container(t, find(render(t, "-f", valuesFile("full-values.yaml"), "--set", "ledger.requireWitnessAtStart=true"), "Deployment", "t-clearance-core")))
	if e[name] != "true" {
		t.Errorf("%s is %q", name, e[name])
	}
	out, err := helm(t, "-f", valuesFile("minimal-values.yaml"), "--set", "ledger.requireWitnessAtStart=true")
	if err == nil || !strings.Contains(out, "ledger.requireWitnessAtStart needs ledger.enabled") {
		t.Errorf("with the ledger off: %v\n%s", err, out)
	}
}

// docs/backup.md, When the records are gone for good: the settings that must go when the ledger is turned off, and the ones
// that can stay.
func TestTurningTheLedgerOff(t *testing.T) {
	stay := []string{"-f", valuesFile("full-values.yaml"), "--set", "ledger.enabled=false"} // the witness policy, retired keys, intervals and the key's Secret stay
	for name := range env(container(t, find(render(t, stay...), "Deployment", "t-clearance-core"))) {
		if strings.HasPrefix(name, "CLEARANCE_LEDGER_") {
			t.Errorf("the ledger is off and the chart sets %s", name)
		}
	}
	off := []string{"-f", valuesFile("minimal-values.yaml"), "--set", "ledger.enabled=false"}
	for _, set := range []string{"ledger.requireWitnessAtStart=true", "ledger.key.source=minted", "ledger.key.store=secret", "ledger.key.origin=x", "ledger.key.generations=3",
		"ledger.key.denyTokenSecrets=true", "ledger.key.rotationLead=1h", "ledger.key.maxAge=720h", "sync.send.url=https://receiver.example.test",
		"sync.send.enabled=true,sync.send.url=https://receiver.example.test,sync.send.stream=a,sync.send.audience=b"} {
		if out, err := helm(t, append(slices.Clone(off), "--set", set)...); err == nil || !strings.Contains(out, "ledger.enabled") && !strings.Contains(out, "sync.send.enabled") {
			t.Errorf("%s with the ledger off: %v\n%.300s", set, err, out)
		}
	}
}
