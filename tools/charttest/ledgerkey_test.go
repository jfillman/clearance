package charttest

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// C-19: ledger.key became a map. The old values (a string ledger.key, ledger.existingSecret) render byte for byte what the
// chart rendered before the change: the golden files are `helm template` of the previous chart over the same values.
func TestOldLedgerKeyValuesRenderTheSameManifests(t *testing.T) {
	for _, c := range []struct {
		golden string
		args   []string
	}{
		{"ledger-key-before-minimal.golden.yaml", []string{"-f", valuesFile("minimal-values.yaml")}},
		{"ledger-key-before-full.golden.yaml", []string{"-f", valuesFile("full-values.yaml")}},
		// A string ledger.key other than the default is the item (file name) in the Secret, as it always was.
		{"ledger-key-before-full-item.golden.yaml", []string{"-f", valuesFile("full-values.yaml"), "--set", "ledger.key=my-item"}},
	} {
		t.Run(c.golden, func(t *testing.T) {
			want, err := os.ReadFile("testdata/" + c.golden)
			if err != nil {
				t.Fatal(err)
			}
			got, err := helm(t, c.args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			if len(want) < 1000 {
				t.Fatal("the golden is empty: the comparison would be vacuous")
			}
			if got != string(want) {
				t.Fatalf("the render differs from the previous chart's (%d bytes against %d)", len(got), len(want))
			}
		})
	}
	// Negative: the comparison can fail (a changed item is a different render).
	got, _ := helm(t, "-f", valuesFile("full-values.yaml"), "--set", "ledger.key=other-item")
	want, _ := os.ReadFile("testdata/ledger-key-before-full.golden.yaml")
	if got == string(want) {
		t.Fatal("a changed key item rendered the same: the golden test cannot fail")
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
	if len(rules) != 1 || get(rules[0], "resources", 0) != "secrets" || len(get(rules[0], "verbs").([]any)) != 2 ||
		get(rules[0], "verbs", 0) != "create" || get(rules[0], "verbs", 1) != "get" || get(rules[0], "apiGroups", 0) != "" {
		t.Errorf("the Role's rules are not exactly create and get on secrets: %v", rules)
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
	// Positive: the minted values render.
	if out, err := helm(t, minted...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
