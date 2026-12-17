package gate_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// clusterObj is a cluster-scoped object (no namespace) of apiVersion.
func clusterObj(apiVersion, kind, name, op string, fields []string) map[string]any {
	o := obj(kind, name, op, fields, nil, apiVersion)
	o["namespace"] = ""
	return o
}

func hasRule(c *gate.Change, rule string) bool {
	return slices.ContainsFunc(c.Reasons, func(r gate.Reason) bool { return r.Rule == rule })
}

// OS-4: every OpenShift, OpenShift AI, GPU and KServe kind maps to its tier, class and rule.
func TestPlatformKindsTierClassAndRule(t *testing.T) {
	const (
		ocpCfg = "config.openshift.io/v1"
		mc     = "machineconfiguration.openshift.io/v1"
		olm    = "operators.coreos.com/v1alpha1"
		olmV1  = "operators.coreos.com/v1"
		kserve = "serving.kserve.io/v1beta1"
	)
	for _, tc := range []struct {
		apiVersion, kind string
		namespaced       bool
		tier             int
		classes          []string
	}{
		{ocpCfg, "ClusterVersion", false, 3, []string{"availability"}},
		{ocpCfg, "APIServer", false, 3, []string{"security-boundary"}},
		{ocpCfg, "OAuth", false, 3, []string{"privilege"}},
		{ocpCfg, "Authentication", false, 3, []string{"privilege"}},
		{ocpCfg, "Proxy", false, 3, []string{"security-boundary"}},
		{ocpCfg, "Network", false, 3, []string{"availability", "security-boundary"}},
		{ocpCfg, "Image", false, 3, []string{"security-boundary"}},
		{ocpCfg, "Ingress", false, 3, []string{"availability", "security-boundary"}},
		{mc, "MachineConfig", false, 3, []string{"availability", "security-boundary"}},
		{mc, "MachineConfigPool", false, 3, []string{"availability"}},
		{mc, "KubeletConfig", false, 3, []string{"availability"}},
		{"security.openshift.io/v1", "SecurityContextConstraints", false, 3, []string{"privilege"}},
		{olm, "Subscription", true, 3, []string{"availability", "privilege"}},
		{olm, "InstallPlan", true, 3, []string{"availability", "privilege"}},
		{olm, "CatalogSource", true, 3, []string{"availability", "privilege"}},
		{olmV1, "OperatorGroup", true, 3, []string{"availability", "privilege"}},
		{olm, "ClusterServiceVersion", true, 3, []string{"availability", "privilege"}},
		{"apiextensions.k8s.io/v1", "CustomResourceDefinition", false, 3, []string{"availability"}},
		{"datasciencecluster.opendatahub.io/v1", "DataScienceCluster", false, 3, []string{"availability"}},
		{"dscinitialization.opendatahub.io/v1", "DSCInitialization", false, 3, []string{"availability"}},
		{"nvidia.com/v1", "ClusterPolicy", false, 3, []string{"availability"}},
		{kserve, "InferenceService", true, 2, []string{"model-change"}},
		{kserve, "ServingRuntime", true, 2, []string{"model-change"}},
		{kserve, "ClusterServingRuntime", false, 2, []string{"model-change"}},
		{"serving.kserve.io/v1alpha1", "InferenceGraph", true, 2, []string{"model-change"}},
		{"serving.kserve.io/v1alpha1", "LLMInferenceService", true, 2, []string{"model-change"}},
		{"serving.kserve.io/v1alpha1", "LLMInferenceServiceConfig", true, 2, []string{"model-change"}},
		{"route.openshift.io/v1", "Route", true, 2, []string{"availability", "security-boundary"}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			o := clusterObj(tc.apiVersion, tc.kind, "x", "changed", []string{"/spec/x"})
			if tc.namespaced {
				o = obj(tc.kind, "x", "changed", []string{"/spec/x"}, nil, tc.apiVersion)
			}
			f := newGate(t)
			c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
			if c.Tier != tc.tier || !slices.Equal(c.OperationalClasses, tc.classes) {
				t.Fatalf("tier %d classes %v, want %d %v", c.Tier, c.OperationalClasses, tc.tier, tc.classes)
			}
			if !hasRule(c, "kind:"+tc.kind) {
				t.Fatalf("no kind:%s rule in %v", tc.kind, c.Reasons)
			}
			if tc.kind == "InferenceService" && !hasRule(c, "kind:InferenceService") {
				t.Fatal("rule missing")
			}
		})
	}
}

// Negative: Kyverno's and the GPU operator's ClusterPolicy are told apart by group.
func TestTwoClusterPolicyKindsHaveTheirOwnClasses(t *testing.T) {
	f := newGate(t)
	kyverno := f.register(t, "ci", change(map[string]any{"objects": objs(clusterObj("kyverno.io/v1", "ClusterPolicy", "p", "changed", []string{"/spec"}))}))
	f = newGate(t)
	nvidia := f.register(t, "ci", change(map[string]any{"objects": objs(clusterObj("nvidia.com/v1", "ClusterPolicy", "gpu", "changed", []string{"/spec"}))}))
	if !slices.Equal(kyverno.OperationalClasses, []string{"security-boundary"}) {
		t.Fatalf("kyverno ClusterPolicy: %v", kyverno.OperationalClasses)
	}
	if !slices.Equal(nvidia.OperationalClasses, []string{"availability"}) {
		t.Fatalf("nvidia ClusterPolicy: %v", nvidia.OperationalClasses)
	}
	if kyverno.Tier != 3 || nvidia.Tier != 3 {
		t.Fatalf("tiers %d %d, want 3 3 (the bare kind keeps its meaning)", kyverno.Tier, nvidia.Tier)
	}
}

// Negative: a kind that shares a name with a platform kind in another group takes no platform meaning.
func TestPlatformKindNamesAreMatchedByGroup(t *testing.T) {
	for _, tc := range []struct{ apiVersion, kind string }{
		{"example.com/v1", "Route"}, {"example.com/v1", "Network"}, {"example.com/v1", "Subscription"},
		{"example.com/v1", "InferenceService"}, {"v1", "Image"},
	} {
		f := newGate(t)
		c := f.register(t, "ci", change(map[string]any{"objects": objs(obj(tc.kind, "x", "changed", []string{"/spec/x"}, nil, tc.apiVersion))}))
		if c.Tier != 2 || !slices.Equal(c.OperationalClasses, []string{"availability"}) {
			t.Fatalf("%s/%s: tier %d classes %v, want the unknown-kind default 2 availability", tc.apiVersion, tc.kind, c.Tier, c.OperationalClasses)
		}
	}
}

func TestGPURequestIsTier2Capacity(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", change(map[string]any{"objects": objs(obj("Deployment", "m", "changed",
		[]string{"/spec/template/spec/containers/0/resources/limits/nvidia.com~1gpu"}, nil, "apps/v1"))}))
	if c.Tier != 2 || !hasRule(c, "capacity:nvidia.com/gpu") || !slices.Equal(c.OperationalClasses, []string{"availability"}) {
		t.Fatalf("tier %d classes %v reasons %v", c.Tier, c.OperationalClasses, c.Reasons)
	}
}

func inferenceService(fields []string, values []any) map[string]any {
	o := obj("InferenceService", "llm", "changed", fields, nil, "serving.kserve.io/v1beta1")
	if values != nil {
		o["values"] = values
	}
	return o
}

// Done-when: a storageUri change's reason names the old and new values.
func TestStorageURIChangeReasonNamesOldAndNew(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", change(map[string]any{"objects": objs(inferenceService(
		[]string{"/spec/predictor/model/storageUri"},
		[]any{map[string]any{"field": "/spec/predictor/model/storageUri", "from": "s3://models/llama/v1", "to": "https://user:secret@models.example/llama/v2"}}))}))
	if c.Tier != 2 || !slices.Equal(c.OperationalClasses, []string{"model-change"}) {
		t.Fatalf("tier %d classes %v", c.Tier, c.OperationalClasses)
	}
	var got string
	for _, r := range c.Reasons {
		if r.Rule == "model-change" {
			got = r.Subject
		}
	}
	for _, want := range []string{`model changed from "s3://models/llama/v1" to "https://REDACTED@models.example/llama/v2"`, "storageUri"} {
		if !strings.Contains(got, want) {
			t.Fatalf("reason %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "secret") {
		t.Fatalf("reason leaks credentials: %q", got)
	}
}

func TestAddedInferenceServiceReasonSaysWhatTheModelIs(t *testing.T) {
	f := newGate(t)
	o := inferenceService(nil, []any{map[string]any{"field": "/spec/predictor/model/storageUri", "from": "", "to": "s3://models/llama/v2"}})
	o["op"] = "added"
	c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
	var got []string
	for _, r := range c.Reasons {
		if r.Rule == "model-change" {
			got = append(got, r.Subject)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], `model is "s3://models/llama/v2" (/spec/predictor/model/storageUri)`) || strings.Contains(got[0], "changed") {
		t.Fatalf("reasons %q", got)
	}
	// With no values an added InferenceService keeps only its kind reason.
	o2 := inferenceService(nil, nil)
	o2["op"] = "added"
	c = f.register(t, "ci", change(map[string]any{"objects": objs(o2)}))
	if hasRule(c, "model-change") {
		t.Fatalf("a model reason without values: %v", c.Reasons)
	}
}

func TestRuntimeAndFormatChangesAreModelChangesWithoutValues(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", change(map[string]any{"objects": objs(inferenceService(
		[]string{"/spec/predictor/model/runtime", "/spec/predictor/model/modelFormat/name", "/spec/predictor/minReplicas"}, nil))}))
	n := 0
	for _, r := range c.Reasons {
		if r.Rule == "model-change" {
			n++
			if !strings.Contains(r.Subject, "model changed (") {
				t.Fatalf("reason %q", r.Subject)
			}
		}
	}
	if n != 2 {
		t.Fatalf("%d model-change reasons, want 2 (runtime, modelFormat): %v", n, c.Reasons)
	}
}

func TestUnknownClusterScopedKindTier(t *testing.T) {
	body := func() map[string]any {
		return change(map[string]any{"objects": objs(clusterObj("example.com/v1", "Widget", "w", "changed", []string{"/spec/x"}))})
	}
	f := newGate(t)
	if c := f.register(t, "ci", body()); c.Tier != 2 {
		t.Fatalf("default: tier %d, want 2 (today's behaviour)", c.Tier)
	}
	f = newGate(t)
	f.svc.Policy.UnknownClusterTier = 3
	c := f.register(t, "ci", body())
	if c.Tier != 3 || !hasRule(c, "cluster-scoped:unknown-kind") {
		t.Fatalf("setting 3: tier %d reasons %v", c.Tier, c.Reasons)
	}
	// A namespaced unknown kind and a known cluster-scoped kind are not moved by the setting.
	f = newGate(t)
	f.svc.Policy.UnknownClusterTier = 3
	c = f.register(t, "ci", change(map[string]any{"objects": objs(obj("Widget", "w", "changed", []string{"/spec/x"}, nil, "example.com/v1"))}))
	if c.Tier != 2 {
		t.Fatalf("namespaced unknown kind: tier %d, want 2", c.Tier)
	}
}

// A URL's credentials sent in objects[].values are not kept: not in the stored row, not in a read of the change, not in
// the reason, whatever the client sent and for changed and added objects alike.
func TestModelValueCredentialsAreNotStored(t *testing.T) {
	const pw = "hunter2secret"
	raw := "https://user:" + pw + "@models.example/llama/v2"
	for _, op := range []string{"changed", "added"} {
		t.Run(op, func(t *testing.T) {
			f := newGate(t)
			from := "s3://models/llama/v1"
			if op == "added" {
				from = ""
			}
			o := inferenceService(nil, []any{map[string]any{"field": "/spec/predictor/model/storageUri", "from": from, "to": raw}})
			o["op"] = op
			if op == "changed" {
				o["fields"] = []string{"/spec/predictor/model/storageUri"}
			}
			c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
			row, err := f.st.Change(f.ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			shown, _ := json.Marshal(c)
			read, _ := json.Marshal(f.get(t, c.ID))
			for name, b := range map[string][]byte{"stored row": row.Record, "registered view": shown, "read view": read} {
				if strings.Contains(string(b), pw) {
					t.Errorf("%s holds the credentials: %s", name, b)
				}
				if !strings.Contains(string(b), "https://REDACTED@models.example/llama/v2") {
					t.Errorf("%s lacks the redacted value: %s", name, b)
				}
			}
			for _, r := range f.records(t, "") {
				if b, _ := json.Marshal(r); strings.Contains(string(b), pw) {
					t.Errorf("a record holds the credentials: %s", b)
				}
			}
		})
	}
}

// A refused request does not echo a value in its error.
func TestRefusedValueDoesNotEchoCredentials(t *testing.T) {
	f := newGate(t)
	o := inferenceService(nil, []any{map[string]any{"field": "/spec/predictor/model/storageUri", "to": "https://u:pw123456@h/" + strings.Repeat("x", 600)}})
	o["op"] = "added"
	_, err := f.svc.Register(f.ctx, principals["ci"], change(map[string]any{"objects": objs(o)}))
	if err == nil || strings.Contains(err.Error(), "pw123456") {
		t.Fatalf("err %v", err)
	}
}

// A change stored before the fix, with a raw value in its row, is the same change when registered again (its id does
// not take the values), and a read of it shows no credentials.
func TestChangeStoredBeforeTheFixRegistersAgainAndIsRedactedOnRead(t *testing.T) {
	f := newGate(t)
	o := inferenceService(nil, []any{map[string]any{"field": "/spec/predictor/model/storageUri", "from": "", "to": "https://u:pw123456@h/m"}})
	o["op"] = "added"
	body := change(map[string]any{"objects": objs(o)})
	first := f.register(t, "ci", body)
	row, _ := f.st.Change(f.ctx, first.ID)
	old := strings.ReplaceAll(string(row.Record), "https://REDACTED@h/m", "https://u:pw123456@h/m")
	if old == string(row.Record) {
		t.Fatal("the row holds no value to make raw")
	}
	var c gate.Change
	if err := json.Unmarshal([]byte(old), &c); err != nil {
		t.Fatal(err)
	}
	f.seed(t, &c)
	again := f.register(t, "ci", body)
	if again.ID != first.ID {
		t.Fatalf("registered again as %s, not %s", again.ID, first.ID)
	}
	if b, _ := json.Marshal(f.get(t, first.ID)); strings.Contains(string(b), "pw123456") {
		t.Fatalf("a read shows the credentials: %s", b)
	}
}

// A change whose only difference is a login or a signed query still holds, with the field named and no "X to X".
func TestModelChangeOfOnlyTheHiddenPartStillHolds(t *testing.T) {
	f := newGate(t)
	o := inferenceService([]string{"/spec/predictor/model/storageUri"}, []any{map[string]any{"field": "/spec/predictor/model/storageUri",
		"from": "https://host/m?sig=REDACTED", "to": "https://host/m?sig=REDACTED"}})
	c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
	var got []string
	for _, r := range c.Reasons {
		if r.Rule == "model-change" {
			got = append(got, r.Subject)
		}
	}
	if c.Tier != 2 || len(got) != 1 || !strings.Contains(got[0], "only a part of the address that is not shown differs (/spec/predictor/model/storageUri)") ||
		strings.Contains(got[0], "changed from") {
		t.Fatalf("tier %d reasons %q", c.Tier, got)
	}
}

// The client redacts, then the core does: the second pass changes nothing.
func TestRedactionByTheClientAndThenTheCoreIsStable(t *testing.T) {
	f := newGate(t)
	o := inferenceService(nil, []any{map[string]any{"field": "/spec/predictor/model/storageUri", "to": "https://REDACTED@host/m?sig=REDACTED"}})
	o["op"] = "added"
	c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
	if v := c.Objects[0].Values; len(v) != 1 || v[0].To != "https://REDACTED@host/m?sig=REDACTED" {
		t.Fatalf("%+v", v)
	}
}

// A signed query sent to the core is not stored or read back.
func TestModelValueQueryIsNotStored(t *testing.T) {
	f := newGate(t)
	o := inferenceService(nil, []any{map[string]any{"field": "/spec/predictor/model/storageUri", "to": "https://host/m?sig=topsecretsig&se=2030"}})
	o["op"] = "added"
	c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
	row, _ := f.st.Change(f.ctx, c.ID)
	if strings.Contains(string(row.Record), "topsecretsig") || !strings.Contains(string(row.Record), "sig=REDACTED") || !strings.Contains(string(row.Record), "se=REDACTED") {
		t.Fatalf("%s", row.Record)
	}
}
