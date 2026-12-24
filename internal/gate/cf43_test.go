package gate_test

// CF-43: a held model change names the model it replaces. The Argo CD plugin registers its tree as added objects with
// no From; the core fills From from the target's last registration record that names the object's model.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const storageURI = "/spec/predictor/model/storageUri"

// pluginModel is a plugin registration (a pushed commit, pr 0) of one added InferenceService whose model is uri, at a
// commit and tree of its own (n), in mode ("" = enforce).
func pluginModel(n int, uri, from, mode string) map[string]any {
	o := inferenceService(nil, []any{map[string]any{"field": storageURI, "from": from, "to": uri}})
	o["op"] = "added"
	over := map[string]any{"pr": json.Number("0"), "base": nil, "head": strings.Repeat(string(rune('a'+n)), 40),
		"treeDigest": canon.SHA256Hex([]byte(uri)), "objects": objs(o)}
	if mode != "" {
		over["enforcement"] = mode
	}
	return change(over)
}

func modelReason(t *testing.T, rs []gate.Reason) string {
	t.Helper()
	var got []string
	for _, r := range rs {
		if r.Rule == "model-change" {
			got = append(got, r.Subject)
		}
	}
	if len(got) != 1 {
		t.Fatalf("model reasons %q", got)
	}
	return got[0]
}

func lastRecord(t *testing.T, f *fixture, tool string) store.Record {
	t.Helper()
	recs := f.records(t, tool)
	if len(recs) == 0 {
		t.Fatalf("no %s record", tool)
	}
	return recs[len(recs)-1]
}

// clearFully clears a held change by people until it is cleared (CF-45: only a cleared change's model ran).
func clearFully(t *testing.T, f *fixture, id string) {
	t.Helper()
	for _, who := range []string{"erin", "fay", "root"} {
		if f.get(t, id).State == gate.StateCleared {
			return
		}
		if _, err := f.svc.Clear(f.ctx, principals[who], id, ""); err != nil {
			t.Fatalf("clear %s as %s: %v", id, who, err)
		}
	}
	if st := f.get(t, id).State; st != gate.StateCleared {
		t.Fatalf("%s is %s after every clear", id, st)
	}
}

func TestAPluginModelChangeNamesTheLastRegisteredModel(t *testing.T) {
	f := newGate(t)
	v2 := f.register(t, "ci", pluginModel(1, "s3://models/llama/v2", "", ""))
	clearFully(t, f, v2.ID)
	v3 := f.register(t, "ci", pluginModel(2, "s3://models/llama/v3", "", ""))
	got := modelReason(t, v3.Reasons)
	want := `model changed from "s3://models/llama/v2" to "s3://models/llama/v3" (` + storageURI + `; from the model last registered, ` + v2.ID + ")"
	if !strings.Contains(got, want) {
		t.Fatalf("reason %q, want %q", got, want)
	}
	// the record carries the serving_models member: the object's key and its new value
	r := lastRecord(t, f, "deploy.request")
	m, _ := r["serving_models"].([]any)
	if len(m) != 1 {
		t.Fatalf("serving_models %v", r["serving_models"])
	}
	obj := m[0].(map[string]any)
	vals := obj["values"].([]any)
	if obj["kind"] != "InferenceService" || obj["name"] != "llm" || obj["namespace"] != "app-gate-api-prod" ||
		vals[0].(map[string]any)["value"] != "s3://models/llama/v3" || vals[0].(map[string]any)["field"] != storageURI {
		t.Fatalf("model %v", m)
	}
	// registering v3 again (the plugin's next refresh) does not read its own record: still "from v2"
	again := f.register(t, "ci", pluginModel(2, "s3://models/llama/v3", "", ""))
	if got := modelReason(t, again.Reasons); !strings.Contains(got, want) {
		t.Fatalf("re-registration reason %q", got)
	}
}

// The window's order: v1 and v2 recorded record-only, then v3 registered to enforce.
func TestARecordOnlyThenEnforceChangeNamesTheRecordedModel(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", pluginModel(1, "s3://models/llama/v1", "", "record-only"))
	r1 := lastRecord(t, f, "deploy.recorded")
	if got := r1["would_have"].(map[string]any)["reasons"]; !strings.Contains(strings.Join(anyStrings(got), "\n"), `model is "s3://models/llama/v1"`) {
		t.Fatalf("v1 would_have reasons %v", got)
	}
	v2 := f.register(t, "ci", pluginModel(2, "s3://models/llama/v2", "", "record-only"))
	r2 := lastRecord(t, f, "deploy.recorded")
	if got := strings.Join(anyStrings(r2["would_have"].(map[string]any)["reasons"]), "\n"); !strings.Contains(got, `model changed from "s3://models/llama/v1" to "s3://models/llama/v2"`) ||
		!strings.Contains(got, "last recorded in record-only mode") {
		t.Fatalf("v2 would_have reasons %q", got)
	}
	v3 := f.register(t, "ci", pluginModel(3, "s3://models/llama/v3", "", ""))
	got := modelReason(t, v3.Reasons)
	if !strings.Contains(got, `model changed from "s3://models/llama/v2" to "s3://models/llama/v3"`) ||
		!strings.Contains(got, "last recorded in record-only mode, "+v2.ID) {
		t.Fatalf("v3 reason %q", got)
	}
	if v3.State != gate.StateHolding || v3.Tier != 2 {
		t.Fatalf("v3 %s tier %d", v3.State, v3.Tier)
	}
}

func TestARecordOnlyRecordCarriesTheModelReason(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", pluginModel(1, "s3://models/llama/v1", "", "record-only"))
	r := lastRecord(t, f, "deploy.recorded")
	would := r["would_have"].(map[string]any)
	reasons := anyStrings(would["reasons"])
	if would["decision"] != "hold" || len(reasons) == 0 {
		t.Fatalf("%v", would)
	}
	found := false
	for _, s := range reasons {
		found = found || strings.Contains(s, `InferenceService app-gate-api-prod/llm: model is "s3://models/llama/v1"`)
	}
	if !found {
		t.Fatalf("would_have.reasons %q name no model", reasons)
	}
	if _, ok := r["serving_models"].([]any); !ok {
		t.Fatalf("deploy.recorded has no serving_models member: %v", r)
	}
}

func TestTheFirstModelOfAnObjectSaysModelIs(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", pluginModel(1, "s3://models/llama/v1", "", ""))
	got := modelReason(t, c.Reasons)
	if !strings.Contains(got, `model is "s3://models/llama/v1" (`+storageURI+")") || strings.Contains(got, "changed") {
		t.Fatalf("reason %q", got)
	}
	// the same model again at another commit: still "model is"
	d := f.register(t, "ci", pluginModel(2, "s3://models/llama/v1", "", ""))
	if got := modelReason(t, d.Reasons); !strings.Contains(got, "model is") || strings.Contains(got, "changed") {
		t.Fatalf("same model reason %q", got)
	}
	// another object of the target has no record of its own: "model is"
	o := inferenceService(nil, []any{map[string]any{"field": storageURI, "from": "", "to": "s3://models/other/v9"}})
	o["op"], o["name"] = "added", "other"
	e := f.register(t, "ci", change(map[string]any{"pr": json.Number("0"), "base": nil, "head": strings.Repeat("e", 40),
		"treeDigest": canon.SHA256Hex([]byte("other")), "objects": objs(o)}))
	if got := modelReason(t, e.Reasons); !strings.Contains(got, `model is "s3://models/other/v9"`) {
		t.Fatalf("other object reason %q", got)
	}
}

func TestAVerifiersOwnFromIsKept(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", pluginModel(1, "s3://models/llama/v2", "", ""))
	c := f.register(t, "ci", pluginModel(2, "s3://models/llama/v3", "s3://models/llama/mine", ""))
	got := modelReason(t, c.Reasons)
	if !strings.Contains(got, `model changed from "s3://models/llama/mine" to "s3://models/llama/v3"`) || strings.Contains(got, "last registered") {
		t.Fatalf("reason %q", got)
	}
	for _, v := range f.get(t, c.ID).Objects[0].Values {
		if v.From != "s3://models/llama/mine" {
			t.Fatalf("stored from %q", v.From)
		}
	}
	// a pull request's registration (pr != 0) is not the plugin's: no From is filled
	o := inferenceService(nil, []any{map[string]any{"field": storageURI, "from": "", "to": "s3://models/llama/v4"}})
	o["op"] = "added"
	pr := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
	if got := modelReason(t, pr.Reasons); !strings.Contains(got, "model is") {
		t.Fatalf("pr reason %q", got)
	}
}

func TestTheModelMemberAndReasonShowNoLogin(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", pluginModel(1, "https://user:secret@models.example/llama/v1?sig=abc", "", "record-only"))
	c := f.register(t, "ci", pluginModel(2, "https://user:secret@models.example/llama/v2", "", ""))
	got := modelReason(t, c.Reasons)
	if !strings.Contains(got, `model changed from "https://REDACTED@models.example/llama/v1?sig=REDACTED" to "https://REDACTED@models.example/llama/v2"`) {
		t.Fatalf("reason %q", got)
	}
	for _, tool := range []string{"deploy.recorded", "deploy.request"} {
		raw, _ := json.Marshal(lastRecord(t, f, tool))
		if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "user:") || strings.Contains(string(raw), "sig=abc") {
			t.Fatalf("%s leaks a credential: %s", tool, raw)
		}
		if !strings.Contains(string(raw), `"serving_models":`) {
			t.Fatalf("%s has no serving_models member", tool)
		}
	}
}

func anyStrings(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// The evidence schema accepts the registration records' serving_models member and would_have.reasons.
func TestTheSchemaAcceptsTheModelMembers(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", pluginModel(1, "s3://models/llama/v1", "", "record-only"))
	f.register(t, "ci", pluginModel(2, "s3://models/llama/v2", "", ""))
	sch := evidenceSchema(t)
	for _, tool := range []string{"deploy.recorded", "deploy.request"} {
		r := lastRecord(t, f, tool)
		if _, ok := r["serving_models"]; !ok {
			t.Fatalf("%s has no serving_models", tool)
		}
		raw, _ := json.Marshal(r)
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err := sch.Validate(inst); err != nil {
			t.Errorf("%s: %v", tool, err)
		}
	}
	// and refuses a serving_models member of another shape
	r := lastRecord(t, f, "deploy.request")
	r["serving_models"] = []any{map[string]any{"kind": "InferenceService", "values": []any{}}}
	raw, _ := json.Marshal(r)
	inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err := sch.Validate(inst); err == nil {
		t.Error("a serving_models member with no name and no values was accepted")
	}
}

// Only an admitted registration of a pushed commit names the model a plugin change replaces (A-126 a): a pull
// request's check registration and a denied registration of the same object are skipped, and a newer registration
// that names another InferenceService does not hide the older one that names this one.
func TestOnlyAnAdmittedPushedRegistrationOfTheObjectIsRead(t *testing.T) {
	f := newGate(t)
	v1 := f.register(t, "ci", pluginModel(1, "s3://models/llama/v1", "", ""))
	clearFully(t, f, v1.ID)
	// a pull request's check of the same object, at v8
	o := inferenceService(nil, []any{map[string]any{"field": storageURI, "from": "", "to": "s3://models/llama/v8"}})
	o["op"] = "added"
	f.register(t, "ci", change(map[string]any{"objects": objs(o), "head": strings.Repeat("8", 40)}))
	// a denied plugin registration (an unattributed proposer), at v9
	denied := pluginModel(3, "s3://models/llama/v9", "", "")
	denied["proposerKind"] = "unknown"
	if d := f.register(t, "ci", denied); d.State != gate.StateDenied {
		t.Fatalf("denied registration is %s", d.State)
	}
	// a newer plugin registration of another InferenceService of the target
	other := inferenceService(nil, []any{map[string]any{"field": storageURI, "from": "", "to": "s3://models/other/v1"}})
	other["op"], other["name"] = "added", "other"
	f.register(t, "ci", change(map[string]any{"pr": json.Number("0"), "base": nil, "head": strings.Repeat("e", 40),
		"treeDigest": canon.SHA256Hex([]byte("other")), "objects": objs(other)}))
	v2 := f.register(t, "ci", pluginModel(5, "s3://models/llama/v2", "", ""))
	got := modelReason(t, v2.Reasons)
	want := `model changed from "s3://models/llama/v1" to "s3://models/llama/v2" (` + storageURI + `; from the model last registered, ` + v1.ID + ")"
	if !strings.Contains(got, want) {
		t.Fatalf("reason %q, want %q", got, want)
	}
}

// CF-45: a held model change names only a model that ran. v2 is cleared; v4 is held and then denied, or held and then
// superseded: neither ran, so v5 says "from v2". A cleared v3 that a later head superseded did run, and is named.
func TestAHeldModelChangeNamesOnlyAModelThatRan(t *testing.T) {
	for _, end := range []string{"denied", "superseded"} {
		t.Run(end, func(t *testing.T) {
			f := newGate(t)
			v2 := f.register(t, "ci", pluginModel(1, "s3://models/llama/v2", "", ""))
			clearFully(t, f, v2.ID)
			v4 := f.register(t, "ci", pluginModel(2, "s3://models/llama/v4", "", ""))
			if v4.State != gate.StateHolding {
				t.Fatalf("v4 is %s", v4.State)
			}
			if end == "denied" {
				if _, err := f.svc.Deny(f.ctx, principals["erin"], v4.ID, "no", ""); err != nil {
					t.Fatal(err)
				}
			}
			v5 := f.register(t, "ci", pluginModel(3, "s3://models/llama/v5", "", "")) // supersedes v4 if it still holds
			if st := f.get(t, v4.ID).State; st != end {
				t.Fatalf("v4 is %s, want %s", st, end)
			}
			got := modelReason(t, v5.Reasons)
			want := `model changed from "s3://models/llama/v2" to "s3://models/llama/v5" (` + storageURI + `; from the model last registered, ` + v2.ID + ")"
			if !strings.Contains(got, want) {
				t.Fatalf("reason %q, want %q", got, want)
			}
		})
	}
	t.Run("cleared then superseded", func(t *testing.T) {
		f := newGate(t)
		v2 := f.register(t, "ci", pluginModel(1, "s3://models/llama/v2", "", ""))
		clearFully(t, f, v2.ID)
		v3 := f.register(t, "ci", pluginModel(2, "s3://models/llama/v3", "", ""))
		clearFully(t, f, v3.ID)
		v4 := f.register(t, "ci", pluginModel(3, "s3://models/llama/v4", "", ""))
		if st := f.get(t, v3.ID).State; st != gate.StateSuperseded {
			t.Fatalf("v3 is %s", st)
		}
		got := modelReason(t, v4.Reasons)
		want := `model changed from "s3://models/llama/v3" to "s3://models/llama/v4" (` + storageURI + `; from the model last registered, ` + v3.ID + ")"
		if !strings.Contains(got, want) {
			t.Fatalf("reason %q, want %q", got, want)
		}
	})
}
