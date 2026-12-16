package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/definitions/deftest"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/vocab"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
)

const isvcTree = `
apiVersion: serving.kserve.io/v1beta1
kind: InferenceService
metadata: {name: llm, namespace: ml}
spec:
  predictor:
    minReplicas: 1
    model:
      storageUri: s3://models/llama/v2
      runtime: vllm
      modelFormat: {name: pytorch}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg, namespace: ml}
data: {storageUri: s3://not/a/model}
---
apiVersion: serving.kserve.io/v1alpha1
kind: ServingRuntime
metadata: {name: rt, namespace: ml}
spec: {storageUri: s3://models/other}
`

// A model-change hold on the plugin path shows the model the object is being changed to; no other kind carries values.
func TestAddedInferenceServiceRegistersItsModelValues(t *testing.T) {
	vocab.Set(vocabtest.Lab())
	tree, err := Canonicalize([]byte(isvcTree), "dest", nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := registration(gateAPIConfig(), tree)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(req)
	body, err := pycompat.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := gate.ParseRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	want := []gate.FieldValue{
		{Field: "/spec/predictor/model/modelFormat/name", To: "pytorch"},
		{Field: "/spec/predictor/model/runtime", To: "vllm"},
		{Field: "/spec/predictor/model/storageUri", To: "s3://models/llama/v2"},
	}
	for _, o := range parsed.Objects {
		if o.Op != "added" || len(o.Fields) != 0 {
			t.Errorf("%s is %q with fields %v", o.Kind, o.Op, o.Fields)
		}
		if o.Kind != "InferenceService" {
			if len(o.Values) != 0 {
				t.Errorf("%s carries values %v", o.Kind, o.Values)
			}
			continue
		}
		if len(o.Values) != len(want) {
			t.Fatalf("values %+v, want %+v", o.Values, want)
		}
		for i := range want {
			if o.Values[i] != want[i] {
				t.Errorf("value %d is %+v, want %+v", i, o.Values[i], want[i])
			}
		}
	}
	cl, err := gate.Classify(parsed, gate.DefaultPolicy(), deftest.Tools(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var model []string
	for _, r := range cl.Reasons {
		if r.Rule == "model-change" && strings.Contains(r.Subject, "InferenceService") {
			model = append(model, r.Subject)
		}
		if r.Rule == "model-change" && !strings.Contains(r.Subject, "InferenceService") {
			t.Errorf("another kind has a model reason: %q", r.Subject)
		}
	}
	if len(model) != 3 || !strings.Contains(strings.Join(model, "\n"), `model is "s3://models/llama/v2" (/spec/predictor/model/storageUri)`) {
		t.Fatalf("model reasons %q", model)
	}
	if cl.Tier != 2 {
		t.Errorf("tier %d", cl.Tier)
	}
}
