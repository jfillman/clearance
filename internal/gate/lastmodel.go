package gate

// CF-43: a held model change names the model it replaces. The Argo CD plugin registers its tree as added objects (it
// has no base render), so its InferenceService values carry the model they are being changed to and no From. The core
// keeps, on every registration record, the model each serving object of the change runs (the record's serving_models
// member), and a later plugin registration of the same target reads back, per object, the newest pr 0 registration
// that names it and whose model ran (CF-45: its change was ever cleared, or it was recorded in record-only mode) to
// fill From.

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jfillman/clearance/internal/gate/render"
	"github.com/jfillman/clearance/internal/store"
)

// modelSource is where a From the core filled came from: the registration record it was read from.
type modelSource struct {
	Value    string // the value as recorded (redacted)
	Change   string // the change id of that record
	Recorded bool   // a record-only registration's deploy.recorded, not an enforce deploy.request
}

// modelKey names one model field of one serving object, across API versions: group, kind, namespace, name and field.
func modelKey(group, kind, namespace, name, field string) string {
	return fmt.Sprintf("%q", []string{group, kind, namespace, name, field})
}

// ModelMember is a registration record's serving_models member: per serving object of the change (an InferenceService that
// is added or changed), its key and the value of each model field it is changed to, redacted as Change.Objects
// values are. nil when the change has no such object, and the record then carries no member.
func ModelMember(objs []ObjectChange) []any {
	var out []any
	for _, o := range objs {
		if !IsInferenceService(o) || (o.Op != "added" && o.Op != "changed") {
			continue
		}
		var vals []any
		for _, v := range o.Values {
			if render.IsModelField(v.Field) && v.To != "" {
				vals = append(vals, map[string]any{"field": v.Field, "value": redactURL(v.To)})
			}
		}
		if len(vals) == 0 {
			continue
		}
		out = append(out, map[string]any{"apiVersion": o.APIVersion, "kind": o.Kind, "namespace": o.Namespace,
			"name": o.Name, "values": vals})
	}
	return out
}

// modelExtra is the record field map that adds the serving_models member, or nil when there is none.
func modelExtra(objs []ObjectChange) map[string]any {
	if m := ModelMember(objs); m != nil {
		return map[string]any{"serving_models": m}
	}
	return nil
}

// needsLastModel says whether the request is a plugin registration (a pushed commit, pr 0, of a manifest tree) with an
// added InferenceService whose model value has no From: the only registration the core fills From for.
func needsLastModel(req ChangeRequest) bool {
	if req.PR != 0 || req.Kind() != KindManifestTree || req.Description != nil {
		return false
	}
	for _, o := range req.Objects {
		if o.Op != "added" || !IsInferenceService(o) {
			continue
		}
		if slices.ContainsFunc(o.Values, unfilled) {
			return true
		}
	}
	return false
}

// fillLastModel fills From of a plugin registration's added InferenceService model values. For each such object it
// reads the newest registration of a pushed commit (pr 0) of the same target, another change's, whose serving_models
// names the object and whose model ran (store.Reader.LatestModel: a pull request's check is skipped, and so is a change
// that was never cleared, such as one held and then denied or superseded; a record-only one counts), and fills each model field that record names. A verifier's own From is never overwritten. No record, or
// none naming the field: nothing changes, and the reason says "model is" as before. The request's objects are copied
// before they are changed.
func fillLastModel(ctx context.Context, r store.Reader, req *ChangeRequest) error {
	if !needsLastModel(*req) {
		return nil
	}
	objs := slices.Clone(req.Objects)
	for i, o := range objs {
		if o.Op != "added" || !IsInferenceService(o) || !slices.ContainsFunc(o.Values, unfilled) {
			continue
		}
		obj := store.ServingObject{Group: o.Group(), Kind: o.Kind, Namespace: o.Namespace, Name: o.Name}
		rec, err := r.LatestModel(ctx, req.App, req.Env, req.Cluster, obj, req.ID())
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		src := recordedModels(rec, obj)
		vals := slices.Clone(o.Values)
		for j, v := range vals {
			if !unfilled(v) {
				continue
			}
			if s, ok := src[v.Field]; ok {
				vals[j].From = s.Value
				if req.modelFrom == nil {
					req.modelFrom = map[string]modelSource{}
				}
				req.modelFrom[modelKey(o.Group(), o.Kind, o.Namespace, o.Name, v.Field)] = s
			}
		}
		objs[i].Values = vals
	}
	req.Objects = objs
	return nil
}

// unfilled is a model value the core may fill From for: a model field with a To and no From.
func unfilled(v FieldValue) bool { return render.IsModelField(v.Field) && v.From == "" && v.To != "" }

// recordedModels reads back the values a registration record's serving_models member names for obj, keyed by field.
// Values are redacted again (a redacted value redacts to itself) and an empty one is skipped.
func recordedModels(rec store.Record, obj store.ServingObject) map[string]modelSource {
	ch, _ := rec["change"].(map[string]any)
	id, _ := ch["id"].(string)
	recorded := rec["tool"] == "deploy.recorded"
	list, _ := rec["serving_models"].([]any)
	out := map[string]modelSource{}
	for _, raw := range list {
		if !obj.Names(raw) {
			continue
		}
		vals, _ := raw.(map[string]any)["values"].([]any)
		for _, rv := range vals {
			v, _ := rv.(map[string]any)
			f, _ := v["field"].(string)
			val, _ := v["value"].(string)
			if f == "" || val == "" {
				continue
			}
			out[f] = modelSource{redactURL(val), id, recorded}
		}
	}
	return out
}

// note is what a model-change reason adds when the core filled From: which registration it was read from.
func (s modelSource) note() string {
	if s.Recorded {
		return "; from the model last recorded in record-only mode, " + s.Change
	}
	return "; from the model last registered, " + s.Change
}
