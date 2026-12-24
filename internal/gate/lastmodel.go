package gate

// CF-43: a held model change names the model it replaces. The Argo CD plugin registers its tree as added objects (it
// has no base render), so its InferenceService values carry the model they are being changed to and no From. The core
// keeps, on every registration record, the model each serving object of the change runs (the record's model member),
// and a later plugin registration of the same target reads the newest one back to fill From.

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

// ModelMember is a registration record's model member: per serving object of the change (an InferenceService that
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

// modelExtra is the record field map that adds the model member, or nil when there is none.
func modelExtra(objs []ObjectChange) map[string]any {
	if m := ModelMember(objs); m != nil {
		return map[string]any{"model": m}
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
		for _, v := range o.Values {
			if render.IsModelField(v.Field) && v.From == "" && v.To != "" {
				return true
			}
		}
	}
	return false
}

// fillLastModel fills From of a plugin registration's added InferenceService model values from the newest
// registration record of the same target (another change's) that names the same object and field, and keeps where it
// came from for the reason. A verifier's own From is never overwritten. No record, or none naming the object: nothing
// changes, and the reason says "model is" as before. The request's objects are copied before they are changed.
func fillLastModel(ctx context.Context, r store.Reader, req *ChangeRequest) error {
	if !needsLastModel(*req) {
		return nil
	}
	rec, err := r.LatestModel(ctx, req.App, req.Env, req.Cluster, req.ID())
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	src := recordedModels(rec)
	if len(src) == 0 {
		return nil
	}
	objs := slices.Clone(req.Objects)
	for i, o := range objs {
		if o.Op != "added" || !IsInferenceService(o) {
			continue
		}
		vals := slices.Clone(o.Values)
		for j, v := range vals {
			if !render.IsModelField(v.Field) || v.From != "" || v.To == "" {
				continue
			}
			k := modelKey(o.Group(), o.Kind, o.Namespace, o.Name, v.Field)
			if s, ok := src[k]; ok {
				vals[j].From = s.Value
				if req.modelFrom == nil {
					req.modelFrom = map[string]modelSource{}
				}
				req.modelFrom[k] = s
			}
		}
		objs[i].Values = vals
	}
	req.Objects = objs
	return nil
}

// recordedModels reads a registration record's model member back, keyed by modelKey. Values are redacted again (a
// redacted value redacts to itself) and an empty one is skipped.
func recordedModels(rec store.Record) map[string]modelSource {
	ch, _ := rec["change"].(map[string]any)
	id, _ := ch["id"].(string)
	recorded := rec["tool"] == "deploy.recorded"
	list, _ := rec["model"].([]any)
	out := map[string]modelSource{}
	for _, raw := range list {
		m, _ := raw.(map[string]any)
		api, _ := m["apiVersion"].(string)
		kind, _ := m["kind"].(string)
		ns, _ := m["namespace"].(string)
		name, _ := m["name"].(string)
		vals, _ := m["values"].([]any)
		group := ObjectChange{APIVersion: api}.Group()
		for _, rv := range vals {
			v, _ := rv.(map[string]any)
			f, _ := v["field"].(string)
			val, _ := v["value"].(string)
			if f == "" || val == "" {
				continue
			}
			out[modelKey(group, kind, ns, name, f)] = modelSource{redactURL(val), id, recorded}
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
