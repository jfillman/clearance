package gate_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/store"
)

func treeDesc(items ...map[string]any) map[string]any {
	is := make([]any, len(items))
	for i, it := range items {
		is[i] = it
	}
	return map[string]any{
		"subject":     map[string]any{"kind": "manifest-tree", "version": 1, "rootFn": "tree/1", "root": strings.Repeat("a", 64)},
		"target":      map[string]any{"scope": "kiac-dev", "environment": "prod", "app": "web"},
		"items":       is,
		"source":      map[string]any{"repo": "example/web", "commit": strings.Repeat("b", 40)},
		"describedBy": map[string]any{"provider": "test"},
	}
}

func planDesc(targeted bool, items ...map[string]any) map[string]any {
	d := treeDesc(items...)
	d["subject"] = map[string]any{"kind": "terraform-plan", "version": 1, "rootFn": "plan/1", "root": strings.Repeat("c", 64),
		"facts": map[string]any{
			"workspace":         map[string]any{"backend": "s3", "key": "net/terraform.tfstate", "name": "default"},
			"versions":          map[string]any{"terraform": "1.9.8", "providers": map[string]any{}},
			"targeted":          targeted,
			"planJsonDigest":    strings.Repeat("d", 64),
			"variableSetDigest": strings.Repeat("e", 64),
		}}
	return d
}

func reasons(out map[string]any) []string {
	var rs []string
	for _, r := range out["reasons"].([]any) {
		m := r.(map[string]any)
		rs = append(rs, m["rule"].(string))
	}
	return rs
}

// SDK-9: explain answers for manifest-tree and terraform-plan descriptions, registers nothing, and is for people.
func TestExplainRoute(t *testing.T) {
	f := newGate(t)
	mux := serve(f)
	secret := map[string]any{"type": "v1/Secret", "id": "web/db", "op": "create", "fields": []any{}}
	cm := map[string]any{"type": "v1/ConfigMap", "id": "web/cfg", "op": "update", "fields": []any{"/data/x"}}

	code, out := call(mux, "POST", "/v1/clearance-policy/explain", "dana", treeDesc(secret), nil)
	if code != 200 || out["tier"] != float64(3) || out["kind"] != "manifest-tree" || len(reasons(out)) == 0 {
		t.Fatalf("a secret: %d %v", code, out)
	}
	code, out = call(mux, "POST", "/v1/clearance-policy/explain", "dana", treeDesc(cm), nil)
	if code != 200 || out["tier"] != float64(2) {
		t.Fatalf("a configmap: %d %v", code, out)
	}

	destroy := map[string]any{"type": "aws_db_instance", "id": "aws_db_instance.main", "op": "delete", "fields": []any{}, "attrs": map[string]any{"actions": []any{"delete"}}}
	code, out = call(mux, "POST", "/v1/clearance-policy/explain", "dana", planDesc(false, destroy), nil)
	if code != 200 || out["tier"] != float64(3) || out["kind"] != "terraform-plan" || reasons(out)[0] != "tf:destroy" {
		t.Fatalf("a destroy: %d %v", code, out)
	}
	create := map[string]any{"type": "aws_s3_bucket", "id": "aws_s3_bucket.b", "op": "create", "fields": []any{}, "attrs": map[string]any{"actions": []any{"create"}}}
	code, out = call(mux, "POST", "/v1/clearance-policy/explain", "dana", planDesc(true, create), nil)
	if code != 200 || out["tier"] != float64(3) || !strings.Contains(strings.Join(reasons(out), ","), "tf:targeted") {
		t.Fatalf("a targeted plan: %d %v", code, out)
	}

	// An item the kind does not list is refused, never tiered; so is a kind the core does not load.
	bad := map[string]any{"type": "v1/Secret", "id": "web/db", "op": "create", "attrs": map[string]any{"undeclared": "x"}}
	if code, out = call(mux, "POST", "/v1/clearance-policy/explain", "dana", treeDesc(bad), nil); code != 400 || out["rule"] != "DG-UNBOUND" {
		t.Fatalf("an unbound item: %d %v", code, out)
	}
	other := treeDesc(secret)
	other["subject"] = map[string]any{"kind": "io.example.db", "version": 1, "rootFn": "merkle/1", "root": strings.Repeat("a", 64)}
	if code, out = call(mux, "POST", "/v1/clearance-policy/explain", "dana", other, nil); code != 400 || out["rule"] != "DG-UNBOUND" {
		t.Fatalf("an unloaded kind: %d %v", code, out)
	}
	if code, _ = call(mux, "POST", "/v1/clearance-policy/explain", "dana", map[string]any{"x": 1}, nil); code != 400 {
		t.Fatalf("not a description: %d", code)
	}

	// Trailing bytes after the description are refused, not ignored; a model field change binds.
	r := httptest.NewRequest("POST", "/v1/clearance-policy/explain", strings.NewReader(`{"x": 1}]`))
	r = r.WithContext(authn.WithPrincipal(r.Context(), principals["dana"]))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"rule"`) || !strings.Contains(w.Body.String(), `"hint"`) {
		t.Fatalf("trailing bytes: %d %s", w.Code, w.Body)
	}
	good, _ := json.Marshal(treeDesc(cm))
	r = httptest.NewRequest("POST", "/v1/clearance-policy/explain", strings.NewReader(string(good)+"]"))
	r = r.WithContext(authn.WithPrincipal(r.Context(), principals["dana"]))
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("a description followed by ]: %d %s", w.Code, w.Body)
	}
	withValues := map[string]any{"type": "serving.kserve.io/v1beta1/InferenceService", "id": "web/m", "op": "update", "fields": []any{"/spec/predictor/model"},
		"attrs": map[string]any{"values": []any{map[string]any{"field": "/spec/predictor/model/modelFormat/name", "from": "sklearn", "to": "xgboost"}}}}
	if code, out = call(mux, "POST", "/v1/clearance-policy/explain", "dana", treeDesc(withValues), nil); code != 200 {
		t.Fatalf("a model change: %d %v", code, out)
	}

	// Callers: a person (or a delegate naming one); not a verifier, and not anonymous.
	if code, _ = call(mux, "POST", "/v1/clearance-policy/explain", "", treeDesc(secret), nil); code != 401 {
		t.Fatal(code)
	}
	if code, _ = call(mux, "POST", "/v1/clearance-policy/explain", "ci", treeDesc(secret), nil); code != 403 {
		t.Fatal(code)
	}
	// Nothing was registered or recorded.
	if n := len(f.records(t, "")); n != 0 {
		t.Fatalf("explain wrote %d records", n)
	}
}

// Explain and registration make the same protection decision (ProtectsTarget): a pair the cluster's agent reported
// is protected though CLEARANCE_PROTECTED_ENVIRONMENTS does not name it, and a store that cannot be read counts as
// protected. Explain once read the static list alone and answered "unprotected, tier 0" for a change the gate holds.
func TestExplainProtectionMatchesRegistration(t *testing.T) {
	f, _ := withTokens(t)
	f.svc.Config.Protected = []string{"hangar-prod/*"}
	mux := serve(f)
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error {
		return tx.PutProtection(f.ctx, store.ProtectionSet{Cluster: "hangar-dev", Digest: "d", Doc: []byte(`[{"app":"gate-api","env":"dev"}]`)})
	}); err != nil {
		t.Fatal(err)
	}
	item := map[string]any{"type": "v1/Secret", "id": "gate-api/db", "op": "create", "fields": []any{}}
	explain := func(app, env string) map[string]any {
		t.Helper()
		d := treeDesc(item)
		target := map[string]any{"scope": "hangar-dev", "environment": env}
		if app != "" {
			target["app"] = app
		}
		d["target"] = target
		code, out := call(mux, "POST", "/v1/clearance-policy/explain", "dana", d, nil)
		if code != 200 {
			t.Fatalf("explain %s/%s: %d %v", app, env, code, out)
		}
		return out
	}
	isUnprotected := func(out map[string]any) bool { return reasons(out)[0] == "unprotected" }

	// The reported pair: both protected, both tier 3.
	out := explain("gate-api", "dev")
	if isUnprotected(out) || out["tier"] != float64(3) {
		t.Fatalf("explain of a reported pair: %v", out)
	}
	c := f.register(t, "ci", change(map[string]any{"objects": secret, "cluster": "hangar-dev", "env": "dev", "head": headN(2), "pr": json.Number("3")}))
	if !c.Protected || c.Tier != 3 {
		t.Fatalf("registration of a reported pair: %+v", c)
	}
	// Neither listed nor reported: both unprotected, tier 0.
	if out = explain("gate-api", "staging"); !isUnprotected(out) || out["tier"] != float64(0) {
		t.Fatalf("explain of an unreported pair: %v", out)
	}
	u := f.register(t, "ci", change(map[string]any{"objects": secret, "cluster": "hangar-dev", "env": "staging", "head": headN(3), "pr": json.Number("4")}))
	if u.Protected || u.Tier != 0 {
		t.Fatalf("registration of an unreported pair: %+v", u)
	}
	// Another app's pair is not this app's; a target with no app is protected when anything in its environment is.
	if out = explain("other", "dev"); !isUnprotected(out) {
		t.Fatalf("explain of another app: %v", out)
	}
	if out = explain("", "dev"); isUnprotected(out) {
		t.Fatalf("explain with no app in an environment holding a reported pair: %v", out)
	}

	// A store that cannot be read: both fail closed.
	f.svc.Store = brokenProtection{f.st}
	if out = explain("gate-api", "staging"); isUnprotected(out) {
		t.Fatalf("explain with an unreadable store: %v", out)
	}
	b := f.register(t, "ci", change(map[string]any{"objects": secret, "cluster": "hangar-dev", "env": "staging", "head": headN(4), "pr": json.Number("5")}))
	if !b.Protected || b.Tier != 3 {
		t.Fatalf("registration with an unreadable store: %+v", b)
	}
}
