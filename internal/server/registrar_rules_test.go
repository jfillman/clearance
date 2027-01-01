package server_test

import (
	"strings"
	"testing"
)

// realTree is a rendered tree's digest: 64 copies of one digit, as change() sends, is a placeholder.
var realTree = strings.Repeat("a1b2", 16)

// heldSecret is a tier 3 change of a Secret, with overrides.
func heldSecret(over map[string]any) map[string]any {
	c := change("pass")
	c["treeDigest"] = realTree
	c["objects"] = []any{map[string]any{"apiVersion": "v1", "kind": "Secret", "namespace": "app-gate-api-prod", "name": "db", "op": "changed",
		"fields": []string{"/data/password"}, "digest": strings.Repeat("ab12", 16)}}
	for k, v := range over {
		c[k] = v
	}
	return c
}

// Over the route: a definition release of a held manifest change's commit and target is refused, by its own app's verifier as another
// kind and by another app's as another app, and its answer carries no token.
func TestADefinitionReleaseDoesNotAnswerAHeldManifestChange(t *testing.T) {
	f, _ := tokenFixture(t)
	id := f.do("POST", "/v1/clearances", ci, heldSecret(nil)).want(t, 200, "").body["id"].(string)
	definition := heldSecret(map[string]any{"objects": []any{}, "paths": []any{}, "checks": map[string]any{},
		"definition": map[string]any{"name": "x", "old": map[string]any{}, "new": nil}})
	for who, want := range map[string]struct {
		status int
		rule   string
	}{ci: {409, "DG-CHANGE-MISMATCH"}, "app-billing-cicd/pipeline-runner": {403, "DG-VERIFIER-APP"}} {
		a := f.do("POST", "/v1/clearances", who, definition).want(t, want.status, "")
		if a.body["rule"] != want.rule || a.body["token"] != nil {
			t.Fatal(who, a.body)
		}
	}
	if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["state"] != "holding" || a.body["token"] != nil {
		t.Fatal(a.body)
	}
}
