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

// Over the route: a saved plan that is held is not answered by a description with other resources, nor to another app's verifier, and its change stays held.
func TestAHeldPlanIsNotDescribedAnew(t *testing.T) {
	f, _ := tokenFixture(t)
	destroy := savedPlan([]any{map[string]any{"address": "aws_instance.a", "type": "aws_instance", "actions": []string{"delete"}}}, "aws_instance.a")
	held := f.do("POST", "/v1/clearances", ci, destroy).want(t, 200, "")
	if held.body["state"] != "holding" {
		t.Fatal(held.body)
	}
	for who, want := range map[string]struct {
		status int
		rule   string
	}{ci: {409, "DG-CHANGE-MISMATCH"}, "app-billing-cicd/pipeline-runner": {403, "DG-VERIFIER-APP"}} {
		if a := f.do("POST", "/v1/clearances", who, savedPlan([]any{})).want(t, want.status, ""); a.body["rule"] != want.rule || a.body["token"] != nil {
			t.Fatal(who, a.body)
		}
	}
	if a := f.do("POST", "/v1/clearances", ci, destroy).want(t, 200, ""); a.body["state"] != "holding" || a.body["id"] != held.body["id"] {
		t.Fatal(a.body)
	}
}

// savedPlan is a registration of one saved plan with these resources, which destroys the named ones.
func savedPlan(resources []any, destroyed ...any) map[string]any {
	return map[string]any{"app": "network", "env": "prod", "repo": "jfillman/hangar-infra", "pr": 12, "head": headSHA, "proposer": "user:dana",
		"owner": owner, "paths": []string{"network/main.tf"}, "checks": map[string]any{"ci": "pass", "provenance": "not-agent"},
		"subject": map[string]any{"kind": "terraform-plan", "planDigest": realTree, "planJsonDigest": strings.Repeat("ab12", 16),
			"variableSetDigest": strings.Repeat("cd34", 16), "targeted": false, "resources": resources,
			"workspace": map[string]any{"backend": "s3", "key": "network/prod/terraform.tfstate", "name": "default"},
			"versions":  map[string]any{"terraform": "1.9.8", "providers": map[string]any{}},
			"summary":   map[string]any{"create": 0, "update": 0, "replace": 0, "destroy": len(destroyed), "destroyedAddresses": append([]any{}, destroyed...)}}}
}

// On each store: a plan that is registered again the same way is answered by its change, held or cleared, whether an empty list and
// targeted are written or left out, and a description with other resources is refused.
func TestAPlanIsRegisteredAgainOnEachStore(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		f := newFixture(t, config(t, dsn))
		destroys := func(fields any) map[string]any {
			r := map[string]any{"address": `aws_instance.a["x"]`, "type": "aws_instance", "actions": []string{"delete"}}
			if fields != nil {
				r["fields"] = fields
			}
			return savedPlan([]any{r}, r["address"])
		}
		changesNothing := func() map[string]any {
			p := savedPlan([]any{})
			p["subject"].(map[string]any)["planDigest"] = strings.Repeat("ef56", 16)
			return p
		}
		untargeted := func(p map[string]any) map[string]any {
			delete(p["subject"].(map[string]any), "targeted")
			return p
		}
		for state, same := range map[string][]map[string]any{
			"holding": {destroys(nil), destroys([]string{}), untargeted(destroys(nil))},
			"cleared": {changesNothing(), untargeted(changesNothing())},
		} {
			first := f.do("POST", "/v1/clearances", ci, same[0]).want(t, 200, "")
			if first.body["state"] != state {
				t.Fatal(state, first.body)
			}
			for i, again := range same {
				if a := f.do("POST", "/v1/clearances", ci, again).want(t, 200, ""); a.body["id"] != first.body["id"] || a.body["state"] != state {
					t.Fatal(state, i, a.body)
				}
			}
		}
		if a := f.do("POST", "/v1/clearances", ci, savedPlan([]any{})).want(t, 409, ""); a.body["rule"] != "DG-CHANGE-MISMATCH" {
			t.Fatal(a.body)
		}
	})
}
