package server_test

import (
	"testing"

	"github.com/jfillman/clearance/internal/server"
)

// The Argo CD agent gives each deploy.outcome a stable source.event_id, so a second post of one operation's outcome
// (a new leader that reloaded state the old one had not saved) is the same record, and the gate attaches the outcome to
// its change once.
func TestADeployOutcomePostedTwiceIsOneRecord(t *testing.T) {
	ps, err := server.ParseProviders(`[{"name": "argo-gate", "version": "0.1.0", "principals": ["hangar-prod/argocd/*"],
	  "kinds": ["deploy.outcome", "deploy.exception"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers = ps
	f := newFixture(t, cfg)
	ch := f.clearedChange(t, headSHA)
	outcome := func() map[string]any {
		return map[string]any{"provider": "argo-gate", "kind": "deploy.outcome", "record": map[string]any{
			"app": ch.App, "target": "app-gate-api-prod/gate-api@abc123", "result": "applied",
			"destination": map[string]any{"cluster": ch.Cluster, "environment": ch.Env},
			"change":      map[string]any{"id": ch.ID},
			"outcome":     map[string]any{"applied": true, "digests": map[string]any{"sha256": ch.TreeDigest}},
			"source": map[string]any{"provider": "argocd-agent/0.0.0", "operation": "uid-app@2026-11-07T12:00:00Z",
				"name": "argocd-agent", "event_id": "uid-app@2026-11-07T12:00:00Z"}}}
	}
	count := func() (n int) {
		for _, r := range f.records() {
			if r["tool"] == "deploy.outcome" {
				n++
			}
		}
		return n
	}
	first := f.do("POST", "/v1/records", argo, outcome()).want(t, 200, "")
	if first.body["duplicate"] != nil {
		t.Fatalf("the first post is a duplicate: %v", first.body)
	}
	got := f.stored(t, ch.ID)
	if got.Outcome == nil || got.Outcome.Seq == 0 {
		t.Fatalf("the gate did not attach the outcome: %+v", got.Outcome)
	}
	again := f.do("POST", "/v1/records", argo, outcome()).want(t, 200, "")
	if again.body["duplicate"] != true || again.body["seq"] != first.body["seq"] || again.body["hash"] != first.body["hash"] {
		t.Fatalf("%v then %v", first.body, again.body)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d deploy.outcome records", n)
	}
	if after := f.stored(t, ch.ID); after.Outcome == nil || after.Outcome.Seq != got.Outcome.Seq || after.UpdatedAt != got.UpdatedAt {
		t.Fatalf("the gate handled the outcome again: %+v then %+v", got.Outcome, after.Outcome)
	}
	// A new operation is its own outcome.
	next := outcome()
	next["record"].(map[string]any)["source"].(map[string]any)["event_id"] = "uid-app@2026-11-07T12:30:00Z"
	if r := f.do("POST", "/v1/records", argo, next).want(t, 200, ""); r.body["duplicate"] != nil {
		t.Fatal("a new operation was a duplicate")
	}
}
