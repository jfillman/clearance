package server_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/server"
)

// The core with the ids that the Argo CD agent gives: two syncs that started in the same second are two records, the second is attached to
// its change, and the version before it loses its token. When Argo CD writes the end of a sync again, as an error, that is a record too, and
// the version still runs.
func TestTwoSyncsOfOneSecondAreTwoRecords(t *testing.T) {
	ps, err := server.ParseProviders(`[{"name": "argo-gate", "version": "0.1.0", "principals": ["hangar-prod/argocd/*"],
	  "kinds": ["deploy.outcome", "deploy.exception"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(t, "")
	cfg.Providers, cfg.Signer, cfg.TokenIssuer = ps, signer(t), "clearance"
	f := newFixture(t, cfg)
	report := func(ch gate.Change, phase, end string) answer {
		t.Helper()
		name := agent.OperationName(agent.Application{UID: "uid-app", Op: &agent.Operation{Phase: phase, StartedAt: "2026-12-31T21:31:22Z",
			FinishedAt: end, Revisions: []string{ch.Head}}})
		out := map[string]any{"applied": phase == "Succeeded", "phase": phase}
		if phase == "Succeeded" {
			out["digests"] = map[string]any{"sha256": ch.TreeDigest}
		}
		a := f.do("POST", "/v1/records", argo, map[string]any{"provider": "argo-gate", "kind": "deploy.outcome", "record": map[string]any{
			"app": ch.App, "target": "app-gate-api-prod/gate-api@" + ch.Head, "result": "reported",
			"destination": map[string]any{"cluster": ch.Cluster, "environment": ch.Env}, "change": map[string]any{"id": ch.ID}, "outcome": out,
			"source": map[string]any{"provider": "argocd-agent/0.0.0", "name": agent.SourceName, "event_id": agent.EventID(name)}}}).want(t, 200, "")
		if a.body["duplicate"] != nil {
			t.Fatalf("%s of %s is a duplicate: %v", phase, ch.ID, a.body)
		}
		return a
	}
	revoked := func(id string) (n int) {
		for _, r := range f.toolRecords("deploy.revoke") {
			if c, _ := r["change"].(map[string]any); c["id"] == id {
				n++
			}
		}
		return n
	}
	before := f.clearedChange(t, headSHA)
	report(before, "Succeeded", "2026-12-31T21:31:21Z")
	next := f.clearedChange(t, strings.Repeat("8", 40))
	report(before, "Succeeded", "2026-12-31T21:31:22Z") // the drift correction
	if revoked(before.ID) != 0 {
		t.Fatal("the version that runs lost its token before the next one was applied")
	}
	report(next, "Succeeded", "2026-12-31T21:31:39Z")
	if oc := f.stored(t, next.ID).Outcome; oc == nil || !oc.Applied {
		t.Fatalf("the second outcome is not attached: %+v", oc)
	}
	if revoked(before.ID) != 1 {
		t.Errorf("%d revokes of the version before, want 1", revoked(before.ID))
	}
	report(next, "Error", "2026-12-31T21:31:40Z")
	got := f.stored(t, next.ID)
	t.Logf("after the second end: state %s, outcome %+v", got.State, got.Outcome)
	if got.State != gate.StateCleared || revoked(next.ID) != 0 {
		t.Errorf("the version that runs is %s with %d revokes", got.State, revoked(next.ID))
	}
	if n := len(f.toolRecords("deploy.outcome")); n != 4 {
		t.Errorf("%d outcomes are recorded, want 4", n)
	}
}
