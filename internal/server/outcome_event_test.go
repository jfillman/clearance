package server_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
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

// spyFixture is a core's store behind a second server whose OnOutcome hook records the seq of each record it is given.
func spyFixture(t *testing.T, providers string) (*fixture, *[]int64) {
	t.Helper()
	ps, err := server.ParseProviders(providers)
	if err != nil {
		t.Fatal(err)
	}
	c, err := core.Build(context.Background(), core.Config{Memory: true, Version: "test", Providers: ps, Auth: core.DevAuthenticator(),
		MaxClockSkew: -1}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	var mu sync.Mutex
	seen := &[]int64{}
	srv, err := server.New(context.Background(), server.Options{Store: c.Store, Engine: c.Engine, Auth: core.DevAuthenticator(),
		Providers: ps, Version: "test", MaxClockSkew: -1, Log: quiet,
		OnOutcome: func(r store.Record) {
			seq, _ := gate.SeqInt(r["seq"])
			mu.Lock()
			*seen = append(*seen, seq)
			mu.Unlock()
		}})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return &fixture{t: t, core: c, srv: hs}, seen
}

// An outcome whose first answer was lost (the row committed, the answer did not arrive) is asked again with the same
// event id: the duplicate answer re-notifies the signer with the first record, so the outcome is still attested.
func TestADuplicateOutcomeRenotifiesTheSignerWithTheFirstRecord(t *testing.T) {
	f, seen := spyFixture(t, `[{"name": "argo-gate", "version": "0.1.0", "principals": ["hangar-prod/argocd/*"], "kinds": ["deploy.outcome"]}]`)
	body := map[string]any{"provider": "argo-gate", "kind": "deploy.outcome", "record": map[string]any{
		"app": "gate-api", "target": "app-gate-api-prod/gate-api@abc123", "result": "applied",
		"destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"},
		"change":      map[string]any{"id": "chg-1"},
		"outcome":     map[string]any{"applied": true, "digests": map[string]any{"sha256": strings.Repeat("c", 64)}},
		"source":      map[string]any{"provider": "argocd-agent/0.0.0", "name": "argocd-agent", "event_id": "uid-app@2026-11-07T12:00:00Z"}}}
	first := f.do("POST", "/v1/records", argo, body).want(t, 200, "")
	seq := int64(first.body["seq"].(float64))
	if len(*seen) != 1 || (*seen)[0] != seq {
		t.Fatalf("after the first post: %v, seq %d", *seen, seq)
	}
	again := f.do("POST", "/v1/records", argo, body).want(t, 200, "")
	if again.body["duplicate"] != true || again.body["seq"] != first.body["seq"] {
		t.Fatalf("%v then %v", first.body, again.body)
	}
	if len(*seen) != 2 || (*seen)[1] != seq {
		t.Fatalf("the duplicate did not notify with the first record: %v, seq %d", *seen, seq)
	}
}

// Only a deploy.outcome is re-notified: a duplicate of another kind calls nothing.
func TestADuplicateOfAnotherKindDoesNotNotifyTheSigner(t *testing.T) {
	vocabtest.Use(t, vocabtest.Lab())
	f, seen := spyFixture(t, `[{"name": "fake-trail", "version": "0.1.0", "principals": ["observed-system/fake-trail"], "kinds": ["observation"]}]`)
	body := map[string]any{"provider": "fake-trail", "kind": "observation", "record": observation("e-1", "RunInstances", true)}
	f.do("POST", "/v1/records", observer, body).want(t, 200, "")
	if r := f.do("POST", "/v1/records", observer, body).want(t, 200, ""); r.body["duplicate"] != true {
		t.Fatalf("not a duplicate: %v", r.body)
	}
	if len(*seen) != 0 {
		t.Fatalf("a non-outcome notified the signer: %v", *seen)
	}
}
