package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/definitions/deftest"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/vocab"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
)

type oneOwner struct{}

func (oneOwner) OwnerOf(context.Context, string) string { return "group:default/team-gate" }

type twoPeople struct{}

func (twoPeople) Groups(_ context.Context, p string) []string {
	return map[string][]string{"user:erin": {"group:default/team-gate"}, "user:root": {"group:default/admins"}}[p]
}

// waitChange is the change id the PreSync wait Job of a held render waits on.
func waitChange(t *testing.T, objs []map[string]any) string {
	t.Helper()
	job := objs[len(objs)-3] // the hook: its ConfigMap and the ordinary Job follow (syncjob_test.go)
	if job["kind"] != "Job" {
		t.Fatalf("the render's last object but two is %v, not the PreSync wait Job", job["kind"])
	}
	c := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	args := c["args"].([]any)
	if len(args) < 2 || args[0] != "--change" {
		t.Fatalf("%v", args)
	}
	return args[1].(string)
}

// Two Applications rendered from the same commit (here the same tree too) are two changes: each waits on its own,
// and clearing one does not release the other's wait.
func TestTwoApplicationsOnOneCommitWaitOnTheirOwnChanges(t *testing.T) {
	vocab.Set(vocabtest.Lab())
	api, web := newEnv(t), newEnv(t)
	web.cfg.App, web.cfg.AppName = "gate-web", "gate-web-prod"
	st := memory.New()
	svc := gate.NewService(gate.Config{Verifiers: []string{"hangar-prod/argocd-apps/argocd-apps-repo-server"}, Admins: []string{"user:root"}}, st,
		func() time.Time { return api.now })
	svc.Tools, svc.Owners, svc.Directory = deftest.Tools(), oneOwner{}, twoPeople{}
	core := inProcess{svc, authn.Principal{ID: "hangar-prod/argocd-apps/argocd-apps-repo-server", Kind: authn.KindForeignWorkload}}
	api.d.Core, web.d.Core = core, core

	o, apiObjs, err := api.generate(t)
	if err != nil || o != Held {
		t.Fatal(o, err)
	}
	o, webObjs, err := web.generate(t)
	if err != nil || o != Held {
		t.Fatal(o, err)
	}
	apiID, webID := waitChange(t, apiObjs), waitChange(t, webObjs)
	if apiID == webID {
		t.Fatalf("both Applications wait on %s", apiID)
	}
	state := func(id string) *gate.Change {
		t.Helper()
		row, err := st.Change(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		c, err := gate.FromRecord(row.Record)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := state(webID); c.App != "gate-web" || c.State != gate.StateHolding {
		t.Fatal(c.App, c.State)
	}

	// People clear gate-api's change (an owner, and an outside person when its tier asks for one).
	for _, who := range []string{"user:erin", "user:root"} {
		if state(apiID).State == gate.StateCleared {
			break
		}
		if _, err := svc.Clear(context.Background(), authn.Principal{ID: who, Kind: authn.KindPerson}, apiID, ""); err != nil {
			t.Fatal(who, err)
		}
	}
	if c := state(apiID); c.State != gate.StateCleared {
		t.Fatal(c.State)
	}
	// gate-web's wait polls its own change, which is still holding; its next render is still held on that change.
	if c := state(webID); c.State != gate.StateHolding {
		t.Fatalf("clearing %s moved %s to %s", apiID, webID, c.State)
	}
	api.now, web.now = api.now.Add(5*time.Minute), web.now.Add(5*time.Minute)
	o, webObjs, err = web.generate(t)
	if err != nil || o != Held || waitChange(t, webObjs) != webID {
		t.Fatal(o, err)
	}
	// gate-api's next render is cleared, on its own change.
	o, apiObjs, err = api.generate(t)
	if err != nil || o != Cleared {
		t.Fatal(o, err)
	}
	for _, obj := range apiObjs {
		if ann(obj)[AnnGrant] != apiID {
			raw, _ := json.Marshal(ann(obj))
			t.Fatalf("%v is stamped %s, want the grant %s", keyOf(obj), raw, apiID)
		}
	}
}
