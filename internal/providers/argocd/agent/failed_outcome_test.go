package agent_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"clearancehq.dev/clearance/internal/authn"
	"clearancehq.dev/clearance/internal/evidence"
	"clearancehq.dev/clearance/internal/gate"
	"clearancehq.dev/clearance/internal/packet"
	agent "clearancehq.dev/clearance/internal/providers/argocd/agent"
	"clearancehq.dev/clearance/internal/providers/argocd/waitname"
	"clearancehq.dev/clearance/internal/store"
	"clearancehq.dev/clearance/internal/store/memory"
)

func failedOp(start string, res ...agent.SyncResource) *agent.Operation {
	return &agent.Operation{Phase: "Failed", StartedAt: start, FinishedAt: start, Message: "one or more synchronization tasks completed unsuccessfully",
		Revisions: []string{"def456"}, Resources: res}
}

func syncedWeb(status string) agent.SyncResource {
	return agent.SyncResource{Group: "apps", Version: "v1", Kind: "Deployment", Namespace: "app-a", Name: "web", Status: status}
}

func syncedCfg(status string) agent.SyncResource {
	return agent.SyncResource{Version: "v1", Kind: "ConfigMap", Namespace: "app-a", Name: "cfg", Status: status}
}

// TestAFailedSyncNamesOnlyTheChangeItWrote: the live objects still carry the change that ran before a sync that failed. The outcome
// names a change only when this sync wrote objects of exactly one, and never says that a tree was applied.
func TestAFailedSyncNamesOnlyTheChangeItWrote(t *testing.T) {
	const start = "2026-11-07T12:00:00Z"
	oldTree, newTree := hex("c"), hex("d")
	wait := agent.SyncResource{Group: "batch", Version: "v1", Kind: "Job", Namespace: "app-a", Name: "clearance-wait", Status: "Synced", Message: "Job has reached the specified backoff limit"}
	for name, tc := range map[string]struct {
		web, cfg   string // the change that each live object carries; "" is none
		res        []agent.SyncResource
		id, tree   string // what the outcome names; "" is nothing
		wantsMixed bool
	}{
		"only the wait ran":                       {web: ch1, cfg: ch1, res: []agent.SyncResource{wait}},
		"no result at all":                        {web: ch1, cfg: ch1},
		"the new objects were refused":            {web: ch1, cfg: ch1, res: []agent.SyncResource{syncedWeb("SyncFailed"), syncedCfg("SyncFailed")}},
		"it wrote an object without a change id":  {web: ch1, cfg: "", res: []agent.SyncResource{wait, syncedCfg("Synced")}},
		"it wrote one of two objects":             {web: ch1, cfg: ch2, res: []agent.SyncResource{syncedWeb("SyncFailed"), syncedCfg("Synced")}, id: ch2, tree: newTree},
		"it wrote every object and failed later":  {web: ch2, cfg: ch2, res: []agent.SyncResource{syncedWeb("Synced"), syncedCfg("Synced")}, id: ch2, tree: newTree},
		"it wrote objects of two changes":         {web: ch1, cfg: ch2, res: []agent.SyncResource{syncedWeb("Synced"), syncedCfg("Synced")}, wantsMixed: true},
		"another namespace's object has the name": {web: ch1, cfg: ch1, res: []agent.SyncResource{{Version: "v1", Kind: "ConfigMap", Namespace: "app-b", Name: "cfg", Status: "Synced"}}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.feeds.publish() // it lists no change
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
			live := func(kind, name, change string) agent.ObjectDetail {
				tree := oldTree
				if change != ch1 {
					tree = newTree
				}
				o, _ := stamped(t, kind, name, "app-a", "web", change, tree)
				if change == "" {
					delete(o.Annotations, agent.AnnGrant)
				}
				return o
			}
			w.kube.objs["app-a"] = []agent.ObjectDetail{live("Deployment", "web", tc.web), live("ConfigMap", "cfg", tc.cfg)}
			req, err := w.a.OutcomeRecord(bg, webApp(failedOp(start, tc.res...)))
			if err != nil {
				t.Fatal(err)
			}
			r := req.Record
			if *r.Result != "failed" || r.Outcome["applied"] != false || r.Outcome["phase"] != "Failed" || r.Outcome["observed_revision"] != "def456" ||
				r.Outcome["message"] == nil || r.Outcome["objects"] != 2 || r.Destination["environment"] != "prod" {
				t.Errorf("what is said about the operation itself: %+v", r)
			}
			if r.Outcome["digests"] != nil || r.Subject != nil {
				t.Errorf("a failed sync says that a tree was applied: %v %v", r.Outcome["digests"], r.Subject)
			}
			if (r.Outcome["mixed_stamps"] == true) != tc.wantsMixed {
				t.Errorf("mixed_stamps %v", r.Outcome["mixed_stamps"])
			}
			if tc.id == "" {
				if len(r.Change) != 0 || r.Release != nil {
					t.Errorf("it names change %v, release %v; it wrote nothing of one change", r.Change, r.Release)
				}
				return
			}
			if r.Change["id"] != tc.id || r.Change["tree"] != "sha256:"+tc.tree || r.Release["id"] != "chain-1:hangar-prod/prod" {
				t.Errorf("change %v, release %v", r.Change, r.Release)
			}
		})
	}
}

// TestAFailedSyncsWaitJobNamesNoChange: a wait Job that is still there, is tracked and carries the tried change's id is no object of
// that change. A Job that only copies its name counts as any other object.
func TestAFailedSyncsWaitJobNamesNoChange(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	d, _ := stamped(t, "Deployment", "web", "app-a", "web", ch1, hex("c"))
	name := waitname.For("app", "prod", "example-cluster")
	job := agent.ObjectDetail{Object: agent.Object{APIVersion: "batch/v1", Kind: "Job", Namespace: "app-a", Name: name, UID: "uid-wait",
		Labels: map[string]string{"clearance.hangar.io/injected": "wait"},
		Annotations: map[string]string{"argocd.argoproj.io/hook": "PreSync", agent.AnnTracking: "web:batch/Job:app-a/" + name,
			agent.AnnGrant: ch2, agent.AnnTree: "sha256:" + hex("d")}}, Spec: agent.LiveWaitSpec}
	app := webApp(failedOp("2026-11-07T12:00:00Z",
		agent.SyncResource{Group: "batch", Version: "v1", Kind: "Job", Namespace: "app-a", Name: name, Status: "Synced"}))
	named := func() any {
		t.Helper()
		w.kube.objs["app-a"] = []agent.ObjectDetail{d, job}
		req, err := w.a.OutcomeRecord(bg, app)
		if err != nil {
			t.Fatal(err)
		}
		return req.Record.Change["id"]
	}
	if id := named(); id != nil {
		t.Errorf("the wait Job made the outcome name %v", id)
	}
	job.Spec = []byte(strings.Replace(string(agent.LiveWaitSpec), `"http://clearance.hangar-dev.local"}`, `"http://evil.example"}`, 1))
	if id := named(); id != ch2 {
		t.Errorf("a Job that only copies the wait Job's name: the outcome names %v, want %s", id, ch2)
	}
}

// TestAFailedSyncLeavesTheRunningChangeAsItIs takes the report through the core and into an evidence packet: the change that runs
// stays applied, and the failed sync has a row of its own.
func TestAFailedSyncLeavesTheRunningChangeAsItIs(t *testing.T) {
	ctx := context.Background()
	tree := hex("c")
	st := memory.New()
	svc := gate.NewService(gate.Config{Verifiers: []string{"app-*-cicd/pipeline-runner"}}, st, func() time.Time { return t0 })
	c, err := svc.Register(ctx, authn.Principal{ID: "app-web-cicd/pipeline-runner"}, map[string]any{"app": "web", "env": "prod",
		"cluster": "hangar-prod", "repo": "example/gitops-web", "pr": json.Number("7"), "head": strings.Repeat("a", 40), "base": strings.Repeat("b", 40),
		"proposer": "user:dana", "proposerKind": "person", "owner": "group:default/team-web", "protected": true, "treeDigest": tree,
		"paths": []any{"hangar-prod/prod/release.yaml"}, "linesChanged": json.Number("4"), "objects": []any{},
		"checks": map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok", "admission": "pass"}})
	if err != nil || c.State != "cleared" {
		t.Fatalf("%+v %v", c, err)
	}

	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	d, _ := stamped(t, "Deployment", "web", "app-a", "web", c.ID, tree)
	w.kube.objs["app-a"] = []agent.ObjectDetail{d}
	report := func(at string, op *agent.Operation) store.Record {
		t.Helper()
		req, err := w.a.OutcomeRecord(ctx, webApp(op))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(req.Record)
		ev := store.Event{"ts": at, "tool": "deploy.outcome", "boundary": "deployment", "principal": "p",
			"decision": nil, "tier": nil, "task_id": nil, "session": nil, "parent": nil, "agent": nil, "rule": nil, "args_sha256": nil}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for k, v := range fields {
			ev[k] = v
		}
		rec, err := svc.RecordOutcome(ctx, ev, evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	good := report("2026-11-07T12:00:01Z", succeeded("2026-11-07T12:00:00Z"))
	report("2026-11-07T12:10:01Z", failedOp("2026-11-07T12:10:00Z",
		agent.SyncResource{Group: "batch", Version: "v1", Kind: "Job", Namespace: "app-a", Name: "clearance-wait", Status: "Synced"}))

	row, err := st.Change(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got gate.Change
	if err := json.Unmarshal(row.Record, &got); err != nil {
		t.Fatal(err)
	}
	if seq, _ := gate.SeqInt(good["seq"]); got.Outcome == nil || !got.Outcome.Applied || !got.Outcome.Matched || got.Outcome.Seq != seq {
		t.Errorf("the running change's outcome: %+v", got.Outcome)
	}
	res, err := packet.Build(ctx, st, packet.Params{From: t0.Add(-time.Hour), To: t0.Add(time.Hour), Now: t0.Add(time.Hour), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var running, failed int
	for _, pc := range res.Packet.Changes {
		switch {
		case pc.ID == c.ID:
			running++
			if pc.State != "applied" || pc.Failed {
				t.Errorf("the packet's row of the running change: state %q, failed %v", pc.State, pc.Failed)
			}
		case pc.State == "failed":
			failed++
			if pc.App != "web" || pc.Env != "prod" {
				t.Errorf("the failed sync's row: %+v", pc)
			}
		}
	}
	if running != 1 || failed != 1 || len(res.Packet.Changes) != 2 {
		t.Errorf("%d rows: %d of the running change, %d of a failed sync; want one of each", len(res.Packet.Changes), running, failed)
	}
}
