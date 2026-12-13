package gate_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// verifierFor is the pipeline verifier of app (app-<app>-cicd/pipeline-runner), which may register that app's trees.
func verifierFor(app string) authn.Principal {
	return authn.Principal{ID: "app-" + app + "-cicd/pipeline-runner", Kind: authn.KindServiceAccount}
}

func (f *fixture) registerBy(t *testing.T, p authn.Principal, body any) *gate.Change {
	t.Helper()
	c, err := f.svc.Register(f.ctx, p, body)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// seed writes c to the store as it stands, under c.ID, as a release before this one could have left it.
func (f *fixture) seed(t *testing.T, c *gate.Change) {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error {
		return tx.PutChange(f.ctx, store.Change{ID: c.ID, App: c.App, Env: c.Env, State: c.State, Repo: c.Repo, Head: c.Head,
			PR: int(c.PR), ExpiresAt: c.ExpiresAt.Time, Record: raw})
	}); err != nil {
		t.Fatal(err)
	}
}

// One repository and commit rendered for another app, environment or cluster is another change: each holds on its
// own, and clearing one leaves the other holding.
func TestOneCommitForTwoTargetsIsTwoChanges(t *testing.T) {
	for _, c := range []struct {
		name string
		over map[string]any
		who  authn.Principal
	}{
		{"app", map[string]any{"app": "gate-web"}, verifierFor("gate-web")},
		{"env", map[string]any{"env": "staging"}, verifierFor("gate-api")},
		{"cluster", map[string]any{"cluster": "hangar-dev"}, verifierFor("gate-api")},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, pr := range []string{"7", "0"} {
				f := newGate(t)
				one := f.registerBy(t, verifierFor("gate-api"), change(map[string]any{"objects": replicas, "pr": json.Number(pr)}))
				over := map[string]any{"objects": replicas, "pr": json.Number(pr)}
				for k, v := range c.over {
					over[k] = v
				}
				two := f.registerBy(t, c.who, change(over))
				if one.ID == two.ID || one.State != gate.StateHolding || two.State != gate.StateHolding {
					t.Fatalf("pr %s: %s %s, %s %s", pr, one.ID, one.State, two.ID, two.State)
				}
				if got := f.get(t, two.ID); got.App != two.App || got.Env != two.Env || got.Cluster != two.Cluster {
					t.Fatalf("pr %s: the second change is stored as %s/%s on %s", pr, got.App, got.Env, got.Cluster)
				}
				out, err := f.svc.Clear(f.ctx, principals["tower"], one.ID, "user:erin")
				if err != nil || out.State != gate.StateCleared {
					t.Fatal(out, err)
				}
				if got := f.get(t, two.ID); got.State != gate.StateHolding {
					t.Fatalf("pr %s: clearing %s moved %s to %s", pr, one.ID, two.ID, got.State)
				}
				// The other target registering again is answered with its own change, still holding.
				again := f.registerBy(t, c.who, change(over))
				if again.ID != two.ID || again.State != gate.StateHolding {
					t.Fatalf("pr %s: %s %s", pr, again.ID, again.State)
				}
			}
		})
	}
}

// A saved Terraform plan's id is unchanged: these are the ids the release before computed for the same requests.
func TestATerraformPlanKeepsItsID(t *testing.T) {
	r := gate.ChangeRequest{App: "infra", Env: "default", Cluster: "s3:acme/prod.tfstate#default", Repo: "acme/infra", PR: 3,
		Head: "0123456789abcdef0123456789abcdef01234567",
		Subject: &gate.Subject{Kind: gate.KindTerraformPlan, PlanDigest: "sha256:ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
			Workspace: &gate.Workspace{Backend: "s3", Key: "acme/prod.tfstate", Name: "default"}}}
	if got := r.ID(); got != "ch-7ea3c6b2734b2d9b" {
		t.Fatalf("a terraform plan's id moved: %s", got)
	}
	// Another app, environment or cluster does not move a plan's id: the plan is the change.
	r2 := r
	r2.App, r2.Env, r2.Cluster = "other", "other", "other"
	if r2.ID() != r.ID() {
		t.Fatal(r2.ID())
	}
	// A plan subject without a workspace (ParseRequest never gives one) keeps sha256("repo#pr@head").
	r3 := r
	r3.Subject = &gate.Subject{Kind: gate.KindTerraformPlan, PlanDigest: r.Subject.PlanDigest}
	if got := r3.ID(); got != "ch-3d5ee833c4f7aa46" {
		t.Fatalf("a plan without a workspace moved its id: %s", got)
	}
}

// A change stored under the registration's id that is of another app (or environment, cluster, repository) is refused
// DG-CHANGE-MISMATCH, and the registration changes nothing.
func TestAStoredChangeOfAnotherTargetIsRefused(t *testing.T) {
	for _, field := range []string{"app", "env", "cluster", "repo"} {
		t.Run(field, func(t *testing.T) {
			f := newGate(t)
			a := f.register(t, "ci", change(map[string]any{"objects": replicas}))
			out, err := f.svc.Clear(f.ctx, principals["tower"], a.ID, "user:erin")
			if err != nil || out.State != gate.StateCleared {
				t.Fatal(out, err)
			}
			// Force a collision: the cleared change, as it stands, under the id another registration computes.
			over := map[string]any{"objects": replicas, "app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": "jfillman/gitops-gate-api"}
			who := verifierFor("gate-api")
			switch field {
			case "app":
				over["app"], who = "gate-web", verifierFor("gate-web")
			case "env":
				over["env"] = "staging"
			case "cluster":
				over["cluster"] = "hangar-dev"
			case "repo":
				over["repo"] = "jfillman/gitops-gate-web"
			}
			req, err := gate.ParseRequest(change(over))
			if err != nil {
				t.Fatal(err)
			}
			stored := f.get(t, a.ID)
			stored.ID = req.ID()
			f.seed(t, stored)
			before := len(f.records(t, ""))
			_, err = f.svc.Register(f.ctx, who, change(over))
			if r, s := ruleOf(err); r != "DG-CHANGE-MISMATCH" || s != 409 {
				t.Fatal(err)
			}
			if len(f.records(t, "")) != before {
				t.Fatal("a refused registration recorded something")
			}
			if got := f.get(t, req.ID()); got.App != "gate-api" || got.State != gate.StateCleared || got.UpdatedAt != stored.UpdatedAt {
				t.Fatalf("a refused registration moved the stored change: %+v", got)
			}
		})
	}
}

// A decided change registered again with another bound tree is refused; a holding one takes the new request and is
// classified again.
func TestADecidedChangeOfAnotherTreeIsRefusedAndAHoldingOneIsReclassified(t *testing.T) {
	other := canon.SHA256Hex([]byte("another rendered tree"))

	f := newGate(t)
	cleared := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if cleared.State != gate.StateCleared {
		t.Fatal(cleared.State)
	}
	before := len(f.records(t, ""))
	_, err := f.svc.Register(f.ctx, principals["ci"], change(map[string]any{"objects": imageBump, "treeDigest": "sha256:" + other}))
	if r, s := ruleOf(err); r != "DG-CHANGE-MISMATCH" || s != 409 {
		t.Fatal(err)
	}
	if len(f.records(t, "")) != before || f.get(t, cleared.ID).TreeDigest != tree {
		t.Fatal("a refused registration changed something")
	}
	// The same tree (with or without the sha256: prefix) is the change as it stands.
	for _, d := range []string{tree, "sha256:" + tree} {
		if again := f.register(t, "ci", change(map[string]any{"objects": imageBump, "treeDigest": d})); again.ID != cleared.ID || again.State != gate.StateCleared {
			t.Fatal(again.ID, again.State)
		}
	}
	// A placeholder tree is not compared.
	if again := f.register(t, "ci", change(map[string]any{"objects": imageBump, "treeDigest": strings.Repeat("0", 64)})); again.ID != cleared.ID {
		t.Fatal(again.ID)
	}

	// A denied change is decided too.
	f = newGate(t)
	denied := f.register(t, "ci", change(map[string]any{"objects": replicas}))
	if _, err := f.svc.Deny(f.ctx, principals["tower"], denied.ID, "no", "user:erin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Register(f.ctx, principals["ci"], change(map[string]any{"objects": replicas, "treeDigest": other})); func() string { r, _ := ruleOf(err); return r }() != "DG-CHANGE-MISMATCH" {
		t.Fatal(err)
	}

	// A holding change is not refused: the new request re-classifies it.
	f = newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": replicas}))
	if held.State != gate.StateHolding || held.Tier != 2 {
		t.Fatal(held.State, held.Tier)
	}
	again, err := f.svc.Register(f.ctx, principals["ci"], change(map[string]any{"objects": imageBump, "treeDigest": other}))
	if err != nil || again.ID != held.ID || again.Tier != 1 || again.State != gate.StateCleared {
		t.Fatal(again, err)
	}
}

// Upgrade: a change a release before 0.69.1 stored under its old id (sha256 of "repo#pr@head"), cleared for app A at
// tree T, still answers A's registration of T at a pushed commit (matched by tree, not by id); app B at the same commit
// and tree, which only that change covered before, is a new change and holds.
func TestAChangeStoredUnderTheOldIDStillCoversItsOwnAppOnly(t *testing.T) {
	f := newGate(t)
	pushed := map[string]any{"objects": replicas, "pr": json.Number("0")}
	req, err := gate.ParseRequest(change(pushed))
	if err != nil {
		t.Fatal(err)
	}
	cl, err := gate.Classify(req, f.svc.Policy, f.svc.Tools, nil)
	if err != nil || cl.Decision != "hold" {
		t.Fatal(cl, err)
	}
	old := gate.Open(req, cl, T0, "app-gate-api-cicd/pipeline-runner")
	old.ID = "ch-" + canon.SHA256Hex([]byte("jfillman/gitops-gate-api#0@" + head))[:16]
	if old.ID == req.ID() {
		t.Fatal("the old and new ids agree")
	}
	people := "people"
	now := gate.PyTime{Time: T0}
	old.State, old.ClearedBy, old.DecidedAt = gate.StateCleared, &people, &now
	f.seed(t, old)

	f.clock.advance(5 * 60e9)
	a := f.registerBy(t, verifierFor("gate-api"), change(pushed))
	if a.ID != old.ID || a.State != gate.StateCleared {
		t.Fatalf("app A is answered with %s %s, want the cleared %s", a.ID, a.State, old.ID)
	}
	webOver := map[string]any{"objects": replicas, "pr": json.Number("0"), "app": "gate-web"}
	b := f.registerBy(t, verifierFor("gate-web"), change(webOver))
	webReq, _ := gate.ParseRequest(change(webOver))
	if b.ID == old.ID || b.ID != webReq.ID() || b.State != gate.StateHolding {
		t.Fatalf("app B is answered with %s %s", b.ID, b.State)
	}
	if got := f.get(t, old.ID); got.State != gate.StateCleared || got.App != "gate-api" {
		t.Fatal(got.State, got.App)
	}
}

// A holding change re-registered with another bound tree takes that tree: cleared by policy under the new tree, it is
// stored with the new tree's digest and objects, so a pushed commit of the first tree is not answered by it.
func TestAHoldingChangeTakesTheNewTree(t *testing.T) {
	t2 := canon.SHA256Hex([]byte("a tier-2 tree"))
	t0 := canon.SHA256Hex([]byte("a tree policy clears"))
	f := newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": replicas, "treeDigest": t2}))
	if held.State != gate.StateHolding || held.Tier != 2 {
		t.Fatal(held.State, held.Tier)
	}
	again := f.register(t, "ci", change(map[string]any{"objects": imageBump, "treeDigest": "sha256:" + t0}))
	if again.ID != held.ID || again.State != gate.StateCleared || again.Tier != 1 {
		t.Fatal(again.ID, again.State, again.Tier)
	}
	stored := f.get(t, held.ID)
	if bare := strings.TrimPrefix(stored.TreeDigest, "sha256:"); bare != t0 {
		t.Fatalf("the cleared change is stored with tree %s, want %s", stored.TreeDigest, t0)
	}
	if stored.Subject == nil || stored.Subject.Digests["sha256"] != t0 || len(stored.Objects) != 1 ||
		stored.Objects[0].Fields[0] != "/spec/template/spec/containers/0/image" {
		t.Fatalf("the change does not describe the tree it names: %+v %+v", stored.Subject, stored.Objects)
	}
	// A pushed commit of the tier-2 tree is not covered: no cleared change names it, so it is a new change and holds.
	pushed := f.register(t, "ci", change(map[string]any{"objects": replicas, "treeDigest": t2, "pr": json.Number("0")}))
	if pushed.ID == held.ID || pushed.State != gate.StateHolding {
		t.Fatalf("a pushed commit of the held tree is answered with %s %s", pushed.ID, pushed.State)
	}
	// The tree it now names is covered.
	covered := f.register(t, "ci", change(map[string]any{"objects": imageBump, "treeDigest": t0, "pr": json.Number("0"), "head": strings.Repeat("c", 40)}))
	if covered.ID != held.ID || covered.State != gate.StateCleared {
		t.Fatal(covered.ID, covered.State)
	}
}

// A saved Terraform plan is one change whoever registers it: the same plan under another app, environment or cluster
// is the stored change, returned as it stands, not refused.
func TestAPlanUnderAnotherTargetIsReturned(t *testing.T) {
	r := res("aws_instance.a", "aws_instance", update, "/tags")
	f := newGate(t)
	one := f.register(t, "ci", tfChange(plan(nil, r), map[string]any{"app": "gate-api", "env": "prod", "cluster": nil}))
	for _, over := range []map[string]any{
		{"app": "network", "env": "prod", "cluster": nil},
		{"app": "gate-api", "env": "lab", "cluster": nil},
		{"app": "gate-api", "env": "prod", "cluster": "hangar-dev"},
	} {
		two, err := f.svc.Register(f.ctx, principals["ci"], tfChange(plan(nil, r), over))
		if err != nil || two.ID != one.ID || two.App != one.App || two.State != one.State {
			t.Fatalf("%v: %v %+v", over, err, two)
		}
	}
}

// An approval clears the tree it was given for: a holding change that takes another tree sets aside the approvals
// given before, so an outside approval alone does not clear the new tree; the owner approves it again, and then it
// clears.
func TestAHoldingChangeThatTakesAnotherTreeSetsAsideItsApprovals(t *testing.T) {
	other := canon.SHA256Hex([]byte("another rendered tree"))
	f := newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": secret}))
	out, err := f.svc.Clear(f.ctx, principals["erin"], held.ID, "")
	if err != nil || out.State != gate.StateHolding || out.Tier != 3 {
		t.Fatal(out, err)
	}
	again := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": other}))
	if again.ID != held.ID || again.State != gate.StateHolding || len(again.Approvals) != 1 || again.Approvals[0].Counts() ||
		!strings.HasPrefix(again.Approvals[0].SetAside, "approved for tree ") {
		t.Fatalf("%s %s %+v", again.ID, again.State, again.Approvals)
	}
	if recs := f.records(t, "deploy.people"); len(recs) == 0 || !strings.Contains(recs[len(recs)-1]["result"].(string), "approval of user:erin set aside") {
		t.Fatal(recs)
	}
	out, err = f.svc.Clear(f.ctx, principals["root"], held.ID, "")
	if err != nil || out.State != gate.StateHolding {
		t.Fatalf("an outside approval cleared the new tree on an owner approval of the old one: %v %v", out.State, err)
	}
	out, err = f.svc.Clear(f.ctx, principals["erin"], held.ID, "")
	if err != nil || out.State != gate.StateCleared || len(gate.CountedApprovals(out.Approvals)) != 2 {
		t.Fatal(out, err)
	}
	if bare := strings.TrimPrefix(f.get(t, held.ID).TreeDigest, "sha256:"); bare != other {
		t.Fatal(bare)
	}
	// The same person may not approve the tree the change names twice.
	f = newGate(t)
	held = f.register(t, "ci", change(map[string]any{"objects": secret}))
	if _, err := f.svc.Clear(f.ctx, principals["erin"], held.ID, ""); err != nil {
		t.Fatal(err)
	}
	f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": other}))
	if _, err := f.svc.Clear(f.ctx, principals["erin"], held.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Clear(f.ctx, principals["erin"], held.ID, ""); func() string { r, _ := ruleOf(err); return r }() != "DG-TWICE" {
		t.Fatal(err)
	}
}

// A holding change denied because the new request's clearance.yaml loosens the baseline takes that request's tree
// first: the denial describes the tree it denied, and the same request again is answered with it.
func TestAHoldingChangeDeniedForItsPolicyTakesTheNewTree(t *testing.T) {
	other := canon.SHA256Hex([]byte("another rendered tree"))
	f := newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": replicas}))
	if held.State != gate.StateHolding {
		t.Fatal(held.State)
	}
	body := map[string]any{"objects": imageBump, "treeDigest": other, "policy": map[string]any{"ttlDays": 99}}
	denied := f.register(t, "ci", change(body))
	if denied.ID != held.ID || denied.State != gate.StateDenied {
		t.Fatal(denied.ID, denied.State)
	}
	stored := f.get(t, held.ID)
	if bare := strings.TrimPrefix(stored.TreeDigest, "sha256:"); bare != other || stored.Subject == nil ||
		stored.Subject.Digests["sha256"] != other || len(stored.Objects) != 1 ||
		stored.Objects[0].Fields[0] != "/spec/template/spec/containers/0/image" {
		t.Fatalf("the denial does not describe the tree it denied: %s %+v %+v", stored.TreeDigest, stored.Subject, stored.Objects)
	}
	retry, err := f.svc.Register(f.ctx, principals["ci"], change(body))
	if err != nil || retry.ID != held.ID || retry.State != gate.StateDenied {
		t.Fatal(retry, err)
	}
}
