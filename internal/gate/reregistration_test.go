package gate_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// infraWorkflow is a GitHub Actions workflow of the repository tfChange's plans are of.
var infraWorkflow = authn.Principal{ID: "github:repo:jfillman/hangar-infra:pull_request", Kind: authn.KindGitHubActions,
	Claims: map[string]any{"repository": "jfillman/hangar-infra"}}

// networkPipeline is the pipeline verifier of the app tfChange's plans are for.
var networkPipeline = authn.Principal{ID: "app-network-cicd/pipeline-runner", Kind: authn.KindServiceAccount}

func because(r map[string]any, reason string) map[string]any {
	r["actionReason"] = reason
	return r
}

// One saved plan does one thing: a registration of the same plan that says it does another is refused, whoever sends it and
// whether the change holds or is decided, and the stored change stays as it is.
func TestOnePlanHasOneListOfResources(t *testing.T) {
	targeted := map[string]any{"targeted": true}
	tags := func() map[string]any { return res("aws_instance.a", "aws_instance", update, "/tags/x", "/tags/y") }
	for _, c := range []struct {
		name         string
		first, again map[string]any
		state        string
	}{
		{"none", plan(nil, res("aws_vpc.b", "aws_vpc", destroy)), plan(nil), gate.StateHolding},
		{"one fewer", plan(nil, tags(), res("aws_vpc.b", "aws_vpc", destroy)), plan(nil, tags()), gate.StateHolding},
		{"another one", plan(nil, res("aws_vpc.b", "aws_vpc", destroy)), plan(nil, res("aws_vpc.c", "aws_vpc", destroy)), gate.StateHolding},
		{"another action", plan(nil, res("aws_vpc.b", "aws_vpc", destroy)), plan(nil, res("aws_vpc.b", "aws_vpc", noop)), gate.StateHolding},
		{"another field", plan(nil, res("aws_vpc.b", "aws_vpc", update, "/cidr_block")), plan(nil, res("aws_vpc.b", "aws_vpc", update, "/tags")), gate.StateHolding},
		{"no action reason", plan(nil, because(res("aws_instance.a", "aws_instance", replace), "replace_by_request")),
			plan(nil, res("aws_instance.a", "aws_instance", replace)), gate.StateHolding},
		{"not targeted", plan(targeted, tags()), plan(nil, tags()), gate.StateHolding},
		{"targeted after all", plan(nil, tags()), plan(targeted, tags()), gate.StateCleared},
		{"more, once cleared", plan(nil, tags()), plan(nil, tags(), res("aws_vpc.b", "aws_vpc", destroy)), gate.StateCleared},
		{"more, once cleared as changing nothing", plan(nil), plan(nil, res("aws_vpc.b", "aws_vpc", destroy)), gate.StateCleared},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, _ := withTokens(t)
			f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, infraWorkflow.ID, repoServer.ID)
			was := f.registerBy(t, infraWorkflow, tfChange(c.first, nil))
			if was.State != c.state {
				t.Fatalf("%s tier %d", was.State, was.Tier)
			}
			for _, who := range []authn.Principal{infraWorkflow, networkPipeline, repoServer} {
				for _, over := range []map[string]any{nil, {"pr": 0, "head": strings.Repeat("b", 40)}} {
					f.refusedWhole(t, who, tfChange(c.again, over), "DG-CHANGE-MISMATCH", 409, was.ID)
				}
			}
			// The refusal names who described the plan first.
			if _, err := f.svc.Register(f.ctx, networkPipeline, tfChange(c.again, nil)); err == nil || !strings.Contains(err.Error(), infraWorkflow.ID) {
				t.Fatal(err)
			}
		})
	}
}

// The same plan described the same way is the same change, in any order, from another commit or pull request and with new
// checks, which are judged.
func TestAPlanDescribedAgainIsReEvaluated(t *testing.T) {
	a := func(fields ...string) map[string]any { return res("aws_instance.a", "aws_instance", update, fields...) }
	b := res("aws_instance.b", "aws_instance", update, "/tags/x")
	f := newGate(t)
	pending := map[string]any{"checks": map[string]any{"ci": "pending", "provenance": "not-agent"}}
	held := f.register(t, "ci", tfChange(plan(nil, a("/tags/x", "/tags/y"), b), pending))
	if held.State != gate.StateHolding || held.Tier != 2 {
		t.Fatal(held.State, held.Tier)
	}
	for name, body := range map[string]map[string]any{
		"another order":   tfChange(plan(nil, b, a("/tags/y", "/tags/x")), pending),
		"another commit":  tfChange(plan(nil, a("/tags/x", "/tags/y"), b), map[string]any{"checks": pending["checks"], "pr": 0, "head": strings.Repeat("b", 40)}),
		"another version": tfChange(plan(map[string]any{"planJsonDigest": canon.SHA256Hex([]byte("v2")), "versions": map[string]any{"terraform": "1.9.9"}}, a("/tags/x", "/tags/y"), b), pending),
	} {
		if got := f.register(t, "ci", body); got.ID != held.ID || got.State != gate.StateHolding || got.Tier != 2 {
			t.Fatal(name, got.ID, got.State, got.Tier)
		}
	}
	if got := f.register(t, "ci", tfChange(plan(nil, b, a("/tags/y", "/tags/x")), nil)); got.ID != held.ID || got.State != gate.StateCleared || got.Tier != 1 {
		t.Fatal(got.ID, got.State, got.Tier)
	}
}

// A stored plan is read back from JSON, where an empty list, false and nothing at all can look alike, and a row can have its keys
// in another order. However its optional parts were written, in the row or in the registration, the same plan is answered by its
// change, which stays as it is, and no record is written.
func TestAPlanReadBackFromItsRowIsTheSamePlan(t *testing.T) {
	without := func(key string, m map[string]any) map[string]any {
		delete(m, key)
		return m
	}
	const quoted = `aws_instance.a["<x> & \"é\""]`
	targeted := map[string]any{"targeted": true}
	resources := func(subject map[string]any) []any { l, _ := subject["resources"].([]any); return l }
	rows := map[string]func(subject map[string]any){
		"as it is written":    func(map[string]any) {},
		"targeted left out":   func(s map[string]any) { without("targeted", s) },
		"empty lists written": func(s map[string]any) { emptyFields(resources(s), []any{}) },
		"null lists written":  func(s map[string]any) { emptyFields(resources(s), nil) },
		"no resources: null":  func(s map[string]any) { nullWhenEmpty(s, nil) },
		"no resources: []":    func(s map[string]any) { nullWhenEmpty(s, []any{}) },
	}
	states := map[string]bool{}
	for name, same := range map[string][]map[string]any{
		"no fields": {
			plan(nil, res(quoted, "aws_instance", destroy)),
			plan(nil, without("fields", res(quoted, "aws_instance", destroy))),
			without("targeted", plan(nil, without("fields", res(quoted, "aws_instance", destroy)))),
		},
		"an update with no fields": {
			plan(nil, res("aws_instance.a", "aws_instance", update)),
			plan(nil, without("fields", res("aws_instance.a", "aws_instance", update))),
		},
		"fields": {
			plan(nil, res("aws_instance.a", "aws_instance", update, "/tags/x", "/tags/y")),
			without("targeted", plan(nil, res("aws_instance.a", "aws_instance", update, "/tags/y", "/tags/x"))),
		},
		"no resources": {plan(nil), plan(map[string]any{"resources": nil}), without("targeted", plan(nil))},
		"targeted, with an action reason": {
			plan(targeted, because(res("aws_instance.a", "aws_instance", replace), "replace_by_request")),
			plan(targeted, without("fields", because(res("aws_instance.a", "aws_instance", replace), "replace_by_request"))),
		},
	} {
		for row, write := range rows {
			if name == "targeted, with an action reason" && row == "targeted left out" {
				continue // that row is another plan's
			}
			t.Run(name+", "+row, func(t *testing.T) {
				for i, first := range same {
					f := newGate(t)
					stored := f.register(t, "ci", tfChange(first, nil))
					states[stored.State] = true
					f.rewriteSubject(t, stored.ID, write)
					before, n := f.get(t, stored.ID), len(f.changeRecords(t))
					for j, again := range same {
						got, err := f.svc.Register(f.ctx, principals["ci"], tfChange(again, nil))
						if err != nil {
							t.Fatalf("stored as %d, registered again as %d: %v", i, j, err)
						}
						if got.ID != stored.ID || got.State != stored.State || got.Tier != before.Tier {
							t.Fatalf("stored as %d, registered again as %d: %s %s tier %d, want %s %s tier %d", i, j, got.ID, got.State, got.Tier,
								stored.ID, stored.State, before.Tier)
						}
					}
					if got := len(f.changeRecords(t)); got != n {
						t.Fatalf("stored as %d: the same plan again wrote %d records", i, got-n)
					}
				}
			})
		}
	}
	if !states[gate.StateHolding] || !states[gate.StateCleared] {
		t.Fatalf("the cases cover only %v", states)
	}
}

// emptyFields writes v as the fields of each resource that has none.
func emptyFields(resources []any, v any) {
	for _, r := range resources {
		if r := r.(map[string]any); r["fields"] == nil {
			r["fields"] = v
		}
	}
}

// nullWhenEmpty writes v as the resources of a plan that has none.
func nullWhenEmpty(subject map[string]any, v any) {
	if subject["resources"] == nil {
		subject["resources"] = v
	}
}

// rewriteSubject takes a stored change's row apart as JSON, lets write change its subject, and stores it with its keys in the order
// that the encoding of a map has, which is not the order of the change's own.
func (f *fixture) rewriteSubject(t *testing.T, id string, write func(subject map[string]any)) {
	t.Helper()
	row, err := f.st.Change(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := canon.Parse(row.Record)
	if err != nil {
		t.Fatal(err)
	}
	write(doc.(map[string]any)["subject"].(map[string]any))
	if row.Record, err = json.MarshalIndent(doc, "", " "); err != nil {
		t.Fatal(err)
	}
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutChange(f.ctx, row) }); err != nil {
		t.Fatal(err)
	}
}

// A plan's change keeps the target it was registered for first. Registered for another one it is judged for its own: neither
// an environment that is not protected nor another app's owner group changes the hold.
func TestAPlanIsJudgedForItsOwnTarget(t *testing.T) {
	p := plan(nil, res("aws_instance.a", "aws_instance", update, "/ami"))
	elsewhere := map[string]any{"env": "dev", "app": "billing", "owner": "group:default/team-billing"}
	f := newGate(t)
	f.svc.Config.Protected = []string{"*/lab"}
	f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, repoServer.ID)
	held := f.register(t, "ci", tfChange(p, nil))
	if held.State != gate.StateHolding || held.Tier != 2 || held.Requirement.OwnerGroup != owner {
		t.Fatal(held.State, held.Tier, held.Requirement)
	}
	for _, who := range []authn.Principal{principals["ci"], networkPipeline, repoServer} {
		got := f.registerBy(t, who, tfChange(p, elsewhere))
		if got.ID != held.ID || got.State != gate.StateHolding || got.Tier != 2 || !got.Protected || got.Env != "lab" || got.Owner != owner ||
			!reflect.DeepEqual(got.Requirement, held.Requirement) {
			t.Fatalf("%s: %s tier %d %+v", who.ID, got.State, got.Tier, got.Requirement)
		}
	}

	// Cleared first because its environment is not protected, it does not answer for one that is.
	f = newGate(t)
	f.svc.Config.Protected = []string{"*/lab"}
	dev := f.register(t, "ci", tfChange(p, elsewhere))
	if dev.State != gate.StateCleared || dev.Tier != 0 {
		t.Fatal(dev.State, dev.Tier)
	}
	f.refusedWhole(t, principals["ci"], tfChange(p, nil), "DG-CHANGE-MISMATCH", 409, dev.ID)
	if again := f.register(t, "ci", tfChange(p, map[string]any{"env": "dev", "app": "network"})); again.ID != dev.ID || again.State != gate.StateCleared {
		t.Fatal(again.ID, again.State)
	}
}

// A verifier bound to an app registers a stored plan again when the plan is for its app or a verifier of its app registered it. It is
// refused for any other plan, holding or decided, and the change, its people and the commit's changes stay as they are.
func TestABoundVerifierRegistersItsOwnPlansAgain(t *testing.T) {
	sa := func(id string) authn.Principal { return authn.Principal{ID: id, Kind: authn.KindServiceAccount} }
	foreign := func(id string) authn.Principal { return authn.Principal{ID: id, Kind: authn.KindForeignWorkload} }
	here, there := principals["billing"], foreign("c1/app-billing-cicd/pipeline-runner")
	p := plan(nil, res("aws_instance.a", "aws_instance", update, "/ami"))
	tags := plan(nil, res("aws_instance.a", "aws_instance", update, "/tags/x"))
	first := map[string]struct {
		body  map[string]any
		state string
	}{
		"holding": {tfChange(p, nil), gate.StateHolding},
		"cleared": {tfChange(tags, nil), gate.StateCleared},
		"denied":  {tfChange(p, map[string]any{"proposerKind": "unknown"}), gate.StateDenied},
	}
	for _, c := range []struct {
		name         string
		first, again authn.Principal
		off, ok      bool
	}{
		{"the same verifier", here, here, false, true},
		{"the same verifier of another cluster", there, there, false, true},
		{"the plan's own app", here, networkPipeline, false, true},
		{"the plan's own app in another cluster", here, foreign("c1/" + networkPipeline.ID), false, true},
		{"a third app", here, principals["ci"], false, false},
		{"a third app of another cluster", here, foreign("c1/" + principals["ci"].ID), false, false},
		{"a third app, over a workflow's plan", infraWorkflow, principals["ci"], false, false},
		{"another account of the same namespace", here, sa("app-billing-cicd/other"), false, true},
		{"the namesake in another cluster", here, there, false, true},
		{"the namesake in this cluster", there, here, false, true},
		{"over the Argo CD plugin's plan", repoServer, here, false, false},
		{"a third app, the binding off", here, principals["ci"], true, true},
		{"the Argo CD plugin", here, repoServer, false, true},
		{"a workflow of the repository", here, infraWorkflow, false, true},
	} {
		for state, was := range first {
			t.Run(c.name+", "+state, func(t *testing.T) {
				f, _ := withTokens(t)
				f.svc.Config.Verifiers = []string{"*"}
				f.svc.Config.VerifierAppBindingOff = c.off
				stored := f.registerBy(t, c.first, was.body)
				if stored.State != was.state || stored.App != "network" {
					t.Fatal(stored.State, stored.App)
				}
				if c.ok {
					if got := f.registerBy(t, c.again, was.body); got.ID != stored.ID || got.State != was.state || got.RegisteredBy != c.first.ID {
						t.Fatal(got.ID, got.State, got.RegisteredBy)
					}
					return
				}
				commit := strings.Repeat("b", 40)
				for _, over := range []map[string]any{
					nil,
					{"app": "gate-api", "owner": "group:default/team-two"},
					{"head": commit, "pr": 0, "proposer": "user:erin", "paths": []any{}, "checks": map[string]any{}},
				} {
					body := tfChange(p, over)
					if state == "cleared" {
						body = tfChange(tags, over)
					}
					f.refusedWhole(t, c.again, body, "DG-VERIFIER-APP", 403, stored.ID)
				}
				// A description that does not fit is refused for the verifier first: the answer says nothing of the plan's list.
				f.refusedWhole(t, c.again, tfChange(plan(nil), nil), "DG-VERIFIER-APP", 403, stored.ID)
				if links, err := f.st.CommitChanges(f.ctx, "jfillman/hangar-infra", commit); err != nil || len(links) != 0 {
					t.Fatal(links, err)
				}
			})
		}
	}
}

// The releases of two agents of one app from one commit to one target have one id. Each is answered only by a stored release of
// the same agent, holding or decided, whatever the tree digest is.
func TestAReleaseOfAnotherAgentDoesNotAnswerAStoredOne(t *testing.T) {
	risky := func(name string, over map[string]any) map[string]any {
		doc := defDoc(t)
		doc["name"] = name
		doc["identity"].(map[string]any)["serviceAccount"] = "autopilot-runs/" + name
		b := map[string]any{"definition": map[string]any{"name": name, "path": "agents/" + name + ".yaml", "old": nil, "new": doc}}
		for k, v := range over {
			b[k] = v
		}
		return release(nil, nil, b)
	}
	harmless := func(name string, over map[string]any) map[string]any {
		b := map[string]any{"definition": map[string]any{"name": name, "path": "agents/" + name + ".yaml", "old": defDoc(t), "new": nil}}
		for k, v := range over {
			b[k] = v
		}
		return release(nil, nil, b)
	}
	digests := map[string]map[string]any{"the same digest": nil, "another digest": {"treeDigest": treeOf("7")}, "a placeholder": {"treeDigest": placeholders[2]}}
	start := func(t *testing.T) *fixture {
		f, _ := withTokens(t)
		f.svc.Config.ImageAllow = []string{"ghcr.io/jfillman/autopilot-agent-runtime@*"}
		f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, repoServer.ID)
		return f
	}
	for name, over := range digests {
		for _, who := range []authn.Principal{principals["ci"], repoServer} {
			t.Run(name+", "+who.ID, func(t *testing.T) {
				f := start(t)
				held := f.register(t, "ci", risky("agent-a", nil))
				if held.State != gate.StateHolding || held.Subject.Name != "agent-a" {
					t.Fatal(held.State, held.Subject)
				}
				f.refusedWhole(t, who, harmless("agent-b", over), "DG-CHANGE-MISMATCH", 409, held.ID)
				if f.tokenLive(t, held.ID) {
					t.Fatal("a held release has a token")
				}
				// The same release again is the same change, and a commit of its own is a change of its own.
				if again := f.registerBy(t, who, risky("agent-a", nil)); again.ID != held.ID || again.State != gate.StateHolding || again.Tier != held.Tier {
					t.Fatal(again.ID, again.State, again.Tier)
				}
				if other := f.registerBy(t, who, harmless("agent-b", map[string]any{"pr": 41, "head": strings.Repeat("f", 40)})); other.ID == held.ID || other.State != gate.StateCleared {
					t.Fatal(other.ID, other.State)
				}

				f = start(t)
				cleared := f.register(t, "ci", harmless("agent-a", nil))
				if cleared.State != gate.StateCleared {
					t.Fatal(cleared.State)
				}
				f.refusedWhole(t, who, risky("agent-b", over), "DG-CHANGE-MISMATCH", 409, cleared.ID)
				if again := f.registerBy(t, who, harmless("agent-a", nil)); again.ID != cleared.ID || again.State != gate.StateCleared {
					t.Fatal(again.ID, again.State)
				}
			})
		}
	}

	// A stored release that carries no name is registered again as before.
	f := start(t)
	c := f.get(t, f.register(t, "ci", risky("agent-a", nil)).ID)
	c.Subject.Name = ""
	f.seed(t, c)
	if again := f.register(t, "ci", risky("agent-a", nil)); again.ID != c.ID || again.State != gate.StateHolding {
		t.Fatal(again.ID, again.State)
	}
}

// placeholders are the trees of an empty and of a failed render.
var placeholders = []string{canon.SHA256Hex(nil), "sha256:" + canon.SHA256Hex(nil), strings.Repeat("0", 64)}

// A placeholder describes nothing of the tree a held change has: whatever else the registration says, the change is answered
// as it stands, and it takes the same people to clear it.
func TestAPlaceholderLeavesAHeldTreeAsItStands(t *testing.T) {
	green := map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok", "admission": "pass"}
	for name, over := range map[string]map[string]any{
		"render ok":             {"checks": green},
		"render failed":         {"checks": map[string]any{"ci": "pass", "provenance": "not-agent", "render": "failed"}},
		"no render verdict":     {"checks": map[string]any{"ci": "pass", "provenance": "not-agent"}},
		"no checks":             {"checks": map[string]any{}},
		"another owner":         {"checks": green, "owner": "group:default/team-two"},
		"objects of its own":    {"checks": green, "objects": imageBump},
		"no paths":              {"checks": green, "paths": []any{}},
		"a loosening policy":    {"checks": green, "policy": map[string]any{"ttlDays": 99}},
		"an unknown proposer":   {"checks": green, "proposerKind": "unknown"},
		"the plugin's checks":   {"checks": map[string]any{"ci": "unknown", "provenance": "unknown", "render": "ok"}},
		"the same people again": {"checks": green, "source": src([]string{"dev"}, nil, "")},
	} {
		for _, pr := range []string{"7", "0"} {
			t.Run(name+", pr "+pr, func(t *testing.T) {
				f, _ := withTokens(t)
				held := f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number(pr), "source": src([]string{"dev"}, nil, "")}))
				if held.State != gate.StateHolding || held.Tier != 3 {
					t.Fatal(held.State, held.Tier)
				}
				f.clearedBy(t, held.ID, "erin")
				before, n := f.get(t, held.ID), len(f.changeRecords(t))
				for _, digest := range placeholders {
					body := map[string]any{"objects": []any{}, "pr": json.Number(pr), "treeDigest": digest}
					for k, v := range over {
						body[k] = v
					}
					if got := f.register(t, "ci", change(body)); got.ID != held.ID || got.State != gate.StateHolding || got.Tier != 3 {
						t.Fatalf("%s: answered %s tier %d", digest, got.State, got.Tier)
					}
					if after := f.get(t, held.ID); !reflect.DeepEqual(after, before) {
						t.Fatalf("%s: the held change moved:\n%+v\n%+v", digest, before, after)
					}
				}
				if recs := f.changeRecords(t); len(recs) != n {
					t.Fatalf("recorded: %v", recs[n:])
				}
				if f.tokenLive(t, held.ID) {
					t.Fatal("a held change has a token")
				}
				f.clearedBy(t, held.ID, "root") // the second person, from outside
				if got := f.get(t, held.ID); got.State != gate.StateCleared || got.TreeDigest != tree || len(got.Approvals) != 2 {
					t.Fatal(got.State, got.TreeDigest, got.Approvals)
				}
			})
		}
	}
}

// What a registration with a placeholder says of the people behind the change still counts: the set only grows.
func TestAPlaceholderStillAddsPeople(t *testing.T) {
	f := newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": secret}))
	f.clearedBy(t, held.ID, "erin")
	f.register(t, "ci", change(map[string]any{"objects": []any{}, "treeDigest": placeholders[0], "source": src([]string{"erin"}, nil, "")}))
	out, err := f.svc.Clear(f.ctx, principals["root"], held.ID, "")
	if err != nil || out.State != gate.StateHolding || len(gate.CountedApprovals(out.Approvals)) != 1 {
		t.Fatal(out.State, out.Approvals, err)
	}
}

// The other way round, a change held on a placeholder takes the real tree when it is registered with one, and then keeps it.
func TestAChangeHeldOnAPlaceholderTakesARealTree(t *testing.T) {
	failed := map[string]any{"ci": "pass", "provenance": "not-agent", "render": "failed"}
	f := newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": []any{}, "treeDigest": placeholders[2], "checks": failed}))
	if held.State != gate.StateHolding || held.Tier != 2 {
		t.Fatal(held.State, held.Tier)
	}
	// Another placeholder is judged as before: nothing better is known.
	if got := f.register(t, "ci", change(map[string]any{"objects": []any{}, "treeDigest": placeholders[0], "checks": failed})); got.ID != held.ID || got.State != gate.StateHolding || got.Tier != 2 {
		t.Fatal(got.ID, got.State, got.Tier)
	}
	got := f.register(t, "ci", change(map[string]any{"objects": secret}))
	if got.ID != held.ID || got.State != gate.StateHolding || got.Tier != 3 || got.TreeDigest != tree || len(got.Objects) != 1 || len(got.Subject.Flags) != 0 {
		t.Fatalf("%s tier %d tree %s %+v", got.State, got.Tier, got.TreeDigest, got.Subject)
	}
	if got := f.register(t, "ci", change(map[string]any{"objects": []any{}, "treeDigest": placeholders[2]})); got.State != gate.StateHolding || got.Tier != 3 || got.TreeDigest != tree {
		t.Fatal(got.State, got.Tier, got.TreeDigest)
	}
	// A real tree that policy clears does clear it: it is the tree the change then names.
	if got := f.register(t, "ci", change(map[string]any{"objects": imageBump, "treeDigest": treeOf("7")})); got.State != gate.StateCleared || got.TreeDigest != treeOf("7") {
		t.Fatal(got.State, got.TreeDigest)
	}
}
