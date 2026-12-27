package gate_test

// The deployment protection rule over every change of a commit: which changes count, what they answer together, and what
// the records and the comment say. The App's side is in internal/githubapp/deployment_several_changes_test.go.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

const deployRepo = "jfillman/gitops-gate-api"

// What the comment tells people to do about a plan held under another commit, before and after it was cleared.
const (
	planHeldAgain    = "run this again once it is cleared (\"Re-run failed jobs\" keeps the plan)"
	planClearedAgain = "run this again (\"Re-run failed jobs\" keeps the plan)"
)

func deployGate(t *testing.T) *fixture {
	f := newGate(t)
	f.svc.Config.VerifierAppBindingOff = true // one verifier registers every app of the commit
	return f
}

// add registers a change of head and then puts it in state, as it would be stored.
func (f *fixture) add(t *testing.T, state string, over map[string]any) *gate.Change {
	t.Helper()
	f.clock.advance(time.Second) // "newer" is by created_at
	body := map[string]any{"objects": replicas}
	if state == gate.StateCleared {
		body["objects"] = imageBump
	}
	for k, v := range over {
		body[k] = v
	}
	c := f.register(t, "ci", change(body))
	if c.State != state {
		c.State = state
		f.seed(t, c)
	}
	return c
}

func (f *fixture) ask(t *testing.T, sha string, run int64) gate.DeploymentResult {
	t.Helper()
	f.clock.advance(time.Second)
	out, err := f.svc.DeploymentRequested(f.ctx, "1", deployRepo, sha, "prod", run, "https://cb", 0)
	if err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(out.Comment)); n > 1024 {
		t.Fatalf("a comment of %d characters", n)
	}
	return out
}

func answerOf(out gate.DeploymentResult) string {
	if out.Answer == nil {
		return "waiting"
	}
	return *out.Answer
}

// waitingAnswer is what the run's entry says now, on whichever change keeps it.
func (f *fixture) waitingAnswer(t *testing.T, id string, run int64) string {
	t.Helper()
	for _, d := range f.get(t, id).Deployments {
		if d.RunID == run {
			return answerOf(gate.DeploymentResult{Answer: d.Answer})
		}
	}
	t.Fatalf("no entry of run %d on %s", run, id)
	return ""
}

var endedStates = []string{gate.StateDenied, gate.StateExpired, gate.StateSuperseded, gate.StateDegraded, gate.StateException}

// Two applications: every pair of states, in both orders of registration.
func TestADeploymentIsAnsweredFromEveryChangeOfItsCommit(t *testing.T) {
	ended := map[string]bool{}
	for _, s := range endedStates {
		ended[s] = true
	}
	states := append([]string{gate.StateCleared, gate.StateHolding}, endedStates...)
	for _, a := range states {
		for _, b := range states {
			if a == gate.StateSuperseded && b == gate.StateSuperseded {
				continue // TestASupersededClearedChangeIsRejectedForDeployment
			}
			f := deployGate(t)
			f.add(t, a, nil)
			f.add(t, b, map[string]any{"app": "web"})
			want := "approved"
			if ended[a] || ended[b] {
				want = "rejected"
			} else if a == gate.StateHolding || b == gate.StateHolding {
				want = "waiting"
			}
			out := f.ask(t, head, 1)
			if answerOf(out) != want || out.Rule != nil || out.Change == nil {
				t.Errorf("%s, then %s: %s (%s), want %s", a, b, answerOf(out), out.Comment, want)
			}
		}
	}
}

// What one application, cluster and kind have more than one change of: a newer change stands for an ended one, an older one
// that holds still counts, and another cluster is another target.
func TestWhichChangesOfOneApplicationCount(t *testing.T) {
	pr8 := map[string]any{"pr": json.Number("8")}
	other := map[string]any{"cluster": "hangar-east"}
	for _, tc := range []struct {
		name, first, second string
		over                map[string]any
		want                string
	}{
		{"denied, a newer one cleared", gate.StateDenied, gate.StateCleared, pr8, "approved"},
		{"denied, a newer one holds", gate.StateDenied, gate.StateHolding, pr8, "waiting"},
		{"cleared, a newer one denied", gate.StateCleared, gate.StateDenied, pr8, "rejected"},
		{"holds, a newer one cleared", gate.StateHolding, gate.StateCleared, pr8, "waiting"},
		{"denied, the other cluster cleared", gate.StateDenied, gate.StateCleared, other, "rejected"},
		{"holds, the other cluster cleared", gate.StateHolding, gate.StateCleared, other, "waiting"},
		{"both clusters cleared", gate.StateCleared, gate.StateCleared, other, "approved"},
	} {
		f := deployGate(t)
		f.add(t, tc.first, nil)
		f.add(t, tc.second, tc.over)
		if out := f.ask(t, head, 1); answerOf(out) != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.name, answerOf(out), out.Comment, tc.want)
		}
	}
}

// A Terraform plan and a manifest tree of one application are two targets, and so are plans of two workspaces. A newer plan of
// the same workspace stands for an older one that ended.
func TestPlansAndTreesOfOneCommit(t *testing.T) {
	tags := res("aws_vpc.lab", "aws_vpc", update, "/tags/Owner")
	planOf := func(digit, workspace string) map[string]any {
		return tfChange(plan(map[string]any{"planDigest": "sha256:" + strings.Repeat(digit+"b", 32),
			"workspace": map[string]any{"backend": "s3", "key": workspace, "name": "default"}}, tags),
			map[string]any{"app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": deployRepo, "pr": 7})
	}
	for _, tc := range []struct {
		name          string
		first, second map[string]any
		want          string
	}{
		{"a denied plan beside a cleared tree", planOf("1", "net"), change(map[string]any{"objects": imageBump}), "rejected"},
		{"a denied tree beside a cleared plan", change(map[string]any{"objects": imageBump}), planOf("1", "net"), "rejected"},
		{"a denied plan, a newer one of its workspace", planOf("1", "net"), planOf("2", "net"), "approved"},
		{"a denied plan, a newer one of another workspace", planOf("1", "net"), planOf("2", "dns"), "rejected"},
	} {
		f := deployGate(t)
		a := f.register(t, "ci", tc.first)
		f.clock.advance(time.Second)
		b := f.register(t, "ci", tc.second)
		if a.State != gate.StateCleared || b.State != gate.StateCleared || a.ID == b.ID {
			t.Fatal(tc.name, a.State, b.State)
		}
		if got := answerOf(f.ask(t, head, 1)); got != "approved" {
			t.Errorf("%s, both cleared: %s", tc.name, got)
		}
		a.State = gate.StateDenied
		f.seed(t, a)
		if got := answerOf(f.ask(t, head, 2)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// A clearance.yaml that loosens the baseline denies a holding change: the run that waits on it is answered.
func TestAWaitingRunIsAnsweredWhenAReRegistrationIsDenied(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateHolding, nil)
	f.ask(t, head, 1)
	if d := f.register(t, "ci", change(map[string]any{"objects": replicas, "policy": map[string]any{"ttlDays": 99}})); d.ID != c.ID || d.State != gate.StateDenied {
		t.Fatal(d.ID, d.State)
	}
	if got := f.waitingAnswer(t, c.ID, 1); got != "rejected" {
		t.Fatal(got)
	}
}

// An entry that an older core stored has no row beside it: it is answered from every change of its commit, and a repeated
// event finds it.
func TestAnEntryOfAnOlderCoreIsAnswered(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateHolding, nil)
	c.Deployments = []gate.Deployment{{RunID: 1, Environment: "prod", Installation: "1", CallbackURL: "https://cb", RequestedAt: "2026-11-01T00:00:00Z"}}
	f.seed(t, c)
	web := f.add(t, gate.StateHolding, map[string]any{"app": "web"})
	if out := f.ask(t, head, 1); answerOf(out) != "waiting" || *out.Change != c.ID {
		t.Fatal(answerOf(out), *out.Change)
	}
	if n := len(f.get(t, c.ID).Deployments) + len(f.get(t, web.ID).Deployments); n != 1 {
		t.Fatalf("%d entries", n)
	}
	if rows, err := f.st.DeploymentRequests(f.ctx, deployRepo, 1, "prod"); err != nil || len(rows) != 1 || rows[0].ChangeID != c.ID || rows[0].Head != head {
		t.Fatal(rows, err)
	}
	for i, id := range []string{c.ID, web.ID} {
		if _, err := f.svc.Clear(f.ctx, principals["erin"], id, ""); err != nil {
			t.Fatal(err)
		}
		if got := f.waitingAnswer(t, c.ID, 1); got != []string{"waiting", "approved"}[i] {
			t.Fatalf("after clear %d: %s", i+1, got)
		}
	}
}

// A run that an older core answered, and that is run again after the upgrade, is a new request: judged on the changes as they are
// now. An entry that GitHub has not taken yet, and an event without a deployment id, are of the request that is there.
func TestARunAnsweredByAnOlderCoreIsAnsweredWhenItIsRunAgain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delivered bool
		id        int64
		answer    string
		entries   int
	}{
		{"run again", true, 1002, "approved", 2},
		{"not taken yet", false, 1002, "rejected", 1},
		{"no id", true, 0, "rejected", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deployGate(t)
			c := f.add(t, gate.StateCleared, nil)
			rejected, at := "rejected", "2026-11-01T00:00:01Z"
			c.Deployments = []gate.Deployment{{RunID: 1, Environment: "prod", Installation: "1", CallbackURL: "https://cb",
				RequestedAt: "2026-11-01T00:00:00Z", Answer: &rejected, AnsweredAt: &at, Delivered: tc.delivered}}
			f.seed(t, c)
			for range 2 { // the event, and the same event again
				if out := f.askAs(t, head, 1, tc.id); answerOf(out) != tc.answer {
					t.Fatal(answerOf(out))
				}
			}
			if n := len(f.get(t, c.ID).Deployments); n != tc.entries {
				t.Fatalf("%d entries", n)
			}
			left, err := f.svc.UndeliveredDeployments(f.ctx)
			want := 1
			if tc.id == 0 {
				want = 0
			}
			if err != nil || len(left) != want || (want == 1 && (*left[0].Answer != tc.answer || left[0].DeploymentID != tc.id)) {
				t.Fatal(left, err)
			}
		})
	}
}

// -- a commit whose tree another commit's change had cleared -------------------------------------------------------------

var pushed = headN(3) // the pushed commit, registered with pr 0

func (f *fixture) push(t *testing.T, digest string, over map[string]any) *gate.Change {
	t.Helper()
	f.clock.advance(time.Second)
	body := map[string]any{"objects": replicas, "pr": json.Number("0"), "head": pushed, "treeDigest": digest}
	for k, v := range over {
		body[k] = v
	}
	return f.register(t, "ci", change(body))
}

var treeA, treeB = strings.Repeat("a1", 32), strings.Repeat("b2", 32)

// The state is read from the linked change when GitHub asks, never from the registration.
func TestALinkedChangeIsReadWhenGitHubAsks(t *testing.T) {
	for _, tc := range []struct {
		name, want, says string
		after            func(t *testing.T, f *fixture, first *gate.Change)
	}{
		{"still cleared", "approved", "ommit 3333333 has the tree cleared as ", func(*testing.T, *fixture, *gate.Change) {}},
		{"set aside", "rejected", "register commit 3333333 again", func(t *testing.T, f *fixture, first *gate.Change) {
			f.register(t, "ci", change(map[string]any{"objects": replicas, "head": headN(5)})) // a newer head of the same pull request
			if s := f.get(t, first.ID).State; s != gate.StateSuperseded {
				t.Fatal(s)
			}
		}},
		{"past its horizon", "rejected", "its clearance has expired; register commit 3333333 again", func(t *testing.T, f *fixture, first *gate.Change) {
			f.clock.advance(8 * 24 * time.Hour)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deployGate(t)
			first := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
			if got := f.push(t, treeA, nil); got.ID != first.ID {
				t.Fatal("the push was not answered with the change that cleared its tree")
			}
			tc.after(t, f, first)
			out := f.ask(t, pushed, 1)
			if answerOf(out) != tc.want || !strings.Contains(out.Comment, tc.says) || !strings.Contains(out.Comment, first.ID) {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			if tc.want == "approved" {
				return
			}
			// Registered again, the commit gets a change of its own, and that one counts.
			if own := f.push(t, treeA, nil); own.Head != pushed || own.State != gate.StateHolding {
				t.Fatal(own.Head, own.State)
			}
			if got := answerOf(f.ask(t, pushed, 2)); got != "waiting" {
				t.Fatal(got)
			}
		})
	}
}

// A registration with another tree moves the link away from a change that is past its horizon or expired, and never from one that
// was stopped. From a live, cleared one see TestALinkFollowsTheLastRegistration.
func TestWhenARegistrationMovesTheLink(t *testing.T) {
	for state, moves := range map[string]bool{"past its horizon": true, gate.StateExpired: true,
		gate.StateDenied: false, gate.StateDegraded: false, gate.StateException: false, gate.StateHolding: false} {
		t.Run(state, func(t *testing.T) {
			f := deployGate(t)
			first := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
			f.push(t, treeA, nil)
			if state == "past its horizon" {
				f.clock.advance(8 * 24 * time.Hour)
			} else {
				first = f.get(t, first.ID)
				first.State = state
				f.seed(t, first)
			}
			second := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB, "pr": json.Number("8"), "head": headN(4)})
			if got := f.push(t, treeB, nil); got.ID != second.ID {
				t.Fatal(got.ID)
			}
			want, names := "rejected", first.ID
			if moves {
				want, names = "approved", second.ID
			}
			if out := f.ask(t, pushed, 1); answerOf(out) != want || !strings.Contains(out.Comment, names) {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
		})
	}
}

// From a live, cleared change the link follows the last registration, of the same tree or of another one, and the run is answered
// from that one alone: also when it is no longer cleared and the first still is.
func TestALinkFollowsTheLastRegistration(t *testing.T) {
	for _, digest := range []string{treeA, treeB} {
		f := deployGate(t)
		first := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
		f.push(t, treeA, nil)
		second := f.add(t, gate.StateCleared, map[string]any{"treeDigest": digest, "pr": json.Number("8"), "head": headN(4)})
		if got := f.push(t, digest, nil); got.ID != second.ID {
			t.Fatal(got.ID)
		}
		if out := f.ask(t, pushed, 1); answerOf(out) != "approved" || !strings.Contains(out.Comment, second.ID) {
			t.Errorf("%s: %s", answerOf(out), out.Comment)
		}
		f.add(t, gate.StateHolding, map[string]any{"treeDigest": strings.Repeat("c3", 32), "pr": json.Number("8"), "head": headN(5)})
		if a, b := f.get(t, first.ID).State, f.get(t, second.ID).State; a != gate.StateCleared || b != gate.StateSuperseded {
			t.Fatal(a, b)
		}
		if out := f.ask(t, pushed, 2); answerOf(out) != "rejected" || !strings.Contains(out.Comment, second.ID) {
			t.Errorf("%s: %s", answerOf(out), out.Comment)
		}
	}
}

// The registration of a manifest tree is never answered with another commit's change that is not cleared or is past its horizon:
// clearedByTree reads the cleared changes only and asks for a horizon to come, or for the version that runs (running_lookup_test.go). So a tree's link is to a live, cleared change when it is
// written, and otherwise the commit gets a change of its own.
func TestATreeIsNeverAnsweredWithAChangeThatIsNotCleared(t *testing.T) {
	for _, state := range append([]string{"past its horizon", gate.StateHolding}, endedStates...) {
		f := deployGate(t)
		first := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
		if state == "past its horizon" {
			f.clock.advance(8 * 24 * time.Hour)
		} else {
			first = f.get(t, first.ID)
			first.State = state
			f.seed(t, first)
		}
		if got := f.push(t, treeA, nil); got.ID == first.ID || got.Head != pushed {
			t.Errorf("%s: answered with %s at %s", state, got.ID, got.Head)
		}
		if links, err := f.st.CommitChanges(f.ctx, deployRepo, pushed); err != nil || len(links) != 0 {
			t.Errorf("%s: %+v %v", state, links, err)
		}
	}
}

// Two pull requests cleared one tree. The newer one, which the pushed commit is linked to, is replaced by a newer push; the older
// one's clearing is still live. It must not bring the pushed commit back. A clearing given after the replacement does.
func TestAnOlderClearingDoesNotBringBackAReplacedCommit(t *testing.T) {
	f := deployGate(t)
	older := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA, "pr": json.Number("8"), "head": headN(4)})
	newer := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA, "pr": json.Number("9"), "head": headN(5)})
	if got := f.push(t, treeA, nil); got.ID != newer.ID {
		t.Fatal(got.ID)
	}
	f.add(t, gate.StateHolding, map[string]any{"treeDigest": treeB, "pr": json.Number("9"), "head": headN(6)})
	if s := f.get(t, newer.ID).State; s != gate.StateSuperseded {
		t.Fatal(s)
	}
	if got := f.push(t, treeA, nil); got.ID != older.ID {
		t.Fatal("the older clearing is not live:", got.ID)
	}
	if out := f.ask(t, pushed, 1); answerOf(out) != "rejected" || !strings.Contains(out.Comment, newer.ID) {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
	again := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA, "pr": json.Number("10"), "head": headN(7)})
	if got := f.push(t, treeA, nil); got.ID != again.ID {
		t.Fatal(got.ID)
	}
	if out := f.ask(t, pushed, 2); answerOf(out) != "approved" || !strings.Contains(out.Comment, again.ID) {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
}

// -- a Terraform plan registered again from another commit ---------------------------------------------------------------

// planAt registers one plan of a workspace at a commit: the same plan is the same change, whatever the commit.
func (f *fixture) planAt(t *testing.T, workspace, sha, pr string, r map[string]any, over map[string]any) *gate.Change {
	t.Helper()
	f.clock.advance(time.Second)
	o := map[string]any{"app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": deployRepo, "pr": json.Number(pr), "head": sha}
	for k, v := range over {
		o[k] = v
	}
	return f.register(t, "ci", tfChange(plan(map[string]any{"workspace": map[string]any{"backend": "s3", "key": workspace, "name": "default"}}, r), o))
}

var (
	tagsOnly = res("aws_vpc.lab", "aws_vpc", update, "/tags/Owner")
	dnsNames = res("aws_vpc.lab", "aws_vpc", update, "/enable_dns_hostnames")
)

func TestAPlanRegisteredAgainFromAnotherCommitCounts(t *testing.T) {
	for _, tc := range []struct {
		name, want, says string
		res              map[string]any
		over             map[string]any // of the second registration
		after            func(t *testing.T, f *fixture, c *gate.Change)
	}{
		{name: "cleared", want: "approved", says: "gate-api on hangar-prod", res: tagsOnly},
		{name: "denied", want: "rejected", says: "denied by user:erin: no; make a new plan and register it", res: dnsNames, after: func(t *testing.T, f *fixture, c *gate.Change) {
			if _, err := f.svc.Deny(f.ctx, principals["erin"], c.ID, "no", ""); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "held", want: "rejected", says: "held for people under commit " + head[:7] + "; " + planHeldAgain, res: dnsNames},
		{name: "another environment", want: "rejected", says: "was registered for gate-api/dev on hangar-prod, not for this environment", res: tagsOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deployGate(t)
			first := map[string]any{}
			if tc.name == "another environment" {
				first["env"] = "dev"
			}
			c := f.planAt(t, "net", head, "7", tc.res, first)
			if tc.after != nil {
				tc.after(t, f, c)
			}
			if got := f.planAt(t, "net", pushed, "0", tc.res, nil); got.ID != c.ID || got.Head != head {
				t.Fatal(got.ID, got.Head)
			}
			f.push(t, treeB, map[string]any{"app": "web", "objects": imageBump}) // cleared: today's answer alone
			out := f.ask(t, pushed, 1)
			if answerOf(out) != tc.want || !strings.Contains(out.Comment, tc.says) || !strings.Contains(out.Comment, c.ID) {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			if strings.Contains(out.Comment, "start a new workflow run") { // not enough for a plan: the same file is the same change
				t.Fatal(out.Comment)
			}
		})
	}
}

// A newer push replaced a commit that was held. Its tree is cleared under another commit later, so its registration answers
// "cleared", but the commit stays replaced. The comment does not say to register it: what it says to do works.
func TestTheWayOutOfAReplacedCommit(t *testing.T) {
	rejected := func(t *testing.T, f *fixture, want string) {
		t.Helper()
		out := f.ask(t, pushed, 1)
		if answerOf(out) != "rejected" || out.Rule == nil || *out.Rule != "DG-UNREGISTERED" || !strings.Contains(out.Comment, want) ||
			!strings.Contains(out.Comment, "a newer commit ("+headN(4)[:7]+") replaced "+pushed[:7]) || strings.Contains(out.Comment, "register it first") {
			t.Fatalf("%s: %s", answerOf(out), out.Comment)
		}
	}
	t.Run("a tree", func(t *testing.T) {
		f := deployGate(t)
		own := f.push(t, treeA, nil)
		f.push(t, treeB, map[string]any{"head": headN(4)})
		if got := f.get(t, own.ID).State; got != gate.StateSuperseded {
			t.Fatal(got)
		}
		cleared := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA, "head": headN(5)})
		if got := f.push(t, treeA, nil); got.State != gate.StateCleared || got.ID != cleared.ID {
			t.Fatal(got.ID, got.State)
		}
		rejected(t, f, "; push a new commit")
		f.push(t, treeA, map[string]any{"head": headN(6)})
		if out := f.ask(t, headN(6), 2); answerOf(out) != "approved" {
			t.Fatal(answerOf(out), out.Comment)
		}
	})
	t.Run("a plan", func(t *testing.T) {
		f := deployGate(t)
		own := f.planAt(t, "net", pushed, "7", dnsNames, nil)
		by := headN(4)
		own.State, own.SupersededBy = gate.StateSuperseded, &by
		f.seed(t, own)
		rejected(t, f, "make a new plan and register it, or push a new commit")
		fresh := f.freshPlan(t, pushed, 7)
		if out := f.ask(t, pushed, 2); answerOf(out) != "waiting" || *out.Change != fresh.ID {
			t.Fatal(answerOf(out), out.Comment)
		}
	})
}

// freshPlan registers another plan file of the workspace net at a commit, for prod. It holds.
func (f *fixture) freshPlan(t *testing.T, sha string, pr int) *gate.Change {
	t.Helper()
	f.clock.advance(time.Second)
	c := f.register(t, "ci", tfChange(plan(map[string]any{"planDigest": "sha256:" + strings.Repeat("5b", 32),
		"workspace": map[string]any{"backend": "s3", "key": "net", "name": "default"}}, dnsNames),
		map[string]any{"app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": deployRepo, "pr": pr, "head": sha}))
	if c.Head != sha || c.Env != "prod" || c.State != gate.StateHolding {
		t.Fatal(c.Head, c.Env, c.State)
	}
	return c
}

// The link follows the last plan too, and that one may be in any state: the same plan file is the same change, whatever became of it.
func TestALinkFollowsTheLastPlan(t *testing.T) {
	for _, state := range []string{gate.StateDenied, gate.StateHolding, gate.StateCleared} {
		t.Run(state, func(t *testing.T) {
			f := deployGate(t)
			second := func(sha string, pr int) *gate.Change {
				f.clock.advance(time.Second)
				return f.register(t, "ci", tfChange(plan(map[string]any{"planDigest": "sha256:" + strings.Repeat("7d", 32),
					"workspace": map[string]any{"backend": "s3", "key": "net", "name": "default"}}, dnsNames),
					map[string]any{"app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": deployRepo, "pr": pr, "head": sha}))
			}
			a := f.planAt(t, "net", head, "7", tagsOnly, nil)
			f.planAt(t, "net", pushed, "0", tagsOnly, nil)
			if out := f.ask(t, pushed, 1); answerOf(out) != "approved" || !strings.Contains(out.Comment, a.ID) {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			b := second(headN(4), 8)
			clearB := func() {
				t.Helper()
				if _, err := f.svc.Clear(f.ctx, principals["erin"], b.ID, ""); err != nil {
					t.Fatal(err)
				}
			}
			switch state {
			case gate.StateDenied:
				if _, err := f.svc.Deny(f.ctx, principals["erin"], b.ID, "no", ""); err != nil {
					t.Fatal(err)
				}
			case gate.StateCleared:
				clearB()
			}
			if got := second(pushed, 0); got.ID != b.ID || got.State != state || f.get(t, a.ID).State != gate.StateCleared {
				t.Fatal(got.ID, got.State, f.get(t, a.ID).State)
			}
			want := "rejected"
			if state == gate.StateCleared {
				want = "approved"
			}
			if out := f.ask(t, pushed, 2); answerOf(out) != want || !strings.Contains(out.Comment, b.ID) {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			switch state {
			case gate.StateHolding:
				clearB()
				if out := f.ask(t, pushed, 3); answerOf(out) != "approved" { // a new run is a new request
					t.Fatalf("%s: %s", answerOf(out), out.Comment)
				}
			case gate.StateCleared:
				b = f.get(t, b.ID)
				b.State = gate.StateException
				f.seed(t, b)
				if out := f.ask(t, pushed, 3); answerOf(out) != "rejected" || !strings.Contains(out.Comment, b.ID) {
					t.Fatalf("%s: %s", answerOf(out), out.Comment)
				}
			}
		})
	}
}

// A run that plans again has a change of its own, which counts instead of the plan held under the other commit.
func TestARunThatPlansAgainWaitsForItsOwnPlan(t *testing.T) {
	f := deployGate(t)
	c := f.planAt(t, "net", head, "7", dnsNames, nil)
	f.planAt(t, "net", pushed, "0", dnsNames, nil)
	if out := f.ask(t, pushed, 1); answerOf(out) != "rejected" || !strings.Contains(out.Comment, planHeldAgain) {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
	fresh := f.freshPlan(t, pushed, 0)
	if out := f.ask(t, pushed, 2); answerOf(out) != "waiting" || *out.Change != fresh.ID {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
	if _, err := f.svc.Clear(f.ctx, principals["erin"], fresh.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.waitingAnswer(t, fresh.ID, 2); got != "approved" || f.get(t, c.ID).State != gate.StateHolding {
		t.Fatal(got, f.get(t, c.ID).State)
	}
}

// One plan registered at one commit for two environments is one change, of the first. It does not answer for the second, however
// often it is registered. A new plan of the same commit does, once it is cleared, as the comment says.
func TestAPlanClearedForOneEnvironmentDoesNotAnswerForAnother(t *testing.T) {
	f := deployGate(t)
	c := f.planAt(t, "net", head, "7", tagsOnly, map[string]any{"env": "dev"})
	if got := f.planAt(t, "net", head, "7", tagsOnly, nil); got.ID != c.ID || got.Env != "dev" || got.State != gate.StateCleared {
		t.Fatal(got.ID, got.Env, got.State)
	}
	f.add(t, gate.StateCleared, map[string]any{"app": "web", "pr": json.Number("0")})
	says := "Terraform plan " + c.ID + " was registered for gate-api/dev on hangar-prod, not for this environment. Make a new plan for this environment " +
		"and register it with `clearance hold --env prod`"
	for run := int64(1); run < 3; run++ {
		if out := f.ask(t, head, run); answerOf(out) != "rejected" || !strings.Contains(out.Comment, says) {
			t.Fatalf("%s: %s", answerOf(out), out.Comment)
		}
		f.planAt(t, "net", head, "7", tagsOnly, nil) // the same plan again
	}
	recs := f.records(t, "deploy.request")
	for _, r := range recs {
		if res, _ := r["result"].(string); r["principal"] == "app:1" && strings.Contains(res, c.ID) && r["cleared_by"] != nil {
			t.Fatal("the record names who cleared the plan for the other environment")
		}
	}
	fresh := f.freshPlan(t, head, 7)
	if out := f.ask(t, head, 3); answerOf(out) != "waiting" || *out.Change != fresh.ID {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
	if _, err := f.svc.Clear(f.ctx, principals["erin"], fresh.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.waitingAnswer(t, fresh.ID, 3); got != "approved" {
		t.Fatal(got)
	}
}

// A plan that HCP Terraform's run task registered is not held from the command line: the comment names a new run there.
func TestTheWayOutOfAnotherEnvironmentForAnHCPTerraformPlan(t *testing.T) {
	f := deployGate(t)
	remote := func(env string) *gate.Change {
		f.clock.advance(time.Second)
		return f.register(t, "ci", tfChange(plan(map[string]any{"workspace": map[string]any{"backend": "remote", "key": "ws-1", "name": "net"}}, tagsOnly),
			map[string]any{"app": "gate-api", "env": env, "cluster": "hangar-prod", "repo": deployRepo, "pr": 7}))
	}
	c := remote("dev")
	if got := remote("prod"); got.ID != c.ID {
		t.Fatal(got.ID)
	}
	out := f.ask(t, head, 1)
	if answerOf(out) != "rejected" || strings.Contains(out.Comment, "clearance hold") || !strings.Contains(out.Comment,
		"was registered for gate-api/dev on hangar-prod, not for this environment. Start a new run in HCP Terraform for this environment") {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
}

// A plan of one workspace does not hide what the commit is linked to in another one, nor its tree.
func TestAnOwnPlanDoesNotHideALinkOfAnotherTarget(t *testing.T) {
	for _, link := range []string{"another workspace", "the tree"} {
		f := deployGate(t)
		var c *gate.Change
		if link == "the tree" {
			c = f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
			f.push(t, treeA, nil)
		} else {
			c = f.planAt(t, "dns", head, "7", tagsOnly, nil)
			f.planAt(t, "dns", pushed, "0", tagsOnly, nil)
		}
		own := f.planAt(t, "net", pushed, "11", tagsOnly, nil)
		if own.Head != pushed || own.State != gate.StateCleared {
			t.Fatal(own.Head, own.State)
		}
		if out := f.ask(t, pushed, 1); answerOf(out) != "approved" {
			t.Fatalf("%s: %s", answerOf(out), out.Comment)
		}
		c = f.get(t, c.ID)
		c.State = gate.StateException
		f.seed(t, c)
		if out := f.ask(t, pushed, 2); answerOf(out) != "rejected" || !strings.Contains(out.Comment, c.ID) {
			t.Errorf("%s: %s: %s", link, answerOf(out), out.Comment)
		}
	}
}

// Only a change of the commit itself keeps a waiting entry: beside a held plan of another commit the run is rejected at once, and
// clearing that plan sends nothing more. A new run with the same plan is approved then.
func TestAWaitingEntryIsOnAChangeOfItsOwnCommit(t *testing.T) {
	f := deployGate(t)
	c := f.planAt(t, "net", head, "7", dnsNames, nil)
	f.planAt(t, "net", pushed, "0", dnsNames, nil)
	own := f.push(t, treeB, map[string]any{"app": "web"})
	if own.State != gate.StateHolding || f.get(t, c.ID).State != gate.StateHolding {
		t.Fatal(own.State, f.get(t, c.ID).State)
	}
	if out := f.ask(t, pushed, 1); answerOf(out) != "rejected" || *out.Change != c.ID {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
	for _, id := range []string{c.ID, own.ID} {
		if _, err := f.svc.Clear(f.ctx, principals["erin"], id, ""); err != nil {
			t.Fatal(err)
		}
		if s := f.get(t, id).State; s != gate.StateCleared {
			t.Fatal(id, s)
		}
	}
	u, err := f.svc.UndeliveredDeployments(f.ctx)
	if err != nil || len(u) != 1 || *u[0].Answer != "rejected" || !strings.Contains(u[0].Comment, "it was not cleared when GitHub asked; "+planClearedAgain) {
		t.Fatal(u, err)
	}
	if out := f.ask(t, pushed, 2); answerOf(out) != "approved" {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
}

// A record-only registration opens no change and links none, so the rule does not see it: alone the commit stays unregistered, and
// beside a cleared application that one answers.
func TestARecordOnlyRegistrationLinksNothing(t *testing.T) {
	f := deployGate(t)
	f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
	f.push(t, treeA, map[string]any{"enforcement": "record-only"})
	if links, err := f.st.CommitChanges(f.ctx, deployRepo, pushed); err != nil || len(links) != 0 {
		t.Fatal(links, err)
	}
	if out := f.ask(t, pushed, 1); answerOf(out) != "rejected" || out.Rule == nil || *out.Rule != "DG-UNREGISTERED" {
		t.Fatal(answerOf(out), out.Comment)
	}
	web := f.push(t, treeB, map[string]any{"app": "web", "objects": imageBump})
	if out := f.ask(t, pushed, 2); answerOf(out) != "approved" || *out.Change != web.ID || strings.Contains(out.Comment, "gate-api") {
		t.Fatal(answerOf(out), out.Comment)
	}
}

// The commit's own change stands for its application, cluster and kind: a registration that is answered with another commit's
// cleared change does not get past one that holds or was denied.
func TestTheCommitsOwnChangeWinsOverALink(t *testing.T) {
	for state, want := range map[string]string{gate.StateHolding: "waiting", gate.StateDenied: "rejected"} {
		f := deployGate(t)
		own := f.add(t, state, map[string]any{"pr": json.Number("0"), "head": pushed, "treeDigest": treeA})
		second := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB})
		if got := f.push(t, treeB, nil); got.ID != second.ID {
			t.Fatal(got.ID)
		}
		if out := f.ask(t, pushed, 1); answerOf(out) != want || !strings.Contains(out.Comment, own.ID) {
			t.Errorf("own change %s: %s: %s", state, answerOf(out), out.Comment)
		}
	}
}

// The link is written only once the registration's own checks have passed.
func TestARefusedRegistrationWritesNoLink(t *testing.T) {
	f := newGate(t) // the verifier is bound to gate-api
	f.svc.Config.VerifierAppBindingOff = true
	f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA, "app": "web"})
	f.svc.Config.VerifierAppBindingOff = false
	body := change(map[string]any{"objects": replicas, "app": "web", "pr": json.Number("0"), "head": pushed, "treeDigest": treeA})
	if _, err := f.svc.Register(f.ctx, principals["ci"], body); func() string { r, _ := ruleOf(err); return r }() != "DG-VERIFIER-APP" {
		t.Fatal(err)
	}
	if links, err := f.st.CommitChanges(f.ctx, deployRepo, pushed); err != nil || len(links) != 0 {
		t.Fatal(links, err)
	}
}

// -- what is recorded and shown ----------------------------------------------------------------------------------------

func results(recs []store.Record) string {
	var out []string
	for _, r := range recs {
		if r["principal"] == "app:1" {
			out = append(out, fmt.Sprintf("%v: %v", r["app"], r["result"]))
		}
	}
	return strings.Join(out, "\n")
}

func TestTheRecordsOfADeploymentNameEveryChange(t *testing.T) {
	f := deployGate(t)
	a := f.add(t, gate.StateHolding, nil)
	f.add(t, gate.StateCleared, map[string]any{"app": "web"})
	f.add(t, gate.StateCleared, map[string]any{"app": "jobs"})
	out := f.ask(t, head, 1)
	if want := "gate-api: deployment run 1 to prod: waiting (change 1 of 3)\nweb: deployment run 1 to prod: waiting (change 2 of 3)\n" +
		"jobs: deployment run 1 to prod: waiting (change 3 of 3)"; results(f.records(t, "deploy.request")) != want {
		t.Fatal(results(f.records(t, "deploy.request")))
	}
	if _, err := f.svc.Clear(f.ctx, principals["erin"], a.ID, ""); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(time.Second)
	f.add(t, gate.StateCleared, map[string]any{"app": "late"}) // registered after the answer: no part of it
	f.clock.advance(time.Second)
	if u, err := f.svc.UndeliveredDeployments(f.ctx); err != nil || len(u) != 1 || strings.Contains(u[0].Comment, "late") || !strings.Contains(u[0].Comment, "jobs") {
		t.Fatal(u, err)
	}
	rec, err := f.svc.DeploymentDelivered(f.ctx, *out.Change, 1, "prod", 0)
	if err != nil || rec == nil || rec["app"] != "gate-api" {
		t.Fatal(rec, err)
	}
	recs := f.records(t, "deploy.answer")
	if want := "gate-api: deployment run 1 to prod: approved (change 1 of 3)\nweb: deployment run 1 to prod: approved (change 2 of 3)\n" +
		"jobs: deployment run 1 to prod: approved (change 3 of 3)"; results(recs) != want {
		t.Fatal(results(recs))
	}
	for i, by := range []string{"people", "policy", "policy"} { // each with its own approvers
		if recs[i]["cleared_by"] != by {
			t.Fatalf("%v was cleared by %v", recs[i]["app"], recs[i]["cleared_by"])
		}
	}
	// One change reads as it did.
	f.add(t, gate.StateCleared, map[string]any{"head": headN(6), "pr": json.Number("9")})
	f.ask(t, headN(6), 2)
	recs = f.records(t, "deploy.request")
	if got := recs[len(recs)-1]["result"]; got != "deployment run 2 to prod: approved" {
		t.Fatal(got)
	}
}

// The comment names the changes that block, as many as GitHub's 1024 characters hold, and says how to keep them apart.
func TestTheCommentNamesWhatBlocksWithinItsLimit(t *testing.T) {
	for _, state := range []string{gate.StateHolding, gate.StateDenied} {
		for _, n := range []int{2, 40} {
			f := deployGate(t)
			f.add(t, gate.StateCleared, map[string]any{"app": "fine"})
			var ids []string
			for i := range n {
				c := f.add(t, gate.StateHolding, map[string]any{"app": fmt.Sprintf("app-%d", i)})
				if state == gate.StateDenied {
					reason, by := strings.Repeat("é", 500), "user:erin"
					c.State, c.DenyReason, c.DeniedBy = state, &reason, &by
					f.seed(t, c)
				}
				ids = append(ids, c.ID)
			}
			out := f.ask(t, head, 1) // checks the length
			for _, want := range []string{fmt.Sprintf("%d of %d changes", n, n+1), ids[0], "app-0 on hangar-prod", "One GitHub environment for each application"} {
				if !strings.Contains(out.Comment, want) {
					t.Errorf("%s, %d: no %q in %s", state, n, want, out.Comment)
				}
			}
			if strings.Contains(out.Comment, "fine on") || strings.Contains(out.Comment, " more.") != (n == 40) || (n == 2 && !strings.Contains(out.Comment, ids[1])) {
				t.Errorf("%s, %d: %s", state, n, out.Comment)
			}
		}
	}
}

// -- two requests of one run -------------------------------------------------------------------------------------------

func (f *fixture) askAs(t *testing.T, sha string, run, id int64) gate.DeploymentResult {
	t.Helper()
	f.clock.advance(time.Second)
	out, err := f.svc.DeploymentRequested(f.ctx, "1", deployRepo, sha, "prod", run, "https://cb", id)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A delivery marks the request that it answered. The answer to a request that was closed in the meantime marks nothing.
func TestADeliveryMarksItsOwnRequest(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateCleared, nil)
	f.askAs(t, head, 1, 1001)
	first, err := f.svc.UndeliveredDeployments(f.ctx)
	if err != nil || len(first) != 1 || first[0].DeploymentID != 1001 {
		t.Fatal(first, err)
	}
	f.askAs(t, head, 1, 1002)
	if rec, err := f.svc.DeploymentDelivered(f.ctx, c.ID, 1, "prod", 1001); err != nil || rec != nil {
		t.Fatal(rec, err)
	}
	second, err := f.svc.UndeliveredDeployments(f.ctx)
	if err != nil || len(second) != 1 || second[0].DeploymentID != 1002 {
		t.Fatal(second, err)
	}
	if rec, err := f.svc.DeploymentDelivered(f.ctx, c.ID, 1, "prod", 1002); err != nil || rec == nil {
		t.Fatal(rec, err)
	}
	if left, err := f.svc.UndeliveredDeployments(f.ctx); err != nil || len(left) != 0 {
		t.Fatal(left, err)
	}
}

// olderCore stands for a core before migration 11, which a rollback can bring back. It returns what that core sent.
func olderCore(c *gate.Change) []string {
	sent := []string{}
	if a := gate.DeploymentAnswer(c.State); a != nil {
		gate.AnswerDeployments(c, *a, T0)
	}
	for _, d := range append([]gate.Deployment(nil), c.Deployments...) {
		if d.Answer == nil || d.Delivered {
			continue
		}
		sent = append(sent, *d.Answer)
		for i := range c.Deployments {
			if e := &c.Deployments[i]; e.RunID == d.RunID && e.Environment == d.Environment && !e.Delivered {
				e.Delivered = true
				break
			}
		}
	}
	return sent
}

// After a rollback an older core finds two requests of one run and environment: the closed one is not there to be sent, and
// the open one gets one answer, from the change that keeps it. That change alone: with another one still holding it approves,
// which is what the upgrade note tells the operator to prevent.
func TestAnOlderCoreAfterARollbackSendsOnlyTheOpenRequest(t *testing.T) {
	for _, taken := range []bool{true, false} {
		f := deployGate(t)
		web := f.add(t, gate.StateCleared, map[string]any{"app": "web"})
		f.askAs(t, head, 1, 1001) // approved, kept on web
		if taken {
			if _, err := f.svc.DeploymentDelivered(f.ctx, web.ID, 1, "prod", 1001); err != nil {
				t.Fatal(err)
			}
		}
		held := f.add(t, gate.StateHolding, nil)
		f.askAs(t, head, 1, 1002)
		if got := olderCore(f.get(t, web.ID)); len(got) != 0 {
			t.Fatalf("delivered %v: the older core sends %v for the earlier request", taken, got)
		}
		c := f.get(t, held.ID)
		if got := olderCore(c); len(got) != 0 {
			t.Fatal(got)
		}
		c.State = gate.StateCleared
		if got := olderCore(c); len(got) != 1 || got[0] != "approved" {
			t.Fatal(got)
		}
		if got := olderCore(c); len(got) != 0 {
			t.Fatal("sent again", got)
		}
	}
	// Both requests on one change.
	f := deployGate(t)
	c := f.add(t, gate.StateHolding, nil)
	f.askAs(t, head, 1, 1001)
	f.askAs(t, head, 1, 1002)
	c = f.get(t, c.ID)
	c.State = gate.StateDenied
	if got := olderCore(c); len(got) != 1 || got[0] != "rejected" {
		t.Fatal(got)
	}
}

// What the comment tells people to do works: a run rejected for a plan held under another commit is approved when it is run
// again once the plan is cleared.
func TestARunAgainFindsThePlanClearedUnderTheOtherCommit(t *testing.T) {
	f := deployGate(t)
	c := f.planAt(t, "net", head, "7", dnsNames, nil)
	f.planAt(t, "net", pushed, "0", dnsNames, nil)
	if out := f.askAs(t, pushed, 1, 1001); answerOf(out) != "rejected" || !strings.Contains(out.Comment, planHeldAgain) {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
	if _, err := f.svc.DeploymentDelivered(f.ctx, c.ID, 1, "prod", 1001); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, ""); err != nil {
		t.Fatal(err)
	}
	if out := f.askAs(t, pushed, 1, 1001); answerOf(out) != "rejected" { // the same event
		t.Fatal(answerOf(out))
	}
	if out := f.askAs(t, pushed, 1, 1002); answerOf(out) != "approved" {
		t.Fatalf("%s: %s", answerOf(out), out.Comment)
	}
}

// The same plan of another environment stays rejected, also when the run is run again, and the comment does not say to do that.
func TestARunAgainDoesNotTurnAPlanToAnotherEnvironment(t *testing.T) {
	f := deployGate(t)
	f.planAt(t, "net", head, "7", tagsOnly, map[string]any{"env": "dev"})
	for id := int64(1001); id < 1004; id++ {
		f.planAt(t, "net", head, "7", tagsOnly, nil)
		out := f.askAs(t, head, 1, id)
		if answerOf(out) != "rejected" || !strings.Contains(out.Comment, "Make a new plan for this environment and register it with `clearance hold --env prod`") ||
			strings.Contains(out.Comment, "run this again") || strings.Contains(out.Comment, "Re-run") {
			t.Fatalf("%d: %s: %s", id, answerOf(out), out.Comment)
		}
	}
}

// GitHub did not take the approval, and another change of the commit is cleared before it is sent again. It is then an approval of
// now: the comment names both changes and its delivery is recorded on each. Sent again without a further change, it stays as it is.
func TestAnApprovalSentAgainStandsOnTheChangesOfNow(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateCleared, nil)
	if out := f.askAs(t, head, 1, 1001); answerOf(out) != "approved" {
		t.Fatal(answerOf(out), out.Comment)
	}
	recheck := func() gate.Undelivered {
		t.Helper()
		f.clock.advance(time.Minute)
		list, err := f.svc.UndeliveredDeployments(f.ctx)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		u, send, err := f.svc.RecheckApproval(f.ctx, list[0])
		if err != nil || !send || *u.Answer != "approved" {
			t.Fatal(u, send, err)
		}
		if stored := f.get(t, c.ID).Deployments[0]; *stored.AnsweredAt != *u.AnsweredAt {
			t.Fatal(*stored.AnsweredAt, *u.AnsweredAt)
		}
		return u
	}
	first := recheck()
	if again := recheck(); *again.AnsweredAt != *first.AnsweredAt || again.Comment != first.Comment {
		t.Fatal("renewed without a new change", *first.AnsweredAt, *again.AnsweredAt)
	}
	web := f.add(t, gate.StateCleared, map[string]any{"app": "web"})
	now := recheck()
	if *now.AnsweredAt <= *first.AnsweredAt || !strings.Contains(now.Comment, c.ID) || !strings.Contains(now.Comment, web.ID) {
		t.Fatal(*first.AnsweredAt, *now.AnsweredAt, now.Comment)
	}
	if again := recheck(); *again.AnsweredAt != *now.AnsweredAt || again.Comment != now.Comment {
		t.Fatal("renewed twice", *now.AnsweredAt, *again.AnsweredAt)
	}
	if _, err := f.svc.DeploymentDelivered(f.ctx, c.ID, 1, "prod", 1001); err != nil {
		t.Fatal(err)
	}
	on := map[any]int{}
	for _, r := range f.records(t, "deploy.answer") {
		on[r["app"]]++
	}
	if len(on) != 2 || on["gate-api"] != 1 || on["web"] != 1 {
		t.Fatal(on)
	}
}

// The approval is kept on a linked change, and the commit's link moves to another cleared change before it is sent again. It is renewed
// once, for the new change, and then stays as it is, although the change that keeps it is no longer one of the commit's.
func TestAnApprovalSentAgainIsRenewedOnceWhenTheLinkMoves(t *testing.T) {
	f := deployGate(t)
	first := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
	f.push(t, treeA, nil)
	if out := f.ask(t, pushed, 1); answerOf(out) != "approved" || *out.Change != first.ID {
		t.Fatal(answerOf(out), out.Comment)
	}
	given := *f.get(t, first.ID).Deployments[0].AnsweredAt
	second := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB, "pr": json.Number("8"), "head": headN(4)})
	if got := f.push(t, treeB, nil); got.ID != second.ID {
		t.Fatal(got.ID)
	}
	recheck := func() (at, comment string) {
		t.Helper()
		f.clock.advance(time.Minute)
		list, err := f.svc.UndeliveredDeployments(f.ctx)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		u, send, err := f.svc.RecheckApproval(f.ctx, list[0])
		if err != nil || !send || *u.Answer != "approved" {
			t.Fatal(u, send, err)
		}
		if stored := *f.get(t, first.ID).Deployments[0].AnsweredAt; stored != *u.AnsweredAt {
			t.Fatal(stored, *u.AnsweredAt)
		}
		return *u.AnsweredAt, u.Comment
	}
	at, comment := recheck()
	if at <= given || !strings.Contains(comment, second.ID) || strings.Contains(comment, first.ID) {
		t.Fatal(given, at, comment)
	}
	kept := f.get(t, first.ID).UpdatedAt
	if again, c := recheck(); again != at || c != comment || !f.get(t, first.ID).UpdatedAt.Equal(kept.Time) {
		t.Fatal("renewed twice", at, again, comment, c)
	}
}

// A run waits on a change of its own commit, which is also linked to a cleared change of another commit. When that one ends, the run is
// rejected at once, not only when its own change is decided. Every commit linked to it is judged, and no other.
func TestAWaitingRunIsRejectedWhenALinkedChangeEnds(t *testing.T) {
	f := deployGate(t)
	linked := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
	own := map[string]*gate.Change{}
	for i, sha := range []string{pushed, headN(8), headN(9)} {
		if sha != headN(9) {
			if got := f.push(t, treeA, map[string]any{"head": sha}); got.ID != linked.ID {
				t.Fatal("not answered with the change that cleared the tree", got.ID)
			}
		}
		own[sha] = f.push(t, treeB, map[string]any{"app": fmt.Sprintf("web%d", i), "head": sha})
		if out := f.ask(t, sha, int64(i)); answerOf(out) != "waiting" || *out.Change != own[sha].ID {
			t.Fatalf("%s: %s", answerOf(out), out.Comment)
		}
	}
	f.clock.advance(time.Second)
	f.register(t, "ci", change(map[string]any{"objects": replicas, "head": headN(5)})) // a newer head of the same pull request
	if s := f.get(t, linked.ID).State; s != gate.StateSuperseded {
		t.Fatal(s)
	}
	for i, want := range []string{"rejected", "rejected", "waiting"} {
		sha := []string{pushed, headN(8), headN(9)}[i]
		if got := f.waitingAnswer(t, own[sha].ID, int64(i)); got != want || f.get(t, own[sha].ID).State != gate.StateHolding {
			t.Errorf("%s: %s, want %s", sha[:7], got, want)
		}
	}
}

// The link itself may come while a run waits: a plan that was denied under another commit, registered for this one.
func TestAWaitingRunIsRejectedWhenItsCommitIsLinkedToAnEndedChange(t *testing.T) {
	for state, want := range map[string]string{gate.StateDenied: "rejected", gate.StateCleared: "waiting"} {
		t.Run(state, func(t *testing.T) {
			f := deployGate(t)
			c := f.planAt(t, "net", head, "7", dnsNames, nil)
			var err error
			if state == gate.StateDenied {
				_, err = f.svc.Deny(f.ctx, principals["erin"], c.ID, "no", "")
			} else {
				_, err = f.svc.Clear(f.ctx, principals["erin"], c.ID, "")
			}
			if err != nil {
				t.Fatal(err)
			}
			own := f.push(t, treeB, map[string]any{"app": "web"})
			if out := f.ask(t, pushed, 1); answerOf(out) != "waiting" {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			if got := f.planAt(t, "net", pushed, "0", dnsNames, nil); got.ID != c.ID || got.State != state {
				t.Fatal(got.ID, got.State)
			}
			if got := f.waitingAnswer(t, own.ID, 1); got != want {
				t.Fatal(got)
			}
		})
	}
}
