package gate_test

// The deployment protection rule once the clearance of the commit's own change has ended, and the second look at an approval
// that GitHub has not taken.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

const pastWords = "its clearance has ended and another version runs there; push a new commit and have it cleared"

// setRow writes the target's row as the core or the store's fill could have left it.
func (f *fixture) setRow(t *testing.T, id string, inTime *bool) {
	t.Helper()
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error {
		l, err := tx.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
		if err != nil {
			return err
		}
		l.ChangeID, l.InTime = id, inTime
		return tx.PutLastApplied(f.ctx, l)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestADeploymentAfterItsClearanceEnded(t *testing.T) {
	no := false
	tree := map[string]any{"treeDigest": treeA}
	other := func(digest string) map[string]any {
		return map[string]any{"treeDigest": digest, "pr": json.Number("8"), "head": headN(4)}
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, f *fixture, c *gate.Change)
		want  string
	}{
		{"no version is known to run", func(t *testing.T, f *fixture, c *gate.Change) {}, "approved"},
		{"it runs", func(t *testing.T, f *fixture, c *gate.Change) { f.synced(t, c.ID, true) }, "approved"},
		{"another version runs", func(t *testing.T, f *fixture, c *gate.Change) {
			f.synced(t, c.ID, true)
			f.synced(t, f.add(t, gate.StateCleared, other(treeB)).ID, true)
		}, "rejected"},
		{"another version was not applied", func(t *testing.T, f *fixture, c *gate.Change) {
			f.synced(t, c.ID, true)
			f.synced(t, f.add(t, gate.StateCleared, other(treeB)).ID, false)
		}, "approved"},
		{"the same tree of another change runs", func(t *testing.T, f *fixture, c *gate.Change) {
			f.synced(t, f.add(t, gate.StateCleared, other(treeA)).ID, true)
		}, "approved"},
		{"another tree replaced it, by an outcome of no change", func(t *testing.T, f *fixture, c *gate.Change) {
			f.synced(t, c.ID, true)
			f.setRow(t, c.ID, &no)
		}, "rejected"},
		{"another tree replaced the same tree of another change", func(t *testing.T, f *fixture, c *gate.Change) {
			b := f.add(t, gate.StateCleared, other(treeA))
			f.synced(t, b.ID, true)
			f.setRow(t, b.ID, &no)
		}, "rejected"},
		{"it was applied too late and runs", func(t *testing.T, f *fixture, c *gate.Change) {
			f.clock.advance(week + time.Hour)
			f.synced(t, c.ID, true)
			f.setRow(t, c.ID, &no)
		}, "approved"},
		{"the row is older than its own apply", func(t *testing.T, f *fixture, c *gate.Change) {
			b := f.add(t, gate.StateCleared, other(treeB))
			f.synced(t, b.ID, true)
			old, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
			if err != nil {
				t.Fatal(err)
			}
			f.synced(t, c.ID, true)
			if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutLastApplied(f.ctx, old) }); err != nil {
				t.Fatal(err)
			}
		}, "approved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := deployGate(t)
			c := f.add(t, gate.StateCleared, tree)
			tc.setup(t, f, c)
			if out := f.ask(t, head, 1); f.clock.now().Before(T0.Add(week)) && answerOf(out) != "approved" {
				t.Fatalf("inside the 7 days: %s: %s", answerOf(out), out.Comment)
			}
			f.clock.advance(week + time.Hour)
			out := f.ask(t, head, 2)
			if answerOf(out) != tc.want || strings.Contains(out.Comment, pastWords) != (tc.want == "rejected") {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			if tc.want == "rejected" {
				recs := f.records(t, "deploy.request")
				if last := recs[len(recs)-1]; last["cleared_by"] != nil || last["approvals"] != nil {
					t.Fatal("the rejection names who cleared it", last)
				}
			}
		})
	}
}

// Held six days and then cleared: seven days from the clearing count, not expires_at, which is a day after it.
func TestAClearanceGivenLateHasItsWholeHorizon(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateHolding, map[string]any{"treeDigest": treeA})
	f.clock.advance(6 * 24 * time.Hour)
	if _, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, ""); err != nil {
		t.Fatal(err)
	}
	f.synced(t, f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB, "pr": json.Number("8"), "head": headN(4)}).ID, true)
	f.clock.advance(6 * 24 * time.Hour)
	if exp := f.get(t, c.ID).ExpiresAt; exp.After(f.clock.now()) {
		t.Fatal("expires_at is still to come", exp)
	}
	if out := f.ask(t, head, 1); answerOf(out) != "approved" {
		t.Fatal(answerOf(out), out.Comment)
	}
	f.clock.advance(25 * time.Hour)
	if out := f.ask(t, head, 2); answerOf(out) != "rejected" || !strings.Contains(out.Comment, pastWords) {
		t.Fatal(answerOf(out), out.Comment)
	}
}

// One of a commit's changes ended: the run is rejected and the comment names that one. A run that waited for the other change
// is judged when that one is cleared.
func TestARunOfSeveralChangesOfWhichOneHasEnded(t *testing.T) {
	f := deployGate(t)
	ended := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
	f.synced(t, f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB, "pr": json.Number("8"), "head": headN(4)}).ID, true)
	f.clock.advance(6 * 24 * time.Hour)
	web := f.add(t, gate.StateHolding, map[string]any{"app": "web"})
	if out := f.ask(t, head, 1); answerOf(out) != "waiting" {
		t.Fatal(answerOf(out))
	}
	f.clock.advance(25 * time.Hour)
	if _, err := f.svc.Clear(f.ctx, principals["erin"], web.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.waitingAnswer(t, web.ID, 1); got != "rejected" {
		t.Fatal(got)
	}
	out := f.ask(t, head, 2)
	if answerOf(out) != "rejected" || !strings.Contains(out.Comment, "1 of 2 changes. gate-api on hangar-prod: "+pastWords+", change `"+ended.ID) {
		t.Fatal(answerOf(out), out.Comment)
	}
}

// A Terraform plan has no version that runs, and its target can be a tree's too: nothing changes for it.
func TestAPlanPastItsHorizonIsAnsweredAsBefore(t *testing.T) {
	f := deployGate(t)
	c := f.planAt(t, "net", head, "7", tagsOnly, nil)
	if c.State != gate.StateCleared {
		t.Fatal(c.State)
	}
	f.synced(t, f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB, "pr": json.Number("8"), "head": headN(4)}).ID, true)
	f.clock.advance(week)
	if out := f.ask(t, head, 1); answerOf(out) != "approved" {
		t.Fatal(answerOf(out), out.Comment)
	}
}

// noLastApplied is a store that cannot read what runs, in a transaction or outside one.
type noLastApplied struct{ store.Store }

var errLastApplied = errors.New("the row cannot be read")

func (noLastApplied) LastApplied(context.Context, string, string, string) (store.LastApplied, error) {
	return store.LastApplied{}, errLastApplied
}

func (s noLastApplied) Atomic(ctx context.Context, fn func(store.Tx) error) error {
	return s.Store.Atomic(ctx, func(tx store.Tx) error { return fn(noLastAppliedTx{tx}) })
}

type noLastAppliedTx struct{ store.Tx }

func (noLastAppliedTx) LastApplied(context.Context, string, string, string) (store.LastApplied, error) {
	return store.LastApplied{}, errLastApplied
}

func TestWhenWhatRunsCannotBeReadThereIsNoApproval(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
	f.clock.advance(week + time.Hour)
	f.svc.Store = noLastApplied{f.st}
	out, err := f.svc.DeploymentRequested(f.ctx, "1", deployRepo, head, "prod", 1, "https://cb", 1001)
	if !errors.Is(err, errLastApplied) || out.Answer != nil {
		t.Fatal(out, err)
	}
	if n := len(f.get(t, c.ID).Deployments); n != 0 {
		t.Fatalf("%d entries", n)
	}
	f.svc.Store = f.st
	if out := f.askAs(t, head, 1, 1001); answerOf(out) != "approved" { // the event again
		t.Fatal(answerOf(out))
	}
}

// The clearance ended while GitHub did not take the approval. When what runs cannot be read, nothing is sent and the entry stays.
func TestAnApprovalWhoseClearanceEndedIsNotSent(t *testing.T) {
	f := deployGate(t)
	c := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
	f.askAs(t, head, 1, 1001)
	f.synced(t, f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeB, "pr": json.Number("8"), "head": headN(4)}).ID, true)
	list, err := f.svc.UndeliveredDeployments(f.ctx)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	if _, send, err := f.svc.RecheckApproval(f.ctx, list[0]); err != nil || !send {
		t.Fatal("inside the 7 days", send, err)
	}
	f.clock.advance(week + time.Hour)
	f.svc.Store = noLastApplied{f.st}
	if _, send, err := f.svc.RecheckApproval(f.ctx, list[0]); !errors.Is(err, errLastApplied) || send {
		t.Fatal(send, err)
	}
	f.svc.Store = f.st
	if got := f.waitingAnswer(t, c.ID, 1); got != "approved" {
		t.Fatal(got)
	}
	got, send, err := f.svc.RecheckApproval(f.ctx, list[0])
	if err != nil || !send || *got.Answer != "rejected" || !strings.Contains(got.Comment, pastWords) {
		t.Fatal(got, send, err)
	}
	other := list[0]
	other.DeploymentID = 1002
	if _, send, err := f.svc.RecheckApproval(f.ctx, other); err != nil || send {
		t.Fatal("another request's approval", send, err)
	}
	if rec, err := f.svc.DeploymentDelivered(f.ctx, c.ID, 1, "prod", 1001); err != nil || rec == nil || rec["rule"] != "DG-NOT-CLEARED" {
		t.Fatal(rec, err)
	}
}

// A commit answered through another commit's change: past that change's expires_at it counts only when its version is known to
// run. The commit's own change gets the benefit of the doubt, a linked one does not.
func TestALinkedChangePastItsClearanceCountsOnlyWhileItRuns(t *testing.T) {
	yes, no := true, false
	other := func(t *testing.T, f *fixture, digest string) *gate.Change {
		return f.add(t, gate.StateCleared, map[string]any{"treeDigest": digest, "pr": json.Number("8"), "head": headN(4)})
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *fixture, c *gate.Change)
		want  string
	}{
		{"it runs", func(t *testing.T, f *fixture, c *gate.Change) { f.synced(t, c.ID, true) }, "approved"},
		{"its tree runs for another change", func(t *testing.T, f *fixture, c *gate.Change) { f.synced(t, other(t, f, treeA).ID, true) }, "approved"},
		{"the row says false", func(t *testing.T, f *fixture, c *gate.Change) { f.synced(t, c.ID, true); f.setRow(t, c.ID, &no) }, "rejected"},
		{"the row does not know", func(t *testing.T, f *fixture, c *gate.Change) { f.synced(t, c.ID, true); f.setRow(t, c.ID, nil) }, "rejected"},
		{"its tree ran for another change, and the row says false", func(t *testing.T, f *fixture, c *gate.Change) {
			b := other(t, f, treeA)
			f.synced(t, b.ID, true)
			f.setRow(t, b.ID, &no)
		}, "rejected"},
		{"no row", func(t *testing.T, f *fixture, c *gate.Change) {}, "rejected"},
		{"another version runs", func(t *testing.T, f *fixture, c *gate.Change) {
			f.synced(t, c.ID, true)
			b := other(t, f, treeB)
			f.synced(t, b.ID, true)
			f.setRow(t, b.ID, &yes)
		}, "rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deployGate(t)
			c := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
			if got := f.push(t, treeA, nil); got.ID != c.ID {
				t.Fatal(got.ID)
			}
			tc.setup(t, f, c)
			if out := f.ask(t, pushed, 1); answerOf(out) != "approved" {
				t.Fatalf("inside the 7 days: %s: %s", answerOf(out), out.Comment)
			}
			f.clock.advance(week + time.Hour)
			out := f.ask(t, pushed, 2)
			if answerOf(out) != tc.want || strings.Contains(out.Comment, "its clearance has expired; register commit "+pushed[:7]+" again, or push a new commit") != (tc.want == "rejected") {
				t.Fatalf("%s: %s", answerOf(out), out.Comment)
			}
			if tc.want == "rejected" {
				return
			}
			recs := f.records(t, "deploy.request")
			if last := recs[len(recs)-1]; last["cleared_by"] == nil {
				t.Fatal("the approval does not name who cleared it", last)
			}
			f.svc.Store = noLastApplied{f.st}
			if out, err := f.svc.DeploymentRequested(f.ctx, "1", deployRepo, pushed, "prod", 3, "https://cb", 0); !errors.Is(err, errLastApplied) || out.Answer != nil {
				t.Fatal("what runs cannot be read", out, err)
			}
		})
	}
}
