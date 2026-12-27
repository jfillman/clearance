package gate_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
)

// clearance issue 808: Argo CD registers each commit of the main branch without a pull request. A commit that leaves the
// manifests as they are must be answered with the change that cleared them for as long as that change's token lives.

const eightDays = 8 * 24 * time.Hour

// byPeople registers a change that needs a person, and has it cleared after wait.
func (f *fixture) byPeople(t *testing.T, digest string, wait time.Duration, over map[string]any) *gate.Change {
	t.Helper()
	f.clock.advance(time.Second)
	body := map[string]any{"objects": replicas, "treeDigest": digest}
	for k, v := range over {
		body[k] = v
	}
	c := f.register(t, "ci", change(body))
	if c.State != gate.StateHolding {
		t.Fatalf("the change is %s, want one that people clear", c.State)
	}
	f.clock.advance(wait)
	if _, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, ""); err != nil {
		t.Fatal(err)
	}
	if c = f.get(t, c.ID); c.State != gate.StateCleared {
		t.Fatalf("the change is %s after its clear", c.State)
	}
	return c
}

// answeredWith fails unless a push of digest at head is answered with want, and registers nothing. A deployment of the commit
// must then be approved: a change that the registration gives is never one that the deployment rule calls expired.
func (f *fixture) answeredWith(t *testing.T, when, digest, head string, want *gate.Change) {
	t.Helper()
	before := len(f.records(t, "deploy.request"))
	got := f.push(t, digest, map[string]any{"head": head})
	if got.ID != want.ID || got.State != gate.StateCleared {
		t.Errorf("%s: answered with %s (%s) at %.7s, want %s (cleared)", when, got.ID, got.State, got.Head, want.ID)
	}
	if n := len(f.records(t, "deploy.request")) - before; n != 0 {
		t.Errorf("%s: the lookup registered %d changes", when, n)
	}
	if s := f.get(t, want.ID).State; s != gate.StateCleared {
		t.Errorf("%s: the change is %s", when, s)
	}
	if out := f.ask(t, head, int64(before+1000)+f.clock.now().Unix()); answerOf(out) != "approved" || !strings.Contains(out.Comment, want.ID) {
		t.Errorf("%s: the deployment is %s: %s", when, answerOf(out), out.Comment)
	}
}

func TestTheRunningVersionIsFoundByItsTreePastTheHorizon(t *testing.T) {
	for name, over := range map[string]map[string]any{
		"cleared on a pull request": nil,
		"registered with pr 0":      {"pr": json.Number("0")},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := withTokens(t)
			a := f.byPeople(t, treeOf("1"), 0, over)
			f.synced(t, a.ID, true)
			f.clock.advance(eightDays)
			f.refresh(t)
			f.answeredWith(t, "8 days on", treeOf("1"), headN(3), a)
			f.clock.advance(eightDays)
			f.refresh(t)
			f.answeredWith(t, "16 days on", treeOf("1"), headN(4), a)
			if _, tk, err := f.svc.Clearance(f.ctx, a.ID); err != nil || tk == nil {
				t.Errorf("the running version has no live token: %v", err)
			}
		})
	}
}

// The horizon runs from the decision, expires_at from the registration. A deployment of the commit follows the same moment:
// with the lookup alone, the commit would be answered with a change that its deployment then calls expired.
func TestAChangeClearedLateIsFoundUntilItsHorizon(t *testing.T) {
	f, _ := withTokens(t)
	a := f.byPeople(t, treeOf("1"), 6*24*time.Hour, nil) // its horizon is 13 days after the registration
	f.clock.advance(2 * 24 * time.Hour)
	f.refresh(t)
	if !f.clock.now().After(a.ExpiresAt.Time) {
		t.Fatal("expires_at is still to come")
	}
	f.answeredWith(t, "past expires_at", treeOf("1"), headN(3), a)
	f.clock.advance(6 * 24 * time.Hour)
	f.refresh(t)
	if out := f.ask(t, headN(3), 2); answerOf(out) != "rejected" {
		t.Errorf("past the horizon the deployment is %s: %s", answerOf(out), out.Comment)
	}
	if got := f.push(t, treeOf("1"), map[string]any{"head": headN(4)}); got.ID == a.ID || got.State != gate.StateHolding {
		t.Errorf("past the horizon: answered with %s (%s)", got.ID, got.State)
	}
}

// The exemption is the running version's alone: every other change past its horizon is held again.
func TestOnlyTheRunningVersionIsFoundPastTheHorizon(t *testing.T) {
	for name, after := range map[string]func(t *testing.T, f *fixture, a *gate.Change){
		"replaced by another change": func(t *testing.T, f *fixture, a *gate.Change) {
			f.synced(t, a.ID, true)
			b := f.byPeople(t, treeOf("2"), 0, map[string]any{"pr": json.Number("8"), "head": headN(5)})
			f.synced(t, b.ID, true)
			f.clock.advance(eightDays)
		},
		"replaced by a tree of no change": func(t *testing.T, f *fixture, a *gate.Change) {
			f.synced(t, a.ID, true)
			f.syncedTree(t, "", treeOf("2"), false)
			f.clock.advance(eightDays)
		},
		"first applied too late": func(t *testing.T, f *fixture, a *gate.Change) {
			f.clock.advance(eightDays)
			f.synced(t, a.ID, true)
		},
		"never applied": func(_ *testing.T, f *fixture, _ *gate.Change) { f.clock.advance(eightDays) },
		"with an exception": func(t *testing.T, f *fixture, a *gate.Change) {
			f.synced(t, a.ID, true)
			f.report(t, exceptionOf(f, "drift", a.ID))
			f.clock.advance(eightDays)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := withTokens(t)
			a := f.byPeople(t, treeOf("1"), 0, nil)
			after(t, f, a)
			f.refresh(t)
			got := f.push(t, treeOf("1"), nil)
			if got.ID == a.ID || got.State != gate.StateHolding || got.Head != strings.Repeat("3", 40) {
				t.Fatalf("answered with %s (%s) at %.7s, want a new change that holds", got.ID, got.State, got.Head)
			}
		})
	}
}

// A commit whose link points to an ended clearance follows a later registration to the running version.
func TestALinkMovesToTheRunningVersionPastItsHorizon(t *testing.T) {
	f, _ := withTokens(t)
	a := f.byPeople(t, treeOf("1"), 0, nil)
	f.synced(t, a.ID, true)
	b := f.byPeople(t, treeOf("2"), 0, map[string]any{"pr": json.Number("8"), "head": headN(5)})
	f.answeredWith(t, "at first", treeOf("2"), headN(3), b)
	f.clock.advance(eightDays)
	f.refresh(t)
	f.answeredWith(t, "8 days on", treeOf("1"), headN(3), a)
}

// Two changes cleared one tree. Past both horizons only the one that was applied has a token, so the newer one is not the answer.
func TestTheChangeWithTheTokenIsFoundAndNotANewerOneOfItsTree(t *testing.T) {
	f, _ := withTokens(t)
	a := f.byPeople(t, treeOf("1"), 0, nil)
	f.synced(t, a.ID, true)
	b := f.byPeople(t, treeOf("1"), 0, map[string]any{"pr": json.Number("8"), "head": headN(5)})
	f.answeredWith(t, "at first", treeOf("1"), headN(3), b)
	f.clock.advance(eightDays)
	f.refresh(t)
	f.answeredWith(t, "8 days on", treeOf("1"), headN(4), a)
	f.answeredWith(t, "8 days on, the commit of the newer one", treeOf("1"), headN(3), a)
}
