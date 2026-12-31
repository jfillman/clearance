package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
)

// The double's answers are what the conformance test says they are: only the token of an app in no list verifies under the pin, and
// a held change has none before its release.
func TestTheDoublesTokens(t *testing.T) {
	ctx := context.Background()
	s, err := newSigning("none", "key,heldkey", "tree", "held,heldkey")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := token.NewPin(nil, []string{s.pinned.KeyID()})
	if err != nil {
		t.Fatal(err)
	}
	tr := trust.Trust{Pin: pin, Require: true, Issuer: trust.DefaultIssuer}
	served := token.KeySet{s.pinned.KeyID(): s.pinned.Public(), s.other.KeyID(): s.other.Public()}
	root := "sha256:" + strings.Repeat("ab", 32)
	verify := func(ch map[string]any) error {
		tok, _ := ch["token"].(map[string]any)
		if tok == nil {
			return trust.ErrNoToken
		}
		raw, err := json.Marshal(tok["dsse"])
		if err != nil {
			t.Fatal(err)
		}
		_, err = tr.Verify(ctx, raw, tr.Keys(served), time.Now(), trust.Want{ID: ch["id"].(string), Root: root, App: ch["app"].(string), Env: "ci",
			Cluster: "cluster-a", Repo: "acme/gitops"})
		return err
	}
	for app, ok := range map[string]bool{"good": true, "none": false, "key": false, "tree": false, "held": true, "heldkey": false} {
		ch := map[string]any{"id": "chg-smoke", "app": app, "env": "ci", "cluster": "cluster-a", "repo": "acme/gitops", "head": strings.Repeat("a", 40),
			"tree_digest": root, "state": "cleared", "tier": 1}
		if err := s.answer(ctx, ch); err != nil {
			t.Fatal(app, err)
		}
		if strings.HasPrefix(app, "held") {
			if ch["state"] != "holding" || ch["token"] != nil {
				t.Fatalf("%s: before its release: %v", app, ch)
			}
			if err := s.release(ctx, app); err != nil {
				t.Fatal(err)
			}
			ch = s.read(heldID(app))
		}
		if err := verify(ch); ch["state"] != "cleared" || (err == nil) != ok {
			t.Errorf("%s: %v: %v", app, ch["state"], err)
		}
	}
}

// Between /clear-renders and the release a render is cleared and the wait Job's read is not; after /hold the next change is held.
// After /deny both read a denied change.
func TestTheDoublesGap(t *testing.T) {
	ctx := context.Background()
	s, err := newSigning("", "", "", "held")
	if err != nil {
		t.Fatal(err)
	}
	render := func() any {
		ch := map[string]any{"id": "chg-smoke", "app": "held", "env": "ci", "cluster": "cluster-a", "repo": "acme/gitops", "head": strings.Repeat("a", 40),
			"tree_digest": "sha256:" + strings.Repeat("ab", 32), "state": "cleared", "tier": 1}
		if err := s.answer(ctx, ch); err != nil {
			t.Fatal(err)
		}
		if (ch["state"] == "cleared") != (ch["token"] != nil) {
			t.Fatalf("state %v, token %v", ch["state"], ch["token"])
		}
		return ch["state"]
	}
	check := func(when string, wantRender, wantWait string) {
		t.Helper()
		if got := render(); got != wantRender {
			t.Errorf("%s: a render is answered %v, want %s", when, got, wantRender)
		}
		if got := s.read(heldID("held"))["state"]; got != wantWait {
			t.Errorf("%s: the wait Job reads %v, want %s", when, got, wantWait)
		}
	}
	if s.openGap("held") == nil {
		t.Error("a gap for a change that is not there")
	}
	check("held", "holding", "holding")
	if err := s.openGap("held"); err != nil {
		t.Fatal(err)
	}
	check("in the gap", "cleared", "holding")
	if err := s.release(ctx, "held"); err != nil {
		t.Fatal(err)
	}
	check("released", "cleared", "cleared")
	s.hold("held")
	check("held again", "holding", "holding")
	if err := s.deny("held"); err != nil {
		t.Fatal(err)
	}
	check("denied", "denied", "denied")
	s.hold("held")
	if s.deny("held") == nil {
		t.Error("a denial of a change that is not there")
	}
	check("held after a denial", "holding", "holding")
}

// A superseded change ends for its wait Job and the next render is another one; a failed wait leaves the change held for renders; and
// another commit's change answers for a time without touching the held one.
func TestTheDoublesOtherEnds(t *testing.T) {
	ctx := context.Background()
	s, err := newSigning("", "", "", "held")
	if err != nil {
		t.Fatal(err)
	}
	render := func(wantID, wantState string) {
		t.Helper()
		ch := map[string]any{"id": "chg-smoke", "app": "held", "env": "ci", "cluster": "cluster-a", "repo": "acme/gitops", "head": strings.Repeat("a", 40),
			"tree_digest": "sha256:" + strings.Repeat("ab", 32), "state": "cleared", "tier": 1}
		if err := s.answer(ctx, ch); err != nil {
			t.Fatal(err)
		}
		if ch["id"] != wantID || ch["state"] != wantState || (ch["token"] != nil) != (wantState == "cleared") {
			t.Errorf("a render is answered %v %v, want %s %s", ch["id"], ch["state"], wantID, wantState)
		}
	}
	reads := func(id, want string) {
		t.Helper()
		if got := s.read(id)["state"]; got != want {
			t.Errorf("the wait Job of %s reads %v, want %s", id, got, want)
		}
	}
	if s.supersede("held") == nil || s.fail("held") == nil {
		t.Error("a change that is not there was ended")
	}
	render("chg-held-held", "holding")
	if err := s.supersede("held"); err != nil {
		t.Fatal(err)
	}
	reads("chg-held-held", "superseded")
	render("chg-held-held-1", "holding")
	reads("chg-held-held-1", "holding")
	if err := s.fail("held"); err != nil {
		t.Fatal(err)
	}
	reads("chg-held-held-1", "denied")
	render("chg-held-held-1", "holding")
	s.setElsewhere("held", true)
	render("chg-elsewhere-held", "cleared")
	s.setElsewhere("held", false)
	render("chg-held-held-1", "holding")
}
