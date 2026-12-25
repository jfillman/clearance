package gate_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/token"
)

// again registers body once more and returns the answer the verifier gets.
func (f *fixture) again(t *testing.T, body any) gate.RegisteredChange {
	t.Helper()
	return gate.AnswerForTest(f.ctx, f.svc, f.register(t, "ci", body))
}

// statement checks that a carries a render statement of c, and no token, and that the statement is no clearance token.
func (f *fixture) statement(t *testing.T, ks token.KeySet, a gate.RegisteredChange, c *gate.Change) {
	t.Helper()
	if a.ID != c.ID || a.State != gate.StateCleared || a.Token != nil || a.Render == nil {
		t.Fatalf("id %s state %s token %v render %v", a.ID, a.State, a.Token, a.Render)
	}
	raw, _ := json.Marshal(a.Render)
	now := f.clock.now()
	r, err := token.VerifyRender(raw, ks, "clearance-test", now)
	if err != nil {
		t.Fatal(err)
	}
	if want := (token.Render{Issuer: "clearance-test", ChangeID: c.ID, TreeRoot: c.TreeDigest, App: c.App, Env: c.Env, Cluster: c.Cluster,
		Repo: c.Repo, Tier: c.Tier, IssuedAt: now.Unix(), Expires: now.Add(15 * time.Minute).Unix()}); *r != want {
		t.Fatalf("%+v, want %+v", *r, want)
	}
	if _, err := token.Verify(f.ctx, raw, ks, token.Options{Issuer: "clearance-test", Now: f.clock.now}); !errors.Is(err, token.ErrMalformed) {
		t.Fatalf("a render statement as a clearance token: %v", err)
	}
	// It is served once: the feed does not list it, and the core still serves no token for the change.
	if feed, toks := f.feed(t, ks, c.Cluster, 0); len(feed.Entries) != 0 || len(toks) != 0 {
		t.Fatalf("the grant feed lists %+v", feed.Entries)
	}
	if _, live, err := f.svc.Clearance(f.ctx, c.ID); err != nil || live != nil {
		t.Fatal(live, err)
	}
}

func TestAChangePastItsHorizonIsAnsweredWithARenderStatement(t *testing.T) {
	f, ks := withTokens(t)
	body := change(map[string]any{"objects": imageBump})
	c := f.register(t, "ci", body)
	if a := f.again(t, body); a.Token == nil || a.Render != nil {
		t.Fatalf("a live clearance: token %v render %v", a.Token, a.Render)
	}
	f.clock.advance(8 * 24 * time.Hour)
	if _, _, err := f.svc.Refresh(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RefreshFeeds(f.ctx); err != nil {
		t.Fatal(err)
	}
	before := f.token(t, c.ID)
	f.statement(t, ks, f.again(t, body), c)
	if after := f.token(t, c.ID); after.RevokedAt == nil || string(after.Envelope) != string(before.Envelope) {
		t.Fatalf("the stored token changed: %+v", after)
	}
}

func TestAChangeClearedBeforeTheCoreHadAKeyIsAnsweredWithARenderStatement(t *testing.T) {
	f, ks := withTokens(t)
	signing := f.svc.Tokens
	f.svc.Tokens = nil
	body := change(map[string]any{"objects": imageBump})
	c := f.register(t, "ci", body)
	if a := f.again(t, body); a.Token != nil || a.Render != nil {
		t.Fatal("a core with no key signed something")
	}
	f.svc.Tokens = signing
	if _, err := f.svc.RefreshFeeds(f.ctx); err != nil {
		t.Fatal(err)
	}
	// Another change of the cluster, so that there is a feed to look in.
	other := f.register(t, "ci", change(map[string]any{"objects": imageBump, "pr": json.Number("9"), "head": headN(6)}))
	f.report(t, exceptionOf(f, "drift", other.ID))
	f.statement(t, ks, f.again(t, body), c)
}

// Only a manifest tree that is cleared now gets one.
func TestNoOtherChangeGetsARenderStatement(t *testing.T) {
	f, _ := withTokens(t)
	none := func(what string, c *gate.Change, state string) {
		t.Helper()
		a := gate.AnswerForTest(f.ctx, f.svc, c)
		if a.Render != nil || a.Token != nil {
			t.Errorf("%s: token %v render %v", what, a.Token, a.Render)
		}
		if got := f.get(t, c.ID).State; got != state {
			t.Errorf("%s: state %s, want %s", what, got, state)
		}
	}
	// Each was cleared when it was read, and is something else by the time the answer is made.
	old := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	f.register(t, "ci", change(map[string]any{"objects": replicas, "head": headN(2)}))
	none("superseded", old, gate.StateSuperseded)

	drifted := f.register(t, "ci", change(map[string]any{"objects": imageBump, "pr": json.Number("8"), "head": headN(3)}))
	f.report(t, exceptionOf(f, "drift", drifted.ID))
	none("exception", drifted, gate.StateException)

	denied := f.register(t, "ci", change(map[string]any{"objects": replicas, "pr": json.Number("9"), "head": headN(4)}))
	if _, err := f.svc.Deny(f.ctx, principals["tower"], denied.ID, "no", "user:erin"); err != nil {
		t.Fatal(err)
	}
	none("denied", f.get(t, denied.ID), gate.StateDenied)

	lapsed := f.register(t, "ci", change(map[string]any{"objects": replicas, "pr": json.Number("10"), "head": headN(5)}))
	none("holding", lapsed, gate.StateHolding)
	f.clock.advance(8 * 24 * time.Hour)
	if _, err := f.svc.Expire(f.ctx); err != nil {
		t.Fatal(err)
	}
	none("expired", f.get(t, lapsed.ID), gate.StateExpired)
}

func TestAPlanPastItsHorizonGetsNoRenderStatement(t *testing.T) {
	f, _ := withTokens(t)
	c := f.register(t, "ci", tfChange(plan(nil, res("aws_instance.a", "aws_instance", update, "/tags")), nil))
	if c.State != gate.StateCleared {
		t.Fatalf("state %s: the test needs a plan that policy clears", c.State)
	}
	f.clock.advance(8 * 24 * time.Hour)
	if a := gate.AnswerForTest(f.ctx, f.svc, c); a.State != gate.StateCleared || a.Token != nil || a.Render != nil {
		t.Fatalf("state %s token %v render %v", a.State, a.Token, a.Render)
	}
}

func TestARecordOnlyAnswerHasNoRenderStatement(t *testing.T) {
	f, _ := withTokens(t)
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	f.clock.advance(8 * 24 * time.Hour)
	c.Enforcement = gate.EnforcementRecordOnly
	if a := gate.AnswerForTest(f.ctx, f.svc, c); a.Token != nil || a.Render != nil {
		t.Fatalf("token %v render %v", a.Token, a.Render)
	}
}
