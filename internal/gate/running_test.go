package gate_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/token"
)

const week = 7 * 24 * time.Hour

// synced reports a sync of id that applied it, or failed.
func (f *fixture) synced(t *testing.T, id string, ok bool) {
	t.Helper()
	ev := map[string]any{"ts": "2026-11-10T14:30:00Z", "tool": "deploy.outcome", "boundary": "deployment", "app": "gate-api",
		"destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"},
		"target":      "t", "principal": "p", "result": "r", "change": map[string]any{"id": id},
		"outcome": map[string]any{"applied": ok, "digests": map[string]any{"sha256": strings.Repeat("c", 64)}}}
	w := evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}}
	if _, err := f.svc.RecordOutcome(f.ctx, ev, w); err != nil {
		t.Fatal(err)
	}
}

// release registers a change of its own pull request, cleared by policy.
func (f *fixture) release(t *testing.T, pr, digit string) *gate.Change {
	t.Helper()
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump, "pr": json.Number(pr), "head": strings.Repeat(digit, 40),
		"treeDigest": strings.Repeat(digit, 64)}))
	if c.State != "cleared" {
		t.Fatalf("PR %s is %s", pr, c.State)
	}
	return c
}

func (f *fixture) refresh(t *testing.T) {
	t.Helper()
	if _, _, err := f.svc.Refresh(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RefreshFeeds(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// inFeed fails unless exactly want are the changes in the cluster's grant feed.
func (f *fixture) inFeed(t *testing.T, ks token.KeySet, when string, want ...string) {
	t.Helper()
	feed, _ := f.feed(t, ks, "hangar-prod", 0)
	got := []string{}
	for _, e := range feed.Entries {
		got = append(got, e.ChangeID)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s: the feed has %v, want %v", when, got, want)
	}
}

// clearance-core issue 691: a running version keeps its token past the 7 days a cleared change may wait to be applied, and
// the clearance read serves it, so a manual sync still finds it.
func TestARunningVersionKeepsItsTokenPastTheHorizon(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	first := f.token(t, a.ID)
	f.synced(t, a.ID, true)
	for range 3 {
		f.clock.advance(week + time.Hour)
		f.refresh(t)
		f.inFeed(t, ks, "a week on", a.ID)
	}
	_, tk, err := f.svc.Clearance(f.ctx, a.ID)
	if err != nil || tk == nil || tk.Nonce != first.Nonce {
		t.Fatalf("the read serves %v, %v", tk, err)
	}
	if _, err := f.verify(t, ks, *tk, f.svc); err != nil {
		t.Fatal(err)
	}
	if n := len(f.records(t, "deploy.revoke")); n != 0 {
		t.Fatalf("%d revokes", n)
	}
}

// Two releases on two pull requests: both changes stay cleared, and only the one that runs outlives its horizon.
func TestOnlyTheNewestReleaseOutlivesTheHorizon(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	f.clock.advance(time.Hour)
	b := f.release(t, "2", "2")
	f.synced(t, b.ID, true)
	f.refresh(t)
	f.inFeed(t, ks, "inside the 7 days", a.ID, b.ID)
	f.clock.advance(week)
	f.refresh(t)
	f.inFeed(t, ks, "after both horizons", b.ID)
}

// A rollback inside the 7 days makes the older version the running one: it stays, and the one it replaced lapses.
func TestARollbackInsideTheHorizonKeepsTheVersionRolledBackTo(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	f.clock.advance(time.Hour)
	b := f.release(t, "2", "2")
	f.synced(t, b.ID, true)
	f.clock.advance(time.Hour)
	f.synced(t, a.ID, true)
	f.clock.advance(week)
	f.refresh(t)
	f.inFeed(t, ks, "after both horizons", a.ID)
}

// A failed sync of the running version replaces the change's outcome, not the fact that it was applied: neither the horizon
// nor a new head that holds for people ends its token.
func TestAFailedSyncDoesNotEndTheRunningVersionsToken(t *testing.T) {
	f, ks := withTokens(t)
	a := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	f.synced(t, a.ID, true)
	f.synced(t, a.ID, false)
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "past the horizon", a.ID)
	b := f.register(t, "ci", change(map[string]any{"objects": secret, "head": strings.Repeat("e", 40)}))
	if b.State != "holding" || f.get(t, a.ID).State != "superseded" {
		t.Fatalf("B is %s, A is %s", b.State, f.get(t, a.ID).State)
	}
	f.clock.advance(time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "superseded by a change that holds", a.ID)
}

// A change first applied after its horizon (Warn lets it land) gains no token by being the newest, not from a second sync
// either, and the version it replaced no longer runs.
func TestAFirstApplyAfterTheHorizonGainsNoToken(t *testing.T) {
	for _, other := range []bool{true, false} { // with a version that ran before, and on a target with none
		f, ks := withTokens(t)
		if other {
			a := f.release(t, "1", "1")
			f.synced(t, a.ID, true)
		}
		b := f.release(t, "2", "2")
		f.clock.advance(week + time.Hour)
		f.refresh(t)
		f.synced(t, b.ID, true)
		f.synced(t, b.ID, true)
		f.clock.advance(time.Hour)
		f.refresh(t)
		if ids, err := f.svc.RecoverLapsed(f.ctx); err != nil || len(ids) != 0 {
			t.Fatalf("recovered %v, %v", ids, err)
		}
		f.inFeed(t, ks, "after a late apply")
	}
}

// A version rolled back to after its own horizon gets no token back either: the choice of versions to go back to stays 7
// days.
func TestARollbackAfterTheHorizonGainsNoToken(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	b := f.release(t, "2", "2")
	f.synced(t, b.ID, true)
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	f.synced(t, a.ID, true)
	if ids, err := f.svc.RecoverLapsed(f.ctx); err != nil || len(ids) != 0 {
		t.Fatalf("recovered %v, %v", ids, err)
	}
	f.clock.advance(time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "after the rollback")
}

// An exception takes the running version's token, and the version before it does not come back.
func TestAnExceptionOnTheRunningVersionBringsNoOlderOneBack(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	b := f.release(t, "2", "2")
	f.synced(t, b.ID, true)
	f.report(t, exceptionOf(f, "drift", b.ID))
	if got := f.get(t, b.ID); got.State != "exception" {
		t.Fatalf("B is %s", got.State)
	}
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	if ids, err := f.svc.RecoverLapsed(f.ctx); err != nil || len(ids) != 0 {
		t.Fatalf("recovered %v, %v", ids, err)
	}
	f.inFeed(t, ks, "after the exception")
}

// The versions an earlier core let lapse get their token back with the nonce their clear recorded, once.
func TestLapsedRunningVersionsAreRecoveredOnce(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	f.clock.advance(week + time.Hour)
	lapsed := f.token(t, a.ID)
	at := f.clock.now()
	lapsed.RevokedAt = &at // as the earlier core's refresh left it
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutToken(f.ctx, lapsed) }); err != nil {
		t.Fatal(err)
	}
	ids, err := f.svc.RecoverLapsed(f.ctx)
	if err != nil || !slices.Equal(ids, []string{a.ID}) {
		t.Fatalf("recovered %v, %v", ids, err)
	}
	f.inFeed(t, ks, "recovered", a.ID)
	tk := f.token(t, a.ID)
	if tk.Nonce != lapsed.Nonce || f.records(t, "deploy.clear")[0]["token"] != tk.Nonce {
		t.Fatalf("nonce %s, was %s", tk.Nonce, lapsed.Nonce)
	}
	if _, err := f.verify(t, ks, tk, f.svc); err != nil {
		t.Fatal(err)
	}
	if ids, err := f.svc.RecoverLapsed(f.ctx); err != nil || len(ids) != 0 {
		t.Fatalf("a second run recovered %v, %v", ids, err)
	}
	if again := f.token(t, a.ID); again.JWT != tk.JWT {
		t.Fatal("a second run re-issued the token")
	}
}

// A was applied, then B on another pull request; a new head then supersedes A. A no longer runs, so its token ends there and
// does not stay in the feed without a horizon.
func TestASupersededVersionThatNoLongerRunsIsNotKept(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	b := f.release(t, "2", "2")
	f.synced(t, b.ID, true)
	c := f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
	if c.State != "holding" || f.get(t, a.ID).State != "superseded" {
		t.Fatalf("C is %s, A is %s", c.State, f.get(t, a.ID).State)
	}
	f.refresh(t)
	f.inFeed(t, ks, "A superseded while B runs", b.ID)
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "past the horizons", b.ID)
}

// The row can be from before a rollback to a core that kept none: a sync of the version that runs, past its horizon, is then
// not known to be in time and not known to be late.
func TestALateSyncOverAnotherVersionsRowLeavesItOpen(t *testing.T) {
	f, _ := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	b := f.release(t, "2", "2")
	f.clock.advance(week + time.Hour)
	f.synced(t, b.ID, true)
	l, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
	if err != nil || l.ChangeID != b.ID || l.InTime != nil {
		t.Fatalf("%+v %v", l, err)
	}
}

// The size of each cluster's grant feed is on the metrics beside its limit.
func TestTheFeedsSizeIsOnTheMetrics(t *testing.T) {
	f, _ := withTokens(t)
	scrape := func() string {
		var b strings.Builder
		if err := f.svc.WriteMetrics(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if m := scrape(); !strings.Contains(m, "clearance_grant_feed_max_entries 2000\n") || strings.Contains(m, "clearance_grant_feed_entries") {
		t.Fatalf("before a feed:\n%s", m)
	}
	f.release(t, "1", "1")
	f.release(t, "2", "2")
	if m := scrape(); !strings.Contains(m, `clearance_grant_feed_entries{cluster="hangar-prod"} 2`+"\n") {
		t.Fatalf("two live tokens:\n%s", m)
	}
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	if m := scrape(); !strings.Contains(m, `clearance_grant_feed_entries{cluster="hangar-prod"} 0`+"\n") {
		t.Fatalf("after both lapsed:\n%s", m)
	}
}
