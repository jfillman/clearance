package gate_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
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

// treeOf is the tree digest of release's change digit (one hex digit repeated is a placeholder, which binds nothing).
func treeOf(digit string) string { return canon.SHA256Hex([]byte("tree " + digit)) }

// syncedTree reports a sync that applied objects of tree ("" when they carry no stamp) and names change id ("" when none).
func (f *fixture) syncedTree(t *testing.T, id, tree string, mixed bool) {
	t.Helper()
	f.outcomeIn(t, "prod", id, tree, mixed)
}

// syncedIn is syncedTree in another environment.
func (f *fixture) syncedIn(t *testing.T, env, id, tree string) {
	t.Helper()
	f.outcomeIn(t, env, id, tree, false)
}

func (f *fixture) outcomeIn(t *testing.T, env, id, tree string, mixed bool) {
	t.Helper()
	ch, out := map[string]any{}, map[string]any{"applied": true}
	if id != "" {
		ch["id"] = id
	}
	if tree != "" {
		ch["tree"], out["digests"] = "sha256:"+tree, map[string]any{"sha256": tree}
	}
	if mixed {
		out["mixed_stamps"] = true
	}
	ev := map[string]any{"ts": "2026-11-10T14:30:00Z", "tool": "deploy.outcome", "boundary": "deployment", "app": "gate-api",
		"destination": map[string]any{"cluster": "hangar-prod", "environment": env},
		"target":      "t", "principal": "p", "result": "r", "change": ch, "outcome": out}
	w := evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}}
	if _, err := f.svc.RecordOutcome(f.ctx, ev, w); err != nil {
		t.Fatal(err)
	}
}

// release registers a change of its own pull request, cleared by policy.
func (f *fixture) release(t *testing.T, pr, digit string) *gate.Change {
	t.Helper()
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump, "pr": json.Number(pr), "head": strings.Repeat(digit, 40),
		"treeDigest": treeOf(digit)}))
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

// Issue 751: an outcome of no change that applied another tree ends the running version's exemption, whether the version is
// still cleared or a new head superseded it. An outcome that does not show another tree ends nothing.
func TestAnotherTreeWithoutAChangeEndsTheRunningVersionsToken(t *testing.T) {
	other := treeOf("other")
	for _, c := range []struct {
		name     string
		id, tree string // id "own" is the running change's
		mixed    bool
		ends     bool
	}{
		{name: "another tree, no id", tree: other, ends: true},
		{name: "another tree, an unknown change", id: "ch-0000000000ab", tree: other, ends: true},
		{name: "the same tree, no id", tree: treeOf("1")},
		{name: "mixed stamps", tree: other, mixed: true},
		{name: "the running change's id", id: "own", tree: other},
		{name: "no stamp"},
		{name: "a placeholder for a tree", tree: strings.Repeat("0", 64)},
	} {
		for _, superseded := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, superseded %t", c.name, superseded), func(t *testing.T) {
				f, ks := withTokens(t)
				a := f.release(t, "1", "1")
				f.synced(t, a.ID, true)
				if superseded {
					f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
					if got := f.get(t, a.ID); got.State != "superseded" {
						t.Fatalf("A is %s", got.State)
					}
				}
				id := c.id
				if id == "own" {
					if !superseded {
						return // that outcome is attached
					}
					id = a.ID
				}
				f.syncedTree(t, id, c.tree, c.mixed)
				f.refresh(t)
				within := []string{a.ID} // a cleared version has its 7 days either way
				if superseded && c.ends {
					within = nil
				}
				f.inFeed(t, ks, "within the horizon", within...)
				f.clock.advance(week + time.Hour)
				f.refresh(t)
				if ids, err := f.svc.RecoverLapsed(f.ctx); err != nil || len(ids) != 0 {
					t.Fatalf("recovered %v, %v", ids, err)
				}
				if c.ends {
					f.inFeed(t, ks, "past the horizon")
				} else {
					f.inFeed(t, ks, "past the horizon", a.ID)
				}
				l, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
				if err != nil || l.ChangeID != a.ID || l.InTime == nil || *l.InTime == c.ends {
					t.Fatalf("%+v %v", l, err)
				}
			})
		}
	}
}

// A rollback within the horizon makes the version the running one again; one after it does not.
func TestARollbackAfterAnotherTreeWithoutAChange(t *testing.T) {
	for _, late := range []bool{false, true} {
		f, ks := withTokens(t)
		a := f.release(t, "1", "1")
		f.synced(t, a.ID, true)
		f.syncedTree(t, "", treeOf("other"), false)
		if late {
			f.clock.advance(week + time.Hour)
			f.refresh(t)
		}
		f.synced(t, a.ID, true)
		f.clock.advance(week + time.Hour)
		f.refresh(t)
		if late {
			f.inFeed(t, ks, "a late rollback")
		} else {
			f.inFeed(t, ks, "a rollback in time", a.ID)
		}
	}
}

// An outcome of another kind for the same cluster, environment and app says nothing about the tree that runs, whether its
// subject says so or the change it names. One of a manifest tree that names its digest only in the outcome does.
func TestAnOutcomeOfAnotherKindEndsNothing(t *testing.T) {
	digest := treeOf("other")
	for _, c := range []struct {
		name    string
		subject string       // the outcome's subject.kind; "" is none
		tree    bool         // the outcome's change names the digest as its tree
		named   *gate.Change // a change the core knows, named with a tree
		ends    bool
	}{
		{name: "a plan's subject", subject: gate.KindTerraformPlan},
		{name: "a pack kind's subject", subject: kindstest.KindName},
		{name: "a plan's subject beside a tree", subject: gate.KindTerraformPlan, tree: true},
		{name: "no subject"},
		{name: "a plan's change", named: &gate.Change{Subject: &gate.Subject{Kind: gate.KindTerraformPlan}}},
		{name: "a pack kind's change", named: &gate.Change{Description: &describe.Description{Subject: describe.Subject{Kind: kindstest.KindName, Root: digest}}}},
		{name: "a tree's subject", subject: gate.KindManifestTree, ends: true},
	} {
		for _, superseded := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, superseded %t", c.name, superseded), func(t *testing.T) {
				f, ks := withTokens(t)
				a := f.release(t, "1", "1")
				f.synced(t, a.ID, true)
				if superseded {
					f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
				}
				ev := map[string]any{"ts": "2026-11-10T14:30:00Z", "tool": "deploy.outcome", "boundary": "deployment", "app": "gate-api",
					"destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"}, "target": "t", "principal": "p", "result": "applied",
					"outcome": map[string]any{"applied": true, "digests": map[string]any{"sha256": digest}}}
				if c.subject != "" {
					ev["subject"] = map[string]any{"kind": c.subject, "digests": map[string]any{"sha256": digest}}
				}
				if c.tree {
					ev["change"] = map[string]any{"tree": "sha256:" + digest}
				}
				if c.named != nil {
					n := *f.get(t, a.ID)
					n.ID, n.State, n.PR, n.Outcome, n.Subject, n.Description = "ch-00000000000000ab", "expired", 99, nil, c.named.Subject, c.named.Description
					f.seed(t, &n)
					ev["change"] = map[string]any{"id": n.ID, "tree": "sha256:" + digest}
				}
				if _, err := f.svc.RecordOutcome(f.ctx, ev, evidence.Writer{Provider: evidence.Provider{Name: "sdk-gate", Version: "1"}}); err != nil {
					t.Fatal(err)
				}
				f.clock.advance(week + time.Hour)
				f.refresh(t)
				if c.ends {
					f.inFeed(t, ks, "past the horizon")
				} else {
					f.inFeed(t, ks, "past the horizon", a.ID)
				}
			})
		}
	}
}

// A version whose exemption ended while it was cleared is not kept when a new head supersedes it: nothing says it still runs.
func TestAnEndedVersionIsNotKeptAtSupersession(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	f.syncedTree(t, "", treeOf("other"), false)
	f.refresh(t)
	f.inFeed(t, ks, "cleared, within the horizon", a.ID)
	f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
	f.refresh(t)
	f.inFeed(t, ks, "superseded")
}

// A row can be older than the change's own outcome: a core of an earlier release recorded that one after a rollback. Another
// tree ends the version all the same, and the row moves up to that outcome, so that it does not bring the version back, at
// supersession or in the store's fill. One recorded after the other tree does.
func TestAnotherTreeEndsAVersionWhoseRowIsOld(t *testing.T) {
	no := false
	for name, was := range map[string]*bool{"unknown": nil, "ended before": &no} {
		for _, again := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, applied again %t", name, again), func(t *testing.T) {
				f, ks := withTokens(t)
				a := f.release(t, "1", "1")
				f.synced(t, a.ID, true)
				old, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
				if err != nil {
					t.Fatal(err)
				}
				old.InTime = was
				put := func() {
					if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutLastApplied(f.ctx, old) }); err != nil {
						t.Fatal(err)
					}
				}
				f.synced(t, a.ID, true) // the earlier release's outcome, which left the row as it was
				put()
				f.syncedTree(t, "", treeOf("other"), false)
				ended, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
				if err != nil || ended.ChangeID != a.ID || ended.InTime == nil || *ended.InTime || ended.Seq != f.get(t, a.ID).Outcome.Seq {
					t.Fatalf("%+v %v", ended, err)
				}
				want := []string{}
				if again { // by an earlier release once more: the outcome is newer than the row
					old = ended
					f.synced(t, a.ID, true)
					put()
					want = append(want, a.ID)
				}
				f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
				if got := f.get(t, a.ID); got.State != "superseded" {
					t.Fatalf("A is %s", got.State)
				}
				f.refresh(t)
				f.inFeed(t, ks, "superseded", want...)
			})
		}
	}
}

// The old row can also name another version than the one that runs. A sync of the running one that names no change ends the
// other, and takes nothing from the one that runs.
func TestAnOldRowOfAnotherVersionHidesNoRunningOne(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	old, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
	if err != nil {
		t.Fatal(err)
	}
	b := f.release(t, "2", "2")
	f.synced(t, b.ID, true)
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutLastApplied(f.ctx, old) }); err != nil {
		t.Fatal(err)
	}
	f.syncedTree(t, "", treeOf("2"), false)
	l, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
	if err != nil || l.ChangeID != a.ID || l.InTime == nil || *l.InTime || l.Seq >= f.get(t, b.ID).Outcome.Seq {
		t.Fatalf("%+v %v", l, err)
	}
	f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("2"), "head": strings.Repeat("e", 40)}))
	if got := f.get(t, b.ID); got.State != "superseded" {
		t.Fatalf("B is %s", got.State)
	}
	f.refresh(t)
	f.inFeed(t, ks, "B superseded while it runs", a.ID, b.ID)
}

// Issue 752: a version first applied after its horizon has no token to keep when a new head supersedes it before a refresh
// revoked the lapsed one.
func TestALateFirstApplyIsNotKeptAtSupersession(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.clock.advance(week + time.Hour)
	f.synced(t, a.ID, true)
	f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
	if got := f.get(t, a.ID); got.State != "superseded" {
		t.Fatalf("A is %s", got.State)
	}
	f.refresh(t)
	f.inFeed(t, ks, "a late version, superseded")
}

// Before the store's fill has run, a target's row can be missing or not say whether the version was applied in time. That
// takes no token from a superseded version that its target runs.
func TestAnUnknownRowKeepsASupersededRunningVersion(t *testing.T) {
	f, ks := withTokens(t)
	a := f.release(t, "1", "1")
	f.synced(t, a.ID, true)
	l, err := f.st.LastApplied(f.ctx, "hangar-prod", "prod", "gate-api")
	if err != nil {
		t.Fatal(err)
	}
	l.InTime = nil
	if err := f.st.Atomic(f.ctx, func(tx store.Tx) error { return tx.PutLastApplied(f.ctx, l) }); err != nil {
		t.Fatal(err)
	}
	f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("1"), "head": strings.Repeat("e", 40)}))
	f.clock.advance(week + time.Hour)
	f.refresh(t)
	f.inFeed(t, ks, "superseded, in time unknown", a.ID)
}
