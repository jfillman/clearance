package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

var bg = context.Background()

const (
	ch1 = "ch-00000000000000a1"
	ch2 = "ch-00000000000000a2"
	ch3 = "ch-00000000000000a3"
	ch4 = "ch-00000000000000a4"
)

func (w *world) grant(ns, name string) agent.Grant {
	g, ok := w.kube.grants[ns+"/"+name]
	if !ok {
		w.t.Fatalf("no grant %s/%s (have %v)", ns, name, keysOf(w.kube.grants))
	}
	return g
}

func keysOf(m map[string]agent.Grant) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestGrantSync(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{
		claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a")), cmap("cfg", hex("b"))),
		claim(w.feeds, ch2, "app-a", t0.Add(-time.Minute), deploy("web", hex("c")), cmap("cfg", hex("b"))),
		claim(w.feeds, ch3, "elsewhere", t0.Add(-time.Minute), deploy("web", hex("d"))),
	}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	// A grant is written for a namespace that is not (yet) labelled protected: the operator labels a namespace only once
	// its grant is active, so the label never lands on a namespace that would freeze.
	if len(w.kube.grants) != 3 || !w.grant("elsewhere", ch3).Active() {
		t.Fatalf("grants: %v", keysOf(w.kube.grants))
	}
	g1, g2 := w.grant("app-a", ch1), w.grant("app-a", ch2)
	if g1.Active() || !g2.Active() {
		t.Errorf("the newest cleared grant is the active one: %v %v", g1.Labels, g2.Labels)
	}
	if g2.Valid == nil || !*g2.Valid || g1.Valid == nil || !*g1.Valid {
		t.Errorf("status.valid is the agent's: %v %v", g1.Valid, g2.Valid)
	}
	if g2.Spec.Objects["apps/Deployment/web"] != (agent.GrantObject{Rendered: hex("c"), Changed: true}) ||
		g2.Spec.Objects["/ConfigMap/cfg"] != (agent.GrantObject{Rendered: hex("b")}) || len(g2.Spec.Objects) != 2 || g2.Spec.Subject.Tree != hex("c") || g2.Spec.Clearance.ID != ch2 ||
		g2.Spec.ExpiresAt != t0.Add(-time.Minute+15*time.Minute).Format(time.RFC3339) {
		t.Errorf("spec: %+v", g2.Spec)
	}
	if g2.Labels[agent.LabelManagedBy] != agent.ManagedBy || g2.Labels[agent.LabelApp] != "web" {
		t.Errorf("labels: %v", g2.Labels)
	}
	// The same feed again changes nothing.
	ops := w.kube.grantOps
	if err := w.sync(); err != nil || w.kube.grantOps != ops {
		t.Errorf("an unchanged feed wrote: %v (%d ops)", err, w.kube.grantOps-ops)
	}
	// ch-1 leaves the feed (superseded, revoked) and a newer change arrives: the old grant goes, the active label moves,
	// and the fake kube fails the test if a namespace ever holds two active grants.
	w.clock.add(time.Minute)
	w.kube.log = nil
	w.feeds.claims = []token.Claims{w.feeds.claims[1], claim(w.feeds, ch4, "app-a", w.clock.now(), deploy("web", hex("e")), cmap("cfg", hex("b")))}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.kube.grants["app-a/"+ch1]; ok {
		t.Error("a grant no entry names is removed")
	}
	if w.grant("app-a", ch2).Active() || !w.grant("app-a", ch4).Active() {
		t.Error("the active label moves to the newest")
	}
	// The rotation order: the new grant is written (not active) and valid before the old one is deactivated, and the
	// old one is deactivated and the new one activated back to back (no other call between them).
	var ns []string
	for _, l := range w.kube.log {
		if strings.Contains(l, "app-a") {
			ns = append(ns, l)
		}
	}
	wantOrder := []string{"create app-a/" + ch4 + " active=false", "valid app-a/" + ch4 + " true",
		"update app-a/" + ch2 + " active=false", "update app-a/" + ch4 + " active=true"}
	if strings.Join(ns[:4], ";") != strings.Join(wantOrder, ";") {
		t.Errorf("rotation order:\n%v\nwant\n%v", ns, wantOrder)
	}
	// An empty feed removes every grant.
	w.feeds.claims = nil
	w.feeds.publish()
	if err := w.sync(); err != nil || len(w.kube.grants) != 0 {
		t.Errorf("empty feed: %v %v", err, keysOf(w.kube.grants))
	}
	if w.kube.workOps != 0 {
		t.Error("the agent touched a workload")
	}
}

func TestFailClosedAndExpiry(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	live := w.grant("app-a", ch2)
	w.kube.objs["app-a"] = []agent.ObjectDetail{{Object: agent.Object{Kind: "Deployment", Name: "web"}}}
	// clearance-api goes away: grants stop updating, and nothing is removed or touched.
	w.feeds.down = true
	w.clock.add(5 * time.Minute)
	if err := w.sync(); err == nil || !strings.Contains(err.Error(), "grants stay as they are") {
		t.Fatalf("an unreachable feed: %v", err)
	}
	if g := w.grant("app-a", ch2); !g.Active() || g.Valid == nil || !*g.Valid {
		t.Errorf("before its expiry the grant is as it was: %+v", g)
	}
	// ... and on their own clock they run out (status.valid false, the active label gone), still not deleted.
	w.clock.add(15 * time.Minute)
	if err := w.sync(); err == nil {
		t.Fatal("still unreachable")
	}
	g := w.grant("app-a", ch2)
	if g.Valid == nil || *g.Valid || g.Active() || g.Spec.ExpiresAt != live.Spec.ExpiresAt {
		t.Errorf("expired grant: %+v", g)
	}
	if w.kube.workOps != 0 || len(w.kube.objs["app-a"]) != 1 {
		t.Error("something running was touched")
	}
}

func TestFeedRefusals(t *testing.T) {
	good := func(t *testing.T) *world {
		w := newWorld(t)
		w.kube.protect("app-a", nil)
		w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
		w.feeds.seq = 1
		w.feeds.publishAt("epoch-one", 2, "hangar-prod", w.feeds.signer)
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
		return w
	}
	other, _ := newSignerFor(t)
	cases := map[string]func(w *world){
		"signed by another key": func(w *world) { w.feeds.publishAt("epoch-one", 3, "hangar-prod", other) },
		"another cluster's":     func(w *world) { w.feeds.publishAt("epoch-one", 3, "other-cluster", w.feeds.signer) },
		"a replay (same epoch, lower seq)": func(w *world) {
			w.feeds.publishAt("epoch-one", 1, "hangar-prod", w.feeds.signer)
		},
		"no epoch": func(w *world) { w.feeds.publishAt("", 3, "hangar-prod", w.feeds.signer) },
		"a token withheld": func(w *world) {
			w.feeds.publishAt("epoch-one", 3, "hangar-prod", w.feeds.signer)
			var m map[string]any
			_ = json.Unmarshal(w.feeds.raw, &m)
			m["tokens"] = []any{}
			w.feeds.raw, _ = json.Marshal(m)
		},
		"stale": func(w *world) { w.clock.add(10 * time.Minute) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			w := good(t)
			before := w.grant("app-a", ch2)
			mutate(w)
			// Replace the feed's claim so that acting on it would be visible.
			if err := w.sync(); err == nil {
				t.Fatal("accepted")
			}
			after := w.grant("app-a", ch2)
			if after.Spec.Subject != before.Spec.Subject || len(w.kube.grants) != 1 {
				t.Errorf("a refused feed changed a grant")
			}
		})
	}
}

func TestEpochAndSeqSurviveARestart(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
	w.feeds.epoch, w.feeds.seq = "epoch-one", 6
	w.feeds.publish() // seq 7
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.a = w.agent() // a restart reads the epoch and seq back from the state ConfigMap
	w.feeds.publishAt("epoch-one", 5, "hangar-prod", w.feeds.signer)
	if err := w.sync(); err == nil || !strings.Contains(err.Error(), "seq went back") {
		t.Fatalf("a replay after a restart: %v", err)
	}
	// A rebuilt core: another epoch, seq starts again at 1, no operator reset.
	w.feeds.publishAt("epoch-two", 1, "hangar-prod", w.feeds.signer)
	if err := w.sync(); err != nil {
		t.Fatalf("a new epoch: %v", err)
	}
	w.feeds.publishAt("epoch-two", 3, "hangar-prod", w.feeds.signer)
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.a = w.agent()
	w.feeds.publishAt("epoch-two", 2, "hangar-prod", w.feeds.signer)
	if err := w.sync(); err == nil {
		t.Fatal("the new epoch's replay is refused as well")
	}
	w.feeds.publishAt("epoch-one", 9, "hangar-prod", w.feeds.signer) // the old database's feed is another epoch: taken (its exp bounds it)
	if err := w.sync(); err != nil {
		t.Fatalf("another epoch: %v", err)
	}
}

// A new grant that cannot be written leaves the old one active: the namespace is never left without one because a
// rotation failed.
func TestARotationThatFailsKeepsTheActiveGrant(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")))}
	w.feeds.publish()
	if err := w.sync(); err != nil || !w.grant("app-a", ch1).Active() {
		t.Fatal(err)
	}
	w.feeds.claims = append(w.feeds.claims, claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c"))))
	w.feeds.publish()
	w.kube.failName = map[string]bool{ch2: true}
	if err := w.sync(); err == nil {
		t.Fatal("the failed write is an error")
	}
	if !w.grant("app-a", ch1).Active() {
		t.Error("the old grant lost its label though the new one is not in place")
	}
	w.kube.failName = nil
	if err := w.sync(); err != nil || w.grant("app-a", ch1).Active() || !w.grant("app-a", ch2).Active() {
		t.Errorf("recovery: %v", err)
	}
}

// The running tree stays admissible beside a newer change: the active grant (the newest cleared change) carries the
// other live cleared trees of the namespace, and only while each one's own clearance lasts.
func TestTheActiveGrantCarriesTheRunningTree(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	// ch1 is the tree prod runs (cleared and merged earlier); ch2 is a newer change cleared on its PR, not merged.
	w.feeds.claims = []token.Claims{
		claim(w.feeds, ch1, "app-a", t0.Add(-10*time.Minute), deploy("web", hex("a")), cmap("cfg", hex("b"))),
		claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")), cmap("cfg", hex("b"))),
	}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	g1, g2 := w.grant("app-a", ch1), w.grant("app-a", ch2)
	if g1.Active() || !g2.Active() || len(g1.Spec.Carried) != 0 {
		t.Fatalf("the newest is active and only it carries: %v %v %+v", g1.Labels, g2.Labels, g1.Spec.Carried)
	}
	// Self-heal of the running tree: web at hash a is carried. cfg is at b in both, so it is not said twice.
	if len(g2.Spec.Carried) != 1 || g2.Spec.Carried[0].Change != ch1 ||
		g2.Spec.Carried[0].Objects["apps/Deployment/web"].Rendered != hex("a") || len(g2.Spec.Carried[0].Objects) != 1 {
		t.Fatalf("carried: %+v", g2.Spec.Carried)
	}
	if g2.Spec.Objects["apps/Deployment/web"].Rendered != hex("c") {
		t.Errorf("the active grant's own objects stay the newest tree's: %+v", g2.Spec.Objects)
	}
	ops := w.kube.grantOps
	if err := w.sync(); err != nil || w.kube.grantOps != ops {
		t.Errorf("an unchanged feed wrote: %v", err)
	}

	// Hub path down: the carried tree's own clearance runs out first (ch1 was cleared 10 minutes before ch2), and the
	// agent drops it on its own clock while the active grant stays valid.
	w.feeds.down = true
	w.clock.add(6 * time.Minute) // ch1 expires at t0+5m; ch2 at t0+15m
	if err := w.sync(); err == nil {
		t.Fatal("still unreachable")
	}
	if g := w.grant("app-a", ch2); !g.Active() || len(g.Spec.Carried) != 0 || g.Valid == nil || !*g.Valid {
		t.Errorf("the expired tree is dropped, the active grant stays: %+v", g)
	}
	w.clock.add(10 * time.Minute) // ch2 expires too: nothing is active (Deny freezes the namespace until the path is back)
	if err := w.sync(); err == nil {
		t.Fatal("still unreachable")
	}
	if g := w.grant("app-a", ch2); g.Active() || g.Valid == nil || *g.Valid {
		t.Errorf("the hub path stayed down past the last token: %+v", g)
	}
	// The path returns with fresh tokens: the grant is valid and active again with no operator action.
	w.feeds.down = false
	w.feeds.claims = []token.Claims{
		claim(w.feeds, ch1, "app-a", w.clock.now().Add(-2*time.Minute), deploy("web", hex("a")), cmap("cfg", hex("b"))),
		claim(w.feeds, ch2, "app-a", w.clock.now(), deploy("web", hex("c")), cmap("cfg", hex("b"))),
	}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if g := w.grant("app-a", ch2); !g.Active() || g.Valid == nil || !*g.Valid || len(g.Spec.Carried) != 1 {
		t.Errorf("recovery: %+v", g)
	}

	// A revoked or superseded change leaves the feed: its hashes are carried no longer. And a change cleared and never
	// merged does not matter to the running tree: dropping ch2 makes ch1 the active grant, carrying nothing.
	w.feeds.claims = w.feeds.claims[:1]
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if g := w.grant("app-a", ch1); !g.Active() || len(g.Spec.Carried) != 0 {
		t.Errorf("after ch2 left the feed: %+v", g)
	}
	// A tree that is revoked while a newer one is active is dropped from the carried list at the next feed.
	w.feeds.claims = []token.Claims{
		claim(w.feeds, ch1, "app-a", w.clock.now().Add(-2*time.Minute), deploy("web", hex("a")), cmap("cfg", hex("b"))),
		claim(w.feeds, ch4, "app-a", w.clock.now(), deploy("web", hex("e")), cmap("cfg", hex("b"))),
	}
	w.feeds.publish()
	if err := w.sync(); err != nil || len(w.grant("app-a", ch4).Spec.Carried) != 1 {
		t.Fatalf("carried again: %v %+v", err, w.grant("app-a", ch4).Spec.Carried)
	}
	w.feeds.claims = w.feeds.claims[1:]
	w.feeds.publish()
	if err := w.sync(); err != nil || len(w.grant("app-a", ch4).Spec.Carried) != 0 {
		t.Errorf("revoked: %v %+v", err, w.grant("app-a", ch4).Spec.Carried)
	}
}

// Only a namespace's own trees are carried, and no more than MaxCarried.
func TestCarriedIsPerNamespaceAndBounded(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	var cs []token.Claims
	for i := 0; i < agent.MaxCarried+4; i++ {
		cs = append(cs, claim(w.feeds, fmt.Sprintf("ch-%016d", i), "app-a", t0.Add(-time.Minute+time.Duration(i)*time.Second),
			deploy("web", hex("a")[:60]+fmt.Sprintf("%04d", i))))
	}
	cs = append(cs, claim(w.feeds, ch3, "elsewhere", t0.Add(-time.Second), deploy("web", hex("d"))))
	w.feeds.claims = cs
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if g := w.grant("app-a", fmt.Sprintf("ch-%016d", agent.MaxCarried+3)); len(g.Spec.Carried) > agent.MaxCarried {
		t.Errorf("carried %d", len(g.Spec.Carried))
	}
	if g := w.grant("elsewhere", ch3); len(g.Spec.Carried) != 0 {
		t.Errorf("another namespace's trees are not carried: %+v", g.Spec.Carried)
	}
}

// crowd is, for each of two Applications that share app-a, the version that runs (decided first) and ten newer changes, which is under
// the core's limit of open questions of one application (gate.MaxOpenUses) and together more than one grant carries.
func crowd(w *world) (claims []token.Claims, runs []token.Claims) {
	for i := range 22 {
		app := []string{"web", "api"}[i%2]
		c := claim(w.feeds, fmt.Sprintf("ch-%016x", 0x100+i), "app-a", t0.Add(time.Duration(i-60)*time.Second), deploy(app, fmt.Sprintf("%064x", 0x100+i)))
		c.Target.App, c.Subjects.TreeRoot = app, "sha256:"+fmt.Sprintf("%064x", 0x200+i)
		if i < 2 {
			runs = append(runs, c)
		}
		claims = append(claims, c)
	}
	return claims, runs
}

func carriedIDs(g agent.Grant) []string {
	var out []string
	for _, c := range g.Spec.Carried {
		out = append(out, c.Change)
	}
	return out
}

// liveAs is the Deployment of c, live and rendered in c's tree.
func liveAs(c token.Claims) agent.ObjectDetail {
	return treeObj("apps/v1", "Deployment", c.Objects[0].Name, strings.TrimPrefix(c.Subjects.TreeRoot, "sha256:"))
}

// The versions that run are carried before newer changes, for each Application of the namespace, and the limit holds. Nothing else
// about the order changes: the rest are the newest.
func TestTheVersionsThatRunAreCarriedFirst(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	claims, runs := crowd(w)
	w.kube.objs["app-a"] = []agent.ObjectDetail{liveAs(runs[0]), liveAs(runs[1])}
	w.passes(claims...)
	want := []string{runs[1].Subject, runs[0].Subject}
	for i := 20; len(want) < agent.MaxCarried; i-- { // 21 is the active one
		want = append(want, claims[i].Subject)
	}
	g := w.active("app-a")
	if got := carriedIDs(g); g.Name != claims[21].Subject || !slices.Equal(got, want) {
		t.Fatalf("%s carries %v, want %v", g.Name, got, want)
	}
	// A version that lost its clearance is not carried, although its objects are live.
	w.passes(claims[1:]...)
	if got := carriedIDs(w.active("app-a")); slices.Contains(got, runs[0].Subject) || got[0] != runs[1].Subject || len(got) != agent.MaxCarried {
		t.Errorf("after one of the running versions was revoked: %v", got)
	}
}

// What a controller made can have a copy of an earlier version's stamp, and is no sign that the version runs.
func TestATreeOfAnOwnedObjectIsNotCarriedFirst(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	claims, runs := crowd(w)
	o := liveAs(runs[0])
	o.Owned = true
	w.kube.objs["app-a"] = []agent.ObjectDetail{o}
	w.passes(claims...)
	if got := carriedIDs(w.active("app-a")); slices.Contains(got, runs[0].Subject) || got[0] != claims[20].Subject {
		t.Errorf("carried: %v", got)
	}
}

// The live objects are read only when the limit leaves something out. A kind that cannot be listed then takes nothing from what the
// other kinds say, and the pass reports it after it wrote the grants.
func TestTheLiveObjectsAreReadOnlyOverTheLimit(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	claims, runs := crowd(w)
	w.kube.objs["app-a"] = []agent.ObjectDetail{liveAs(runs[0])}
	w.kube.failKind = "configmaps"
	w.passes(append(slices.Clone(runs[:1]), claims[22-agent.MaxCarried:]...)...) // 16 beside the active one: no error
	if got := carriedIDs(w.active("app-a")); len(got) != agent.MaxCarried || got[len(got)-1] != runs[0].Subject {
		t.Errorf("at the limit: %v", got)
	}
	w.feeds.claims = claims
	w.feeds.publish()
	if err := w.sync(); err == nil || !strings.Contains(err.Error(), "configmaps in app-a") {
		t.Errorf("the pass does not say what it could not list: %v", err)
	}
	if got := carriedIDs(w.active("app-a")); len(got) != agent.MaxCarried || got[0] != runs[0].Subject {
		t.Errorf("over the limit: %v", got)
	}
}

// newer is a change of web in app-a after all of the crowd.
func newer(w *world) token.Claims {
	c := claim(w.feeds, "ch-00000000000000ff", "app-a", t0.Add(-time.Second), deploy("web", hex("e")))
	c.Subjects.TreeRoot = hex("f")
	return c
}

// A running version whose only stamp is on a kind that cannot be listed, or in a namespace of which the agent cannot read the label,
// stays carried: what the active grant listed before comes first. A version that lost its clearance does not stay.
func TestAFailedReadLeavesTheRunningVersionCarried(t *testing.T) {
	for name, c := range map[string]struct {
		fail func(k *fakeKube)
		says string
	}{
		"its kind":                 {func(k *fakeKube) { k.failKind = "deployments" }, "deployments in app-a"},
		"the protected namespaces": {func(k *fakeKube) { k.failProtected = errors.New("the API server is away") }, "listing the protected namespaces"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", nil)
			claims, runs := crowd(w)
			w.kube.objs["app-a"] = []agent.ObjectDetail{liveAs(runs[0])}
			w.passes(claims...)
			if got := carriedIDs(w.active("app-a")); got[0] != runs[0].Subject {
				t.Fatalf("setup: %v", got)
			}
			c.fail(w.kube)
			failing := func(claims ...token.Claims) []string {
				t.Helper()
				w.feeds.claims = claims
				w.feeds.publish()
				if err := w.sync(); err == nil || !strings.Contains(err.Error(), c.says) {
					t.Errorf("the pass does not say what it could not read: %v", err)
				}
				g := w.active("app-a")
				if g.Name != newer(w).Subject || len(g.Spec.Carried) != agent.MaxCarried {
					t.Fatalf("%s is active with %d carried trees", g.Name, len(g.Spec.Carried))
				}
				return carriedIDs(g)
			}
			// The change that was active can be the one that runs too: it comes first, and the order of the rest stays.
			if got := failing(append(slices.Clone(claims), newer(w))...); got[0] != claims[21].Subject || got[1] != runs[0].Subject {
				t.Errorf("carried after a failed read: %v", got)
			}
			if got := failing(append(slices.Clone(claims[1:]), newer(w))...); slices.Contains(got, runs[0].Subject) {
				t.Errorf("a version without a clearance is carried: %v", got)
			}
			w.kube.failKind, w.kube.failProtected = "", nil
			w.passes(append(slices.Clone(claims), newer(w))...)
			if got := carriedIDs(w.active("app-a")); got[0] != runs[0].Subject || got[1] != claims[21].Subject {
				t.Errorf("after the read works again: %v", got)
			}
		})
	}
}

// No policy reads the grant of a namespace that is not protected, and the agent may have no right to list objects there: the order is
// the newest first, without a read.
func TestANamespaceThatIsNotProtectedIsNotRead(t *testing.T) {
	w := newWorld(t)
	claims, runs := crowd(w)
	w.kube.objs["app-a"] = []agent.ObjectDetail{liveAs(runs[0])}
	w.kube.failList = true
	w.passes(claims...) // no error
	got := carriedIDs(w.active("app-a"))
	if len(got) != agent.MaxCarried || got[0] != claims[20].Subject || slices.Contains(got, runs[0].Subject) {
		t.Errorf("carried: %v", got)
	}
}

// The protected namespaces are listed once in a pass, for all the namespaces over the limit, and not below it.
func TestTheProtectedNamespacesAreListedOnceAndOnlyOverTheLimit(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.kube.protect("app-b", nil)
	claims, _ := crowd(w)
	for i := range claims {
		o := claims[i].Objects[0]
		o.Namespace = "app-b"
		claims[i].Objects = append(claims[i].Objects, o)
	}
	lists := func(claims ...token.Claims) int {
		before := w.kube.nsLists
		w.passes(claims...)
		return w.kube.nsLists - before
	}
	if at, over := lists(claims[21-agent.MaxCarried:]...), lists(claims...); over != at+1 {
		t.Errorf("%d lists at the limit and %d over it, want one more", at, over)
	}
}

// writes is the grant and state writes the agent made since the last reset.
func (w *world) resetVerbs() { w.kube.verbs = map[string]int{} }

func (w *world) wantVerbs(what string, want map[string]int) {
	w.t.Helper()
	for _, v := range []string{"create", "update", "delete", "valid", "put"} {
		if w.kube.verbs[v] != want[v] {
			w.t.Errorf("%s: %s calls = %d, want %d (all: %v)", what, v, w.kube.verbs[v], want[v], w.kube.verbs)
		}
	}
}

// A feed that has not changed makes no write at all: no create (the API server refuses one for a grant that exists
// and the audit log records the refusal), no update, no status write, no state write.
func TestUnchangedFeedWritesNothing(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
	w.feeds.publish()
	w.resetVerbs()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantVerbs("a new token", map[string]int{"create": 1, "update": 1, "valid": 1, "put": 1}) // create, valid, then activate
	for i := 0; i < 2; i++ {
		w.resetVerbs()
		w.clock.add(30 * time.Second)
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
		w.wantVerbs(fmt.Sprintf("steady state sync %d", i+1), map[string]int{})
	}
}

func TestChangedAndRemovedTokensWriteOnce(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	// The same change, other claims (the object's hash): one update, no create.
	w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("d")))}
	w.feeds.publish()
	w.resetVerbs()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantVerbs("changed claims", map[string]int{"update": 1, "put": 1})
	// A second change in the namespace: one create (the new one), the active one updated to carry it, the flip.
	w.feeds.claims = append(w.feeds.claims, claim(w.feeds, ch4, "app-b", t0, deploy("api", hex("e"))))
	w.feeds.publish()
	w.kube.protect("app-b", nil)
	w.resetVerbs()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantVerbs("a new token", map[string]int{"create": 1, "update": 1, "valid": 1, "put": 1})
	// Removed from the feed: one delete.
	w.feeds.claims = w.feeds.claims[:1]
	w.feeds.publish()
	w.resetVerbs()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantVerbs("a removed token", map[string]int{"delete": 1, "put": 1})
}
