package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

const testDomain = "clearance.example"

// group is one more API group's grants on the fake cluster (the mirror, or the legacy group being retired), with its
// CRD and the admission policies that read it.
type group struct {
	mu       sync.Mutex
	grants   map[string]agent.Grant
	crd      bool
	policies []string
	failList bool
	log      []string
	// onDelete runs after each grant delete (a test changes the cluster between the deletes)
	onDelete func()
}

func newGroup() *group { return &group{grants: map[string]agent.Grant{}, crd: true} }

func (g *group) ListGrants(context.Context) ([]agent.Grant, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failList {
		return nil, errors.New("the group's API is unreachable")
	}
	if !g.crd {
		return nil, &agent.StatusError{Code: 404, Body: "no such resource"}
	}
	var out []agent.Grant
	for _, x := range g.grants {
		out = append(out, cp(x))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace+out[i].Name < out[j].Namespace+out[j].Name })
	return out, nil
}
func (g *group) CreateGrant(_ context.Context, x agent.Grant) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.grants[x.Namespace+"/"+x.Name] = cp(x)
	g.log = append(g.log, "create "+x.Namespace+"/"+x.Name)
	return nil
}
func (g *group) UpdateGrant(_ context.Context, x, _ agent.Grant) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur, ok := g.grants[x.Namespace+"/"+x.Name]
	if !ok {
		return agent.ErrNotFound
	}
	n := cp(x)
	n.Valid, n.CheckedAt = cur.Valid, cur.CheckedAt
	g.grants[x.Namespace+"/"+x.Name] = n
	return nil
}
func (g *group) SetGrantValid(_ context.Context, ns, name string, v bool, _ string, at time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur, ok := g.grants[ns+"/"+name]
	if !ok {
		return agent.ErrNotFound
	}
	cur.Valid, cur.CheckedAt = &v, at.UTC().Format(time.RFC3339)
	g.grants[ns+"/"+name] = cur
	return nil
}
func (g *group) DeleteGrant(_ context.Context, ns, name string) error {
	g.mu.Lock()
	delete(g.grants, ns+"/"+name)
	g.log = append(g.log, "delete "+ns+"/"+name)
	f := g.onDelete
	g.mu.Unlock()
	if f != nil {
		f()
	}
	return nil
}
func (g *group) GrantCRDPresent(context.Context) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.crd, nil
}
func (g *group) DeleteGrantCRD(context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.crd = false
	g.grants = map[string]agent.Grant{}
	g.log = append(g.log, "delete crd")
	return nil
}
func (g *group) PoliciesReadingGrants(context.Context) ([]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.policies...), nil
}

func migration(t *testing.T, step string) product.Migration {
	t.Helper()
	m, err := product.NewMigration(testDomain, step)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// domainAgent is the world's agent with a migration set and its other groups.
func (w *world) domainAgent(m product.Migration, groups agent.GrantGroups) *agent.Agent {
	a, err := agent.New(agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test",
		Wait: agent.TestWaitPin, Product: m,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system"},
		w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		w.t.Fatal(err)
	}
	a.SetGrantGroups(groups)
	if err := a.Load(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	return a
}

// same reports whether two groups hold the same grants: spec, labels and status.valid.
func same(t *testing.T, a, b []agent.Grant) {
	t.Helper()
	type cmp struct {
		Spec   agent.GrantSpec
		Labels map[string]string
		Valid  *bool
	}
	m := func(gs []agent.Grant) map[string]cmp {
		out := map[string]cmp{}
		for _, g := range gs {
			out[g.Namespace+"/"+g.Name] = cmp{g.Spec, g.Labels, g.Valid}
		}
		return out
	}
	if x, y := m(a), m(b); !reflect.DeepEqual(x, y) {
		ja, _ := json.Marshal(x)
		jb, _ := json.Marshal(y)
		t.Fatalf("the groups differ:\n%s\n%s", ja, jb)
	}
}

// Step 1 and 2: every grant is written to both groups from the same pass over the verified feed, rotations, removals
// and expiry included; the mirror failing leaves the primary's grants written.
func TestDualGroupWritesEveryGrantToBoth(t *testing.T) {
	for _, step := range []string{"1", "2"} {
		t.Run("step"+step, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", nil)
			mirror := newGroup()
			w.a = w.domainAgent(migration(t, step), agent.GrantGroups{Mirror: mirror})
			w.feeds.claims = []token.Claims{
				claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))),
				claim(w.feeds, ch2, "app-a", t0.Add(-time.Minute), deploy("web", hex("c"))),
			}
			w.feeds.publish()
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			primary, _ := w.kube.ListGrants(bg)
			mine, _ := mirror.ListGrants(bg)
			if len(primary) != 2 {
				t.Fatalf("primary: %v", keysOf(w.kube.grants))
			}
			same(t, primary, mine)
			// A rotation and a removal reach both.
			w.clock.add(time.Minute)
			w.feeds.claims = []token.Claims{w.feeds.claims[1], claim(w.feeds, ch3, "app-a", w.clock.now(), deploy("web", hex("e")))}
			w.feeds.publish()
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			primary, _ = w.kube.ListGrants(bg)
			mine, _ = mirror.ListGrants(bg)
			same(t, primary, mine)
			if _, ok := mirror.grants["app-a/"+ch1]; ok {
				t.Fatal("a grant that left the feed stays in the mirror")
			}
			// The mirror unreachable: the primary is still written, and the pass says what failed.
			mirror.failList = true
			w.clock.add(time.Minute)
			w.feeds.claims = append(w.feeds.claims, claim(w.feeds, ch4, "app-a", w.clock.now(), deploy("web", hex("f"))))
			w.feeds.publish()
			if err := w.sync(); err == nil || !strings.Contains(err.Error(), "mirrored group") {
				t.Fatalf("a failing mirror is reported: %v", err)
			}
			if !w.grant("app-a", ch4).Active() {
				t.Fatal("the primary was not written while the mirror failed")
			}
			mirror.failList = false
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			primary, _ = w.kube.ListGrants(bg)
			mine, _ = mirror.ListGrants(bg)
			same(t, primary, mine)
			// Expiry runs on both: past every expiresAt both groups hold only invalid, inactive grants.
			w.feeds.down = true
			w.clock.add(time.Hour)
			_ = w.sync()
			mine, _ = mirror.ListGrants(bg)
			for _, g := range mine {
				if g.Active() || g.Valid == nil || *g.Valid {
					t.Fatalf("an expired grant in the mirror: %+v", g)
				}
			}
		})
	}
}

// With no migration (the default) no second group exists and nothing new runs.
func TestNoDomainIsTodaysBehaviour(t *testing.T) {
	w := newWorld(t)
	st, err := w.a.DomainPass(bg)
	if err != nil || !reflect.DeepEqual(st, agent.DomainStatus{}) || w.kube.verbs["put"] != 0 {
		t.Fatalf("a pass with no domain did something: %+v %v", st, err)
	}
}

func legacyOnlyObj(name string) agent.ObjectDetail {
	return agent.ObjectDetail{Object: agent.Object{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "app-a", Name: name,
		Annotations: map[string]string{agent.AnnRendered: hex("a")}}}
}

func newOnlyObj(name string) agent.ObjectDetail {
	return agent.ObjectDetail{Object: agent.Object{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "app-a", Name: name,
		Annotations: map[string]string{testDomain + "/rendered": hex("a")}}}
}

func bothObj(name string) agent.ObjectDetail {
	return agent.ObjectDetail{Object: agent.Object{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "app-a", Name: name,
		Annotations: map[string]string{agent.AnnRendered: hex("a"), testDomain + "/rendered": hex("a")}}}
}

func retiringWith(grants ...string) *group {
	g := newGroup()
	for _, n := range grants {
		g.grants["app-a/"+n] = agent.Grant{Namespace: "app-a", Name: n, Labels: map[string]string{agent.LabelManagedBy: agent.ManagedBy}}
	}
	return g
}

func status(t *testing.T, w *world) agent.DomainStatus {
	t.Helper()
	var st agent.DomainStatus
	if err := json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["product-domain.json"]), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// Step 3's guard (negative): while one object on the cluster is stamped only with the legacy prefix, no legacy grant
// and not the CRD is deleted, and the status says why and how many.
func TestRetireRefusesWhileALegacyOnlyObjectExists(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.kube.objs["app-a"] = []agent.ObjectDetail{newOnlyObj("web"), bothObj("api"), legacyOnlyObj("old")}
	legacy := retiringWith(ch1, ch2)
	w.a = w.domainAgent(migration(t, "3"), agent.GrantGroups{Retiring: legacy})
	st, err := w.a.DomainPass(bg)
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy.log) != 0 || !legacy.crd || len(legacy.grants) != 2 {
		t.Fatalf("the guard let a delete through: %v", legacy.log)
	}
	if st.LegacyOnlyObjects == nil || *st.LegacyOnlyObjects != 1 || st.LegacyOnlyExamples[0] != "app-a/Deployment/old" ||
		st.LegacyCRDPresent == nil || !*st.LegacyCRDPresent || !strings.HasPrefix(st.Retire, "waiting: 1 object") {
		t.Fatalf("status: %+v", st)
	}
	if got := status(t, w); got.Retire != st.Retire || *got.LegacyOnlyObjects != 1 || got.Domain != testDomain || got.Step != 3 {
		t.Fatalf("published status: %+v", got)
	}
	// An admission policy still reading the legacy CRD holds the removal too, even with no legacy-only object.
	w.kube.objs["app-a"] = []agent.ObjectDetail{newOnlyObj("web")}
	legacy.policies = []string{"clearance-protected-writes"}
	if st, err := w.a.DomainPass(bg); err != nil || len(legacy.log) != 0 || !strings.Contains(st.Retire, "clearance-protected-writes") {
		t.Fatalf("a policy on the legacy CRD: %+v %v %v", st, err, legacy.log)
	}
	// A count that cannot be made is never zero: nothing is deleted.
	legacy.policies = nil
	w.kube.failList = true
	if st, err := w.a.DomainPass(bg); err == nil || len(legacy.log) != 0 || st.LegacyOnlyObjects != nil {
		t.Fatalf("an unknown count: %+v %v %v", st, err, legacy.log)
	}
}

// Step 3 removes the legacy grants, then the CRD, re-checking before each delete: an object stamped only with the
// legacy prefix that appears between two deletes (a rollback of the plugin to step 1) stops the rest.
func TestRetireRechecksBeforeEachDelete(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.kube.objs["app-a"] = []agent.ObjectDetail{newOnlyObj("web")}
	legacy := retiringWith(ch1, ch2, ch3)
	legacy.onDelete = func() {
		w.kube.mu.Lock()
		w.kube.objs["app-a"] = append(w.kube.objs["app-a"], legacyOnlyObj("rolled-back"))
		w.kube.mu.Unlock()
		legacy.onDelete = nil
	}
	w.a = w.domainAgent(migration(t, "3"), agent.GrantGroups{Retiring: legacy})
	st, err := w.a.DomainPass(bg)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(legacy.log) != "[delete app-a/"+ch1+"]" || !legacy.crd || !strings.HasPrefix(st.Retire, "waiting: 1 object") {
		t.Fatalf("one delete, then the re-check holds the rest: %v %+v", legacy.log, st)
	}
	// The plugin moves forward again: the object is re-stamped, and the rest goes, grants before the CRD.
	w.kube.objs["app-a"] = []agent.ObjectDetail{newOnlyObj("web"), newOnlyObj("rolled-back")}
	st, err = w.a.DomainPass(bg)
	if err != nil {
		t.Fatal(err)
	}
	want := "[delete app-a/" + ch1 + " delete app-a/" + ch2 + " delete app-a/" + ch3 + " delete crd]"
	if fmt.Sprint(legacy.log) != want || legacy.crd || st.Retire != "removed" || *st.LegacyCRDPresent {
		t.Fatalf("removal: %v %+v", legacy.log, st)
	}
	if st, _ := w.a.DomainPass(bg); st.Retire != "done" || *st.LegacyOnlyObjects != 0 {
		t.Fatalf("after: %+v", st)
	}
}

// Rollbacks between steps, nothing restored by hand:
//   - 3 -> 2: the legacy CRD is reinstalled (empty); the agent at step 2 re-creates every legacy grant from the feed;
//   - 2 -> 1: the primary is the legacy group again, already written at step 2, and the new group is kept in step.
func TestRollbacksRecreateFromTheFeed(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")))}
	w.feeds.publish()
	// At step 3 the primary (w.kube) is the new group; the legacy one was retired.
	w.a = w.domainAgent(migration(t, "3"), agent.GrantGroups{Retiring: retiringWith()})
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	// 3 -> 2: the chart reinstalls the legacy CRD, empty; the agent mirrors into it.
	reinstalled := newGroup()
	w.a = w.domainAgent(migration(t, "2"), agent.GrantGroups{Mirror: reinstalled})
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	primary, _ := w.kube.ListGrants(bg)
	got, _ := reinstalled.ListGrants(bg)
	if len(got) != 1 || !got[0].Active() || got[0].Valid == nil || !*got[0].Valid {
		t.Fatalf("the legacy group after 3 -> 2: %+v", got)
	}
	same(t, primary, got)
	// 2 -> 1: the groups swap roles; both stay in step from the feed.
	newGrp := newGroup()
	for _, g := range primary {
		newGrp.grants[g.Namespace+"/"+g.Name] = g
	}
	w.kube.grants = map[string]agent.Grant{}
	for _, g := range got {
		w.kube.grants[g.Namespace+"/"+g.Name] = g
	}
	w.a = w.domainAgent(migration(t, "1"), agent.GrantGroups{Mirror: newGrp})
	w.clock.add(time.Minute)
	w.feeds.claims = append(w.feeds.claims, claim(w.feeds, ch2, "app-a", w.clock.now(), deploy("web", hex("b"))))
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	primary, _ = w.kube.ListGrants(bg)
	mine, _ := newGrp.ListGrants(bg)
	same(t, primary, mine)
	if !w.grant("app-a", ch2).Active() {
		t.Fatal("the newest grant is active after 2 -> 1")
	}
}

// The stamp is read under either prefix, the primary's first: an object stamped with the product domain only is not an
// unstamped object to the exception scan once a migration is set, and is one without.
func TestTheStampIsReadUnderEitherPrefix(t *testing.T) {
	for _, tc := range []struct {
		name    string
		m       product.Migration
		noStamp bool
	}{{"no migration", product.Migration{}, true}, {"step 2", migration(t, "2"), false}, {"step 1", migration(t, "1"), false}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
			d, h := stamped(t, "Deployment", "web", "app-a", "web", ch2, hex("c"))
			w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", h))}
			w.feeds.publish()
			w.a = w.domainAgent(tc.m, agent.GrantGroups{Mirror: newGroup()})
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			// Re-stamp under the product domain only, the last-applied configuration too.
			d.Annotations[testDomain+"/rendered"] = d.Annotations[agent.AnnRendered]
			delete(d.Annotations, agent.AnnRendered)
			d.LastApplied = strings.Replace(d.LastApplied, `"`+agent.AnnRendered+`"`, `"`+testDomain+`/rendered"`, 1)
			w.kube.objs["app-a"] = []agent.ObjectDetail{d}
			if err := w.a.ScanExceptions(bg); err != nil {
				t.Fatal(err)
			}
			var reasons []string
			for _, r := range w.core.of("deploy.exception") {
				reasons = append(reasons, *r.Record.Result)
			}
			if got := len(reasons) == 1 && reasons[0] == agent.ReasonNoStamp; got != tc.noStamp {
				t.Fatalf("findings %v (want no-stamp: %v)", reasons, tc.noStamp)
			}
			if !tc.noStamp && len(reasons) != 0 {
				t.Fatalf("a new-prefix stamp at the cleared hash is an exception: %v", reasons)
			}
		})
	}
}
