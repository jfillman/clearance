package agent_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

// withNS is c with the Namespace ns, which the change renders at hash.
func withNS(c token.Claims, ns, hash string) token.Claims {
	c.Objects = append(c.Objects, token.Object{APIVersion: "v1", Kind: "Namespace", Name: ns, Rendered: hash, Changed: true, Op: "changed"})
	return c
}

// nsEntries are the hashes a grant lists its Namespace at: "own" for its objects, the change for a carried tree.
func nsEntries(g agent.Grant) map[string]string {
	out := map[string]string{}
	key := "/Namespace/" + g.Namespace
	if o, ok := g.Spec.Objects[key]; ok {
		out["own"] = o.Rendered[:1]
	}
	for _, c := range g.Spec.Carried {
		if o, ok := c.Objects[key]; ok {
			out[c.Change] = o.Rendered[:1]
		}
	}
	return out
}

func (w *world) active(ns string) agent.Grant {
	w.t.Helper()
	var out []agent.Grant
	for _, g := range w.kube.grants {
		if g.Namespace == ns && g.Active() {
			out = append(out, g)
		}
	}
	if len(out) != 1 {
		w.t.Fatalf("%d active grants in %s, want 1", len(out), ns)
	}
	return out[0]
}

func (w *world) passes(claims ...token.Claims) {
	w.t.Helper()
	w.feeds.claims = claims
	w.feeds.publish()
	if err := w.sync(); err != nil {
		w.t.Fatal(err)
	}
}

func wantEntries(t *testing.T, g agent.Grant, want map[string]string) {
	t.Helper()
	if got := nsEntries(g); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("grant %s lists its Namespace as %v, want %v", g.Name, got, want)
	}
}

func TestANamespaceBesideOtherObjectsIsInTheChangesOwnGrant(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.passes(withNS(claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))), "app-a", hex("1")),
		withNS(claim(w.feeds, ch2, "app-a", t0.Add(-time.Minute), deploy("web", hex("b"))), "app-a", hex("2")))
	g := w.active("app-a")
	if g.Name != ch2 {
		t.Fatalf("the active grant is %s", g.Name)
	}
	wantEntries(t, g, map[string]string{"own": "2", ch1: "1"})
	if len(g.Spec.Carried) != 1 || len(g.Spec.Carried[0].Objects) != 2 {
		t.Errorf("the older change stays one carried tree: %v", g.Spec.Carried)
	}
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1, ch2}) {
		t.Errorf("granted: %v", got)
	}
}

// One app owns the Namespace, another runs in it: the owner's change, older or newer, is carried and never takes the active grant.
func TestANamespaceAloneIsCarriedByAnotherChangesGrant(t *testing.T) {
	for _, at := range []time.Duration{-3 * time.Minute, -time.Minute} {
		w := newWorld(t)
		w.kube.protect("app-a", nil)
		w.passes(claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))),
			withNS(claim(w.feeds, ch2, "", t0.Add(at)), "app-a", hex("1")))
		g := w.active("app-a")
		if g.Name != ch1 {
			t.Fatalf("the active grant is %s: the owner's change took it over", g.Name)
		}
		wantEntries(t, g, map[string]string{ch2: "1"})
		if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1, ch2}) {
			t.Errorf("granted: %v", got)
		}
	}
}

func TestANamespaceAloneGetsAGrantOfItsOwn(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.passes(withNS(claim(w.feeds, ch1, "", t0.Add(-2*time.Minute)), "app-a", hex("1")),
		withNS(claim(w.feeds, ch2, "", t0.Add(-time.Minute)), "app-a", hex("2")))
	g := w.active("app-a")
	if g.Name != ch2 || len(g.Spec.Objects) != 1 {
		t.Fatalf("the active grant: %s %v", g.Name, g.Spec.Objects)
	}
	wantEntries(t, g, map[string]string{"own": "2", ch1: "1"})
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1, ch2}) {
		t.Errorf("granted: %v", got)
	}
}

// Two changes render the Namespace at one hash: the one that expires last carries it, so that it stays listed as long as either is live.
func TestANamespaceHashIsCarriedByTheChangeThatExpiresLast(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	older := withNS(claim(w.feeds, ch2, "", t0.Add(-2*time.Minute)), "app-a", hex("1"))
	older.Expires = t0.Add(time.Hour).Unix()
	w.passes(claim(w.feeds, ch1, "app-a", t0.Add(-3*time.Minute), deploy("web", hex("a"))), older,
		withNS(claim(w.feeds, "ch-00000000000000ff", "", t0.Add(-time.Minute)), "app-a", hex("1")))
	wantEntries(t, w.active("app-a"), map[string]string{ch2: "1"})
}

// Without the protected label no policy asks for the Namespace: no grant is written for it, and the change does not wait for one.
func TestANamespaceThatIsNotProtectedNeedsNoGrant(t *testing.T) {
	for name, set := range map[string]func(w *world){"not protected": func(w *world) { w.kube.ns["app-a"] = map[string]string{} }, "missing": func(*world) {}} {
		w := newWorld(t)
		set(w)
		w.passes(withNS(claim(w.feeds, ch1, "", t0.Add(-time.Minute)), "app-a", hex("1")))
		if len(w.kube.grants) != 0 {
			t.Errorf("%s: grants %v", name, keysOf(w.kube.grants))
		}
		if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1}) {
			t.Errorf("%s: granted: %v", name, got)
		}
	}
}

// A change that expires leaves the feed, and its Namespace leaves the grant.
func TestAnExpiredChangeDoesNotListItsNamespace(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	runs := claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")))
	w.passes(runs, withNS(claim(w.feeds, ch2, "", t0.Add(-14*time.Minute)), "app-a", hex("1")))
	wantEntries(t, w.active("app-a"), map[string]string{ch2: "1"})
	w.clock.add(2 * time.Minute)
	w.passes(runs)
	wantEntries(t, w.active("app-a"), map[string]string{})
}

// Many changes of the Namespace alone take half of the carried trees at most, the newest ones, and the limit holds.
func TestTheCarriedNamespacesAreBounded(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	var claims []token.Claims
	for i := 0; i < 20; i++ {
		at := t0.Add(-time.Duration(20+i) * time.Second)
		claims = append(claims, claim(w.feeds, fmt.Sprintf("ch-%016x", 0x100+i), "app-a", at, deploy("web", fmt.Sprintf("%064x", 0x100+i))),
			withNS(claim(w.feeds, fmt.Sprintf("ch-%016x", 0x200+i), "", at), "app-a", fmt.Sprintf("%064x", 0x200+i)))
	}
	w.passes(claims...)
	g := w.active("app-a")
	if len(g.Spec.Carried) != agent.MaxCarried {
		t.Fatalf("%d carried trees, want %d", len(g.Spec.Carried), agent.MaxCarried)
	}
	if n := len(nsEntries(g)); n != agent.MaxCarried/2 {
		t.Errorf("%d carried Namespaces, want %d", n, agent.MaxCarried/2)
	}
	if g.Spec.Carried[0].Change != fmt.Sprintf("ch-%016x", 0x200) {
		t.Errorf("the newest one is not first: %s", g.Spec.Carried[0].Change)
	}
}

// One merged grant per namespace (the opt-in): it takes the objects of the Applications whose destination is the namespace, so an
// owner whose destination is elsewhere is carried, and so is the Namespace of an Application that is in it.
func TestTheMergedGrantCarriesTheNamespace(t *testing.T) {
	w := newOptWorld(t)
	opt2(w)
	feedObjs(w, "web", "app-a", ch1, t0, deploy("web", hex("a")))
	w.feeds.claims[0] = withNS(w.feeds.claims[0], "app-a", hex("1"))
	feedObjs(w, "api", "app-a", ch2, t0, deploy("api", hex("c")))
	owner := withNS(claim(w.feeds, ch3, "", t0), "app-a", hex("2"))
	owner.Target.App, owner.Expires = "platform", t0.Add(time.Hour).Unix()
	w.feeds.claims = append(w.feeds.claims, owner)
	w.publishSync()
	g, ok := w.merged("app-a")
	if !ok || !g.Active() {
		t.Fatal("no active merged grant")
	}
	wantEntries(t, g, map[string]string{ch1: "1", ch3: "2"})
	if got := objKeys(g); got != "apps/Deployment/api=c,apps/Deployment/web=a" {
		t.Errorf("objects %s", got)
	}
	// A change that leaves the feed leaves the grant on the next pass.
	w.feeds.claims = w.feeds.claims[:2]
	w.publishSync()
	g, _ = w.merged("app-a")
	wantEntries(t, g, map[string]string{ch1: "1"})
}

// While the CRD's schema cannot be read, the held merged grant only loses entries (reconcileFrozen): the Namespace stays in it while
// its change is live, and goes when the change leaves the feed.
func TestAHeldMergedGrantKeepsTheNamespaceWhileItsChangeIsLive(t *testing.T) {
	w := heldMerged(t)
	owner := withNS(claim(w.feeds, ch4, "", w.clock.now()), "app-a", hex("2"))
	owner.Target.App, owner.Expires = "platform", w.clock.now().Add(time.Hour).Unix()
	w.feeds.claims = append(w.feeds.claims, owner)
	w.publishSync()
	held, _ := w.merged("app-a")
	wantEntries(t, held, map[string]string{ch4: "2"})
	w.kube.schemaErr = &agent.StatusError{Code: 403, Body: "customresourcedefinitions is forbidden"}
	w.a = w.restart()
	w.publishSync()
	g, ok := w.merged("app-a")
	if !ok || !g.Active() || objKeys(g) != objKeys(held) {
		t.Fatalf("the held merged grant changed: %v %s", ok, objKeys(g))
	}
	wantEntries(t, g, map[string]string{ch4: "2"})
	w.dropClaims(ch4)
	w.publishSync()
	g, ok = w.merged("app-a")
	if !ok || !g.Active() || objKeys(g) != objKeys(held) {
		t.Fatalf("only the Namespace leaves: %v %s", ok, objKeys(g))
	}
	wantEntries(t, g, map[string]string{})
}
