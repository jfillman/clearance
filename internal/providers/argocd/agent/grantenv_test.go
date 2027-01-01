package agent_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

// in is c for app in env.
func in(c token.Claims, app, env string) token.Claims {
	c.Target.App, c.Target.Env = app, env
	return c
}

// byPolicy is c as the core clears it at tier 0, with op for each object.
func byPolicy(c token.Claims, op string) token.Claims {
	c.Tier, c.Clearance.ClearedBy = 0, "policy"
	for i := range c.Objects {
		c.Objects[i].Op = op
	}
	return c
}

func (w *world) noGrant(ns, name string) {
	w.t.Helper()
	if g, ok := w.kube.grants[ns+"/"+name]; ok {
		w.t.Errorf("grant %s/%s: %v %v", ns, name, g.Labels, g.Spec.Objects)
	}
}

// notFitting are the records about clearances that fit no protected namespace.
func (w *world) notFitting() []client.RecordRequest {
	var out []client.RecordRequest
	for _, r := range w.core.of("deploy.exception") {
		if *r.Record.Result == agent.ResultNotFitting {
			out = append(out, r)
		}
	}
	return out
}

func TestAClearanceForAnotherEnvironmentGivesNoGrantInAProtectedNamespace(t *testing.T) {
	for _, label := range []string{"prod", "staging"} { // the agent's own environment is prod
		t.Run(label, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: label})
			w.core.grantAnswer = client.GrantReportResult{Pending: []string{ch1}}
			w.passes(in(claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a"))), "web", "dev"))
			w.noGrant("app-a", ch1)
			if got := w.core.lastGranted(); len(got) != 0 {
				t.Errorf("granted: %v", got)
			}
			if got := w.a.GrantDelay(); got != 30*time.Second {
				t.Errorf("the next pass after %v: there is no grant to wait for", got)
			}
			recs := w.notFitting()
			if len(recs) != 1 {
				t.Fatalf("%d records, want 1", len(recs))
			}
			r := recs[0].Record
			if r.Change["id"] != ch1 || *r.App != "web" || r.Destination["environment"] != "dev" || r.Exception["kind"] != "attempted-refused" {
				t.Errorf("the record: change %v, app %v, destination %v, exception %v", r.Change, *r.App, r.Destination, r.Exception)
			}
			if d := fmt.Sprint(r.Exception["detail"]); !strings.Contains(d, `"dev"`) || !strings.Contains(d, `"`+label+`"`) || !strings.Contains(d, "app-a") {
				t.Errorf("the detail does not say why: %s", d)
			}
		})
	}
}

// The newest change for another environment is not the active grant, and an older one is not carried.
func TestTheActiveGrantIsOfAClearanceThatFitsAndCarriesNoOther(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w.passes(in(claim(w.feeds, ch1, "app-a", t0.Add(-3*time.Minute), deploy("web", hex("a"))), "web", "dev"),
		claim(w.feeds, ch2, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("b"))),
		in(claim(w.feeds, ch3, "app-a", t0.Add(-time.Minute), deploy("web", hex("c"))), "web", "dev"))
	g := w.active("app-a")
	if g.Name != ch2 || len(g.Spec.Objects) != 1 || len(g.Spec.Carried) != 0 {
		t.Errorf("the active grant is %s with %v, carrying %v", g.Name, g.Spec.Objects, g.Spec.Carried)
	}
	w.noGrant("app-a", ch1)
	w.noGrant("app-a", ch3)
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch2}) {
		t.Errorf("granted: %v", got)
	}
}

// A grant that was written before the namespace was protected, or by an older agent, goes, and the one that fits takes its place.
func TestAGrantThatDoesNotFitIsRemovedFromAProtectedNamespace(t *testing.T) {
	w := newWorld(t)
	claims := []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))),
		in(claim(w.feeds, ch2, "app-a", t0.Add(-time.Minute), deploy("web", hex("b"))), "web", "dev")}
	w.passes(claims...)
	if g := w.active("app-a"); g.Name != ch2 || len(g.Spec.Carried) != 1 {
		t.Fatalf("before the label: %s carrying %v", g.Name, g.Spec.Carried)
	}
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w.passes(claims...)
	if g := w.active("app-a"); g.Name != ch1 || len(g.Spec.Carried) != 0 {
		t.Errorf("the active grant is %s carrying %v", g.Name, g.Spec.Carried)
	}
	w.noGrant("app-a", ch2)
}

func TestANamespaceOfAnotherEnvironmentsChangeIsInNoGrant(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w.kube.protect("app-b", map[string]string{agent.LabelEnvironment: "prod"})
	w.passes(claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))),
		in(withNS(withNS(claim(w.feeds, ch2, "", t0.Add(-time.Minute)), "app-a", hex("1")), "app-b", hex("2")), "platform", "dev"))
	wantEntries(t, w.active("app-a"), map[string]string{})
	w.noGrant("app-b", ch2)
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1}) {
		t.Errorf("granted: %v", got)
	}
}

// At tier 0 the core's stored answer decides, whatever the change does to its objects and whatever its kind is: a change that a pipeline
// registered again without its objects can be tier 0 in a protected environment and say "added". Above tier 0 nobody is asked.
func TestAClearanceForAnUnprotectedEnvironmentGivesNoGrantInAProtectedNamespace(t *testing.T) {
	for _, tier := range []int{0, 2} {
		for _, kind := range []string{"manifest-tree", "com.example.app"} {
			for _, op := range []string{"added", "removed", "changed", "unchanged"} {
				for _, protects := range []bool{true, false} {
					t.Run(fmt.Sprintf("tier %d, %s, %s, protected %t", tier, kind, op, protects), func(t *testing.T) {
						w := newWorld(t)
						w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
						w.feeds.unprotected = map[string]bool{ch1: !protects}
						c := byPolicy(claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a"))), op)
						c.Tier, c.Subjects.Kind = tier, kind
						w.passes(c)
						want, reads := protects || tier > 0, 1
						if tier > 0 {
							reads = 0
						}
						if ok := w.hasGrant("app-a", ch1); ok != want {
							t.Errorf("a grant: %t, want %t", ok, want)
						}
						if n := len(w.notFitting()); (n == 0) != want {
							t.Errorf("%d records", n)
						}
						if n := w.feeds.reads[ch1]; n != reads {
							t.Errorf("%d reads, want %d", n, reads)
						}
					})
				}
			}
		}
	}
}

// Without an environment label the agent compares no environment, not even with its own: only a clearance that was given because the
// environment is not protected gives no grant.
func TestANamespaceWithoutAnEnvironmentLabelTakesEveryCheckedClearance(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	checked := in(byPolicy(claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))), "added"), "web", "staging")
	checked.Tier, checked.Clearance.ClearedBy = 2, "people"
	unchecked := in(byPolicy(claim(w.feeds, ch2, "app-a", t0.Add(-time.Minute), deploy("web", hex("b"))), "added"), "web", "dev")
	w.feeds.unprotected = map[string]bool{ch2: true}
	w.passes(checked, unchecked)
	if g := w.active("app-a"); g.Name != ch1 || len(g.Spec.Carried) != 0 {
		t.Errorf("the active grant is %s carrying %v", g.Name, g.Spec.Carried)
	}
	w.noGrant("app-a", ch2)
	if recs := w.notFitting(); len(recs) != 1 || recs[0].Record.Change["id"] != ch2 {
		t.Errorf("records: %+v", recs)
	}
}

func TestAProtectedNamespaceWithoutAnEnvironmentLabelIsWarnedAboutOnce(t *testing.T) {
	w := newWorld(t)
	var logs bytes.Buffer
	agent.SetLog(w.a, slog.New(slog.NewTextHandler(&logs, nil)))
	warned := func() int { return strings.Count(logs.String(), "has no environment label") }
	w.kube.protect("app-a", nil)
	w.kube.protect("app-b", map[string]string{agent.LabelEnvironment: "prod"})
	w.passes()
	w.passes()
	if n := warned(); n != 1 || !strings.Contains(logs.String(), "namespace=app-a") {
		t.Fatalf("%d warnings, want 1 about app-a:\n%s", n, logs.String())
	}
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w.passes()
	if n := warned(); n != 1 {
		t.Errorf("%d warnings with the label there", n)
	}
	w.kube.protect("app-a", nil)
	w.passes()
	w.passes()
	if n := warned(); n != 2 {
		t.Errorf("%d warnings after the label went, want 2", n)
	}
}

// Only the protected namespaces that the change does not fit go without: its other objects keep their grants.
func TestAChangeKeepsItsGrantsInTheNamespacesThatItFits(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-prod", map[string]string{agent.LabelEnvironment: "prod"})
	w.kube.protect("app-stage", map[string]string{agent.LabelEnvironment: "staging"})
	c := claim(w.feeds, ch1, "app-stage", t0.Add(-time.Minute), deploy("web", hex("a")))
	for _, ns := range []string{"app-prod", "app-open"} {
		o := deploy("web", hex("a"))
		o.Namespace = ns
		c.Objects = append(c.Objects, o)
	}
	w.passes(in(c, "web", "staging"))
	w.noGrant("app-prod", ch1)
	if !w.grant("app-stage", ch1).Active() || !w.grant("app-open", ch1).Active() {
		t.Error("the grants of the other two namespaces are not active")
	}
	recs := w.notFitting()
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1", len(recs))
	}
	if objs := recs[0].Record.Exception["objects"].([]map[string]any); len(objs) != 1 || objs[0]["namespace"] != "app-prod" {
		t.Errorf("the record's objects: %v", objs)
	}
}

// Several environments on one cluster, several apps in one namespace, and a label that is not in lower case.
func TestClearancesThatFitTheirNamespacesAreGranted(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-prod", map[string]string{agent.LabelEnvironment: "Prod"})
	w.kube.protect("app-stage", map[string]string{agent.LabelEnvironment: "staging"})
	w.kube.protect("app-none", nil)
	w.passes(claim(w.feeds, ch1, "app-prod", t0.Add(-4*time.Minute), deploy("web", hex("a"))),
		in(claim(w.feeds, ch2, "app-prod", t0.Add(-3*time.Minute), deploy("api", hex("b"))), "api", "prod"),
		in(claim(w.feeds, ch3, "app-stage", t0.Add(-2*time.Minute), deploy("web", hex("c"))), "web", "staging"),
		claim(w.feeds, ch4, "app-none", t0.Add(-time.Minute), deploy("web", hex("d"))))
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1, ch2, ch3, ch4}) {
		t.Errorf("granted: %v", got)
	}
	if n := len(w.notFitting()); n != 0 {
		t.Errorf("%d records", n)
	}
}

// The record is posted once for as long as the clearance does not fit, over a restart too. One that could not be posted is posted later.
func TestAClearanceThatDoesNotFitIsReportedOnce(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	c := in(claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a"))), "web", "dev")
	w.feeds.claims = []token.Claims{c}
	w.feeds.publish()
	w.core.refuseRecord = func(*client.RecordRequest) error { return errors.New("not now") }
	if err := w.sync(); err == nil || len(w.notFitting()) != 0 {
		t.Fatalf("error %v, %d records", err, len(w.notFitting()))
	}
	w.noGrant("app-a", ch1)
	w.core.refuseRecord = nil
	w.passes(c)
	w.a = w.agent()
	w.passes(c)
	if n := len(w.notFitting()); n != 1 {
		t.Fatalf("%d records, want 1", n)
	}
	w.passes()
	w.passes(c)
	if n := len(w.notFitting()); n != 2 {
		t.Errorf("%d records after it came back, want 2", n)
	}
}

// A merged grant takes nothing from another environment's change either: not the Namespace, which any change can render.
func TestAMergedGrantTakesNoNamespaceFromAnotherEnvironmentsChange(t *testing.T) {
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.addApp("web-prod", "app-a", protect())
	w.mustReconcile()
	feedObjs(w, "web", "app-a", ch1, t0, deploy("web", hex("a")))
	w.publishSync()
	if !w.labelled("app-a") {
		t.Fatal("setup: the namespace is not labelled")
	}
	owner := in(withNS(claim(w.feeds, ch2, "", t0), "app-a", hex("1")), "platform", "dev")
	owner.Expires = t0.Add(time.Hour).Unix()
	w.feeds.claims = append(w.feeds.claims, owner)
	w.publishSync()
	g, ok := w.merged("app-a")
	if !ok || !g.Active() || objKeys(g) != "apps/Deployment/web=a" {
		t.Fatalf("the merged grant: %t %s", ok, objKeys(g))
	}
	wantEntries(t, g, map[string]string{})
}

// A version that runs on a clearance that does not fit takes none of the places that the running versions have first, and neither does a
// newer one. The places go to clearances that fit: what runs, then the newest.
func TestARunningVersionThatDoesNotFitTakesNoPlaceInTheActiveGrant(t *testing.T) {
	for name, unfit := range map[string]func(token.Claims) token.Claims{
		"another environment":        func(c token.Claims) token.Claims { c.Target.Env = "dev"; return c },
		"an unprotected environment": func(c token.Claims) token.Claims { return byPolicy(c, "added") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
			claims, runs := crowd(w)
			w.kube.objs["app-a"] = []agent.ObjectDetail{liveAs(runs[0]), liveAs(runs[1])}
			claims[0], claims[20] = unfit(claims[0]), unfit(claims[20])
			w.feeds.unprotected = map[string]bool{claims[0].Subject: true, claims[20].Subject: true}
			want := []string{runs[1].Subject}
			for i := 19; len(want) < agent.MaxCarried; i-- { // 21 is the active one
				want = append(want, claims[i].Subject)
			}
			w.passes(claims...)
			if g := w.active("app-a"); g.Name != claims[21].Subject || !slices.Equal(carriedIDs(g), want) {
				t.Errorf("%s carries %v, want %v", g.Name, carriedIDs(g), want)
			}
			w.noGrant("app-a", claims[0].Subject)
			w.noGrant("app-a", claims[20].Subject)
			if got := w.core.lastGranted(); slices.Contains(got, claims[0].Subject) || slices.Contains(got, claims[20].Subject) {
				t.Errorf("granted: %v", got)
			}
			if n := len(w.notFitting()); n != 2 {
				t.Errorf("%d records, want 2", n)
			}
		})
	}
}

// Only the clearances that fit count for the limit: the live objects are not read for the others.
func TestTheLiveObjectsAreNotReadForClearancesThatDoNotFit(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	claims, _ := crowd(w)
	first := len(claims) - 1 - agent.MaxCarried // from here on: the active one and as many as it can carry
	for i := range first {
		claims[i].Target.Env = "dev"
	}
	w.kube.failList = true
	w.passes(claims...) // no error
	if got := carriedIDs(w.active("app-a")); len(got) != agent.MaxCarried || got[0] != claims[20].Subject || got[len(got)-1] != claims[first].Subject {
		t.Errorf("carried: %v", got)
	}
}

// The core asks what runs, and gets the answer for a version that fits no grant too. The answer gives it no grant.
func TestAReplacedVersionThatDoesNotFitIsInUseAndHasNoGrant(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	c := in(claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a"))), "web", "dev")
	c.Subjects.TreeRoot = "sha256:" + oldTree
	w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", oldTree)}
	w.passes(c)
	w.ask(ch1)
	w.passes(c)
	w.wantAnswers(map[string]bool{ch1: true})
	w.noGrant("app-a", ch1)
	w.passes(c)
	w.noGrant("app-a", ch1)
}

// The same in a merged grant.
func TestAMergedGrantCarriesNoRunningVersionThatDoesNotFit(t *testing.T) {
	w := newOptWorld(t)
	opt2(w)
	claims, runs := crowd(w.world)
	w.kube.objs["app-a"] = []agent.ObjectDetail{liveAs(runs[0]), liveAs(runs[1])}
	claims[0] = byPolicy(claims[0], "added")
	w.feeds.unprotected = map[string]bool{claims[0].Subject: true}
	w.feeds.claims = claims
	w.publishSync() // labels the namespace
	w.publishSync()
	g, ok := w.merged("app-a")
	if got := carriedIDs(g); !ok || len(got) != agent.MaxCarried || got[0] != runs[1].Subject || got[1] != claims[19].Subject || slices.Contains(got, runs[0].Subject) {
		t.Errorf("carried: %v", got)
	}
}
