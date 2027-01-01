package agent_test

import (
	"bytes"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

const ch5 = "ch-00000000000000a5"

// without is claims less the changes ids.
func without(claims []token.Claims, ids ...string) []token.Claims {
	return slices.DeleteFunc(slices.Clone(claims), func(c token.Claims) bool { return slices.Contains(ids, c.Subject) })
}

func copies(grants map[string]agent.Grant) map[string]agent.Grant {
	out := map[string]agent.Grant{}
	for k, g := range grants {
		out[k] = cp(g)
	}
	return out
}

// less is a copy of g without the carried trees of the changes ids.
func less(g agent.Grant, ids ...string) agent.Grant {
	g = cp(g)
	g.Spec.Carried = slices.DeleteFunc(g.Spec.Carried, func(c agent.CarriedTree) bool { return slices.Contains(ids, c.Change) })
	return cp(g)
}

func sameGrants(t *testing.T, got, want map[string]agent.Grant) {
	t.Helper()
	if g, w := slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)); !slices.Equal(g, w) {
		t.Errorf("the grants are %v, want %v", g, w)
	}
	for k, w := range want {
		if g, ok := got[k]; ok && !reflect.DeepEqual(g, w) {
			t.Errorf("grant %s:\n%+v\nwant\n%+v", k, g, w)
		}
	}
}

// unlisted is a pass over claims that cannot list the protected namespaces. It returns no error, which the loop would log every time. Besides what is gone, the feed has what a pass with the list
// would act on: every token was issued again with a later expiry, and there is a new change.
func (w *world) unlisted(claims []token.Claims) {
	w.t.Helper()
	claims = slices.Clone(claims)
	for i := range claims {
		claims[i].Expires += 300
	}
	w.feeds.claims = append(claims, claim(w.feeds, ch5, "app-a", w.clock.now(), deploy("web", hex("e"))))
	w.feeds.publish()
	w.kube.failProtected = errors.New("the API server is away")
	if err := w.sync(); err != nil {
		w.t.Fatal(err)
	}
}

// stack is three older changes that the active grant of ch4 carries, newest first.
func stack(w *world) []token.Claims {
	w.kube.protect("app-a", nil)
	claims := []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-4*time.Minute), deploy("web", hex("a"))),
		claim(w.feeds, ch2, "app-a", t0.Add(-3*time.Minute), deploy("web", hex("b"))),
		claim(w.feeds, ch3, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("c"))),
		claim(w.feeds, ch4, "app-a", t0.Add(-time.Minute), deploy("web", hex("d")))}
	w.passes(claims...)
	if got := carriedIDs(w.active("app-a")); !slices.Equal(got, []string{ch3, ch2, ch1}) {
		w.t.Fatalf("setup: carried %v", got)
	}
	return claims
}

// Without the list of the protected namespaces a pass only takes away: a change that left the feed loses its grant and its entry, and
// nothing is renewed, added, moved or put in its place.
func TestWithoutTheProtectedNamespacesARevokedChangeStillLosesItsGrants(t *testing.T) {
	for name, tc := range map[string]struct {
		gone []string
	}{
		"nothing is gone":                   {},
		"a carried change":                  {[]string{ch2}},
		"the active grant's change":         {[]string{ch4}},
		"the active one and one it carries": {[]string{ch3, ch4}},
		"every change":                      {[]string{ch1, ch2, ch3, ch4}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			claims := stack(w)
			want := copies(w.kube.grants)
			for _, id := range tc.gone {
				delete(want, "app-a/"+id)
			}
			for k, g := range want {
				want[k] = less(g, tc.gone...)
			}
			w.unlisted(without(claims, tc.gone...))
			sameGrants(t, w.kube.grants, want)
			w.unlisted(without(claims, tc.gone...))
			sameGrants(t, w.kube.grants, want)
		})
	}
}

// A Namespace's entry goes with its change too: from another change's active grant, and as the only grant of a namespace.
func TestWithoutTheProtectedNamespacesARevokedChangeLosesItsNamespaceEntries(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.kube.protect("app-b", nil)
	claims := []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", hex("a"))),
		in(withNS(withNS(claim(w.feeds, ch2, "", t0.Add(-time.Minute)), "app-a", hex("1")), "app-b", hex("2")), "platform", "prod")}
	w.passes(claims...)
	wantEntries(t, w.active("app-a"), map[string]string{ch2: "1"})
	wantEntries(t, w.active("app-b"), map[string]string{"own": "2"})
	want := map[string]agent.Grant{"app-a/" + ch1: less(w.active("app-a"), ch2)}
	w.unlisted(without(claims, ch2))
	sameGrants(t, w.kube.grants, want)
}

// mergedOfThree is a merged grant of web (ch1, and the older ch3 carried) and api (ch2), with the Namespace of a third one (ch4).
func mergedOfThree(t *testing.T) *optWorld {
	w := newOptWorld(t)
	opt2(w)
	feedObjs(w, "web", "app-a", ch3, t0.Add(-time.Minute), deploy("web", hex("c")))
	feedObjs(w, "web", "app-a", ch1, t0, deploy("web", hex("a")))
	feedObjs(w, "api", "app-a", ch2, t0, deploy("api", hex("b")))
	owner := in(withNS(claim(w.feeds, ch4, "", t0), "app-a", hex("1")), "platform", "prod")
	owner.Expires = t0.Add(time.Hour).Unix()
	w.feeds.claims = append(w.feeds.claims, owner)
	w.publishSync() // labels the namespace
	w.publishSync()
	g, ok := w.merged("app-a")
	if ids := carriedIDs(g); !ok || !g.Active() || objKeys(g) != "apps/Deployment/api=b,apps/Deployment/web=a" || len(ids) != 2 ||
		!slices.Contains(ids, ch3) || !slices.Contains(ids, ch4) {
		t.Fatalf("setup: %t %s carrying %v", ok, objKeys(g), ids)
	}
	return w
}

// A merged grant loses the part of the change that is gone, whether or not the Applications can be read, and stays active.
func TestWithoutTheProtectedNamespacesAMergedGrantLosesARevokedChange(t *testing.T) {
	for name, fail := range map[string]func(k *fakeKube){
		"the Applications can be read":    func(*fakeKube) {},
		"the Applications cannot be read": func(k *fakeKube) { k.listAppErr = errors.New("not now") },
		"the environment cannot be read":  func(k *fakeKube) { k.nsReadErr = map[string]error{"app-a": errors.New("not now")} },
	} {
		for _, gone := range []string{"", ch1, ch2, ch3, ch4} {
			t.Run(name+", gone: "+gone, func(t *testing.T) {
				w := mergedOfThree(t)
				want := copies(w.kube.grants)
				g := less(want["app-a/"+agent.MergedGrantName], gone)
				switch gone {
				case ch1:
					delete(g.Spec.Objects, "apps/Deployment/web")
				case ch2:
					delete(g.Spec.Objects, "apps/Deployment/api")
				}
				want["app-a/"+agent.MergedGrantName] = g
				fail(w.kube)
				w.unlisted(without(w.feeds.claims, gone))
				sameGrants(t, w.kube.grants, want)
			})
		}
	}
}

// An object in a merged grant stays for its own Application's clearance only: another app's change that renders the same does not keep it.
func TestWithoutTheProtectedNamespacesAnotherAppsChangeKeepsNoObjectInAMergedGrant(t *testing.T) {
	w := mergedOfThree(t)
	feedObjs(w, "other", "app-a", "ch-00000000000000a6", t0, deploy("web", hex("a")))
	w.unlisted(without(w.feeds.claims, ch1))
	if g, _ := w.merged("app-a"); objKeys(g) != "apps/Deployment/api=b" {
		t.Errorf("the merged grant lists %s", objKeys(g))
	}
}

// A merged grant from before the owners were recorded: whose an object is, nobody knows, so it stays while the feed lists it, also when the
// environment of an Application cannot be read.
func TestWithoutTheProtectedNamespacesAnObjectWithoutAnOwnerStaysWhileTheFeedListsIt(t *testing.T) {
	for name, fail := range map[string]func(k *fakeKube){
		"the Applications can be read":    func(*fakeKube) {},
		"the Applications cannot be read": func(k *fakeKube) { k.listAppErr = errors.New("not now") },
		"the environment cannot be read":  func(k *fakeKube) { k.nsReadErr = map[string]error{"app-a": errors.New("not now")} },
	} {
		t.Run(name, func(t *testing.T) {
			w := mergedOfThree(t)
			key := "app-a/" + agent.MergedGrantName
			g := cp(w.kube.grants[key])
			for k, o := range g.Spec.Objects {
				o.App = ""
				g.Spec.Objects[k] = o
			}
			w.kube.grants[key] = g
			fail(w.kube)
			w.unlisted(without(w.feeds.claims, ch2))
			if got, _ := w.merged("app-a"); objKeys(got) != "apps/Deployment/web=a" {
				t.Errorf("the merged grant lists %s", objKeys(got))
			}
		})
	}
}

// Only a feed that was read and verified in the pass says that a change is gone.
func TestWithoutTheProtectedNamespacesAFailedFeedTakesNothingAway(t *testing.T) {
	for name, fail := range map[string]func(w *world){
		"it cannot be read": func(w *world) { w.feeds.down = true },
		"it is not a feed":  func(w *world) { w.feeds.raw = []byte(`{"feed": 1}`) },
		"it is of another cluster": func(w *world) {
			w.feeds.claims = nil
			w.feeds.publishAt(w.feeds.epoch, w.feeds.seq+1, "another", w.feeds.signer)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			stack(w)
			want := copies(w.kube.grants)
			w.kube.failProtected = errors.New("the API server is away")
			fail(w)
			if err := w.sync(); err == nil {
				t.Error("the pass says nothing about the feed")
			}
			sameGrants(t, w.kube.grants, want)
		})
	}
}

// The other API group of a product-domain migration loses the same.
func TestWithoutTheProtectedNamespacesTheMirroredGroupLosesARevokedChangeToo(t *testing.T) {
	w := newWorld(t)
	mirror := newGroup()
	w.a = w.domainAgent(migration(t, "1"), agent.GrantGroups{Mirror: mirror})
	claims := stack(w)
	want := copies(mirror.grants)
	if len(want) != 4 {
		t.Fatalf("setup: %d grants in the mirrored group", len(want))
	}
	delete(want, "app-a/"+ch2)
	for k, g := range want {
		want[k] = less(g, ch2)
	}
	w.unlisted(without(claims, ch2))
	sameGrants(t, copies(mirror.grants), want)
}

// The log says it once for as long as it lasts, and once when it is over. The grants run out meanwhile, and are written again after it.
func TestTheLogSaysOnceThatTheProtectedNamespacesCannotBeListed(t *testing.T) {
	w := newWorld(t)
	var logs bytes.Buffer
	agent.SetLog(w.a, slog.New(slog.NewTextHandler(&logs, nil)))
	said := func(when string, stopped, again int) {
		t.Helper()
		if s, a := strings.Count(logs.String(), "no new grants until"), strings.Count(logs.String(), "can be listed again"); s != stopped || a != again {
			t.Errorf("%s: said %d times that it stopped and %d times that it works again, want %d and %d:\n%s", when, s, a, stopped, again, logs.String())
		}
	}
	claims := stack(w)
	said("before", 0, 0)
	w.unlisted(claims)
	w.unlisted(claims)
	said("during", 1, 0)
	w.clock.add(20 * time.Minute)
	for i := range claims {
		claims[i].Expires = w.clock.now().Add(15 * time.Minute).Unix()
	}
	w.unlisted(claims)
	if g := w.grant("app-a", ch4); g.Active() || g.Valid == nil || *g.Valid {
		t.Errorf("past its expiry the grant is %v, valid %v", g.Labels, g.Valid)
	}
	said("still during", 1, 0)
	w.kube.failProtected = nil
	w.passes(claims...)
	w.passes(claims...)
	said("after", 1, 1)
	if g := w.active("app-a"); g.Name != ch4 || g.Valid == nil || !*g.Valid {
		t.Errorf("after: %s, valid %v", g.Name, g.Valid)
	}
	w.unlisted(claims)
	said("the second time", 2, 1)
}
