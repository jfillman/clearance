package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/token"
)

// useQuestions is the fake core's side of the question whether a superseded change is in use. It asks for the changes in open
// until the agent answers, and takes a change that is not in use off the feed, as the core's revocation does.
type useQuestions struct {
	open  map[string]bool
	feeds *fakeFeeds
	// old: a core from before the in_use field, which refuses a body that has it.
	old bool
	// reports: the in_use of every report that was taken (nil: a report without the field).
	reports []map[string]bool
	refused int // how many reports were refused
	// gate, when set, is a real core that takes the reports and asks.
	gate *gate.Service
}

func (u *useQuestions) take(req *client.GrantReportRequest) error {
	if u.old && req.InUse != nil {
		u.refused++
		return &client.APIError{Op: "reportGranted", Status: 400, Message: `bad request: json: unknown field "in_use"`}
	}
	u.reports = append(u.reports, maps.Clone(req.InUse))
	if u.gate != nil {
		asked, err := u.gate.GrantReport(context.Background(), "hangar-prod", req.InUse)
		u.open = map[string]bool{}
		for _, id := range asked {
			u.open[id] = true
		}
		return err
	}
	for id, used := range req.InUse {
		if !u.open[id] {
			continue
		}
		delete(u.open, id)
		if !used {
			u.feeds.claims = slices.DeleteFunc(slices.Clone(u.feeds.claims), func(c token.Claims) bool { return c.Subject == id })
			u.feeds.publish()
		}
	}
	return nil
}

func (u *useQuestions) asked(req *client.GrantReportRequest) []string {
	if req.InUse == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(u.open))
}

// ask makes the core ask for these changes.
func (w *world) ask(ids ...string) {
	w.core.uses.feeds, w.core.uses.open = w.feeds, map[string]bool{}
	for _, id := range ids {
		w.core.uses.open[id] = true
	}
}

// answers are the answers of every report, in order, that gave one.
func (w *world) answers() []map[string]bool {
	var out []map[string]bool
	for _, r := range w.core.uses.reports {
		if len(r) > 0 {
			out = append(out, r)
		}
	}
	return out
}

func (w *world) wantAnswers(want ...map[string]bool) {
	w.t.Helper()
	if got := w.answers(); !slices.EqualFunc(got, want, maps.Equal) {
		w.t.Fatalf("the agent answered %v, want %v", got, want)
	}
}

func (w *world) hasGrant(ns, name string) bool {
	_, ok := w.kube.grants[ns+"/"+name]
	return ok
}

// oldTree is the tree of the superseded change, newTree of another version.
var oldTree, newTree = hex("5"), hex("6")

// supersededWorld has one change on the feed, granted in app-a, that the core then asks about.
func supersededWorld(t *testing.T) *world {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	c := claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")), cmap("cfg", hex("b")))
	c.Subjects.TreeRoot = "sha256:" + oldTree
	w.feeds.claims = []token.Claims{c}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if !w.grant("app-a", ch1).Active() {
		t.Fatal("no active grant to begin with")
	}
	w.ask(ch1)
	return w
}

// treeObj is a live object of app-a that was rendered in tree.
func treeObj(apiVersion, kind, name, tree string) agent.ObjectDetail {
	return agent.ObjectDetail{Object: agent.Object{APIVersion: apiVersion, Kind: kind, Namespace: "app-a", Name: name,
		Annotations: map[string]string{agent.AnnRendered: hex("a"), agent.AnnTree: tree}}}
}

func TestAGrantThatIsInUseIsNeverRemoved(t *testing.T) {
	for name, tree := range map[string]string{"bare": oldTree, "with the digest's prefix": "sha256:" + oldTree} {
		t.Run(name, func(t *testing.T) {
			w := supersededWorld(t)
			// A sync that is not done: one object is of the change, the other still of the version before it.
			w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", newTree), treeObj("v1", "ConfigMap", "cfg", tree)}
			w.kube.verbs["delete"] = 0
			for range 3 {
				if err := w.sync(); err != nil {
					t.Fatal(err)
				}
				if !w.grant("app-a", ch1).Active() {
					t.Fatal("the grant of a change that is in use is not active")
				}
			}
			w.wantAnswers(map[string]bool{ch1: true})
			if w.kube.verbs["delete"] != 0 {
				t.Errorf("a grant was deleted: %v", w.kube.log)
			}
		})
	}
}

func TestAGrantThatIsNotInUseGoesInTheSamePass(t *testing.T) {
	w := supersededWorld(t)
	w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", newTree)}
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantAnswers(map[string]bool{ch1: false})
	if w.hasGrant("app-a", ch1) {
		t.Fatalf("the grant of a change that is not in use is there after the pass that said so: %v", w.kube.log)
	}
	if got := w.core.lastGranted(); len(got) != 0 {
		t.Errorf("the pass ends with a report of %v as granted", got)
	}
}

// Each asked change is answered on its own, and one that the feed does not hold is not answered at all.
func TestEveryAskedChangeGetsItsOwnAnswer(t *testing.T) {
	w := supersededWorld(t)
	c := claim(w.feeds, ch2, "app-b", t0.Add(-time.Minute), deploy("api", hex("c")))
	c.Subjects.TreeRoot = newTree
	w.kube.protect("app-b", nil)
	w.feeds.claims = append(w.feeds.claims, c)
	w.feeds.publish()
	w.ask(ch1, ch2, ch3)
	// The tree of ch2 is live in another namespace than its own, and that says nothing about ch2.
	w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", oldTree), treeObj("v1", "ConfigMap", "cfg", newTree)}
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantAnswers(map[string]bool{ch1: true, ch2: false})
	if !w.grant("app-a", ch1).Active() || w.hasGrant("app-b", ch2) {
		t.Errorf("grants after the answers: %v", keysOf(w.kube.grants))
	}
}

// What cannot be listed cannot be ruled out: the agent says nothing for that change, and still answers for another.
func TestAKindThatCannotBeListedGivesNoAnswer(t *testing.T) {
	for _, r := range agent.DefaultResources {
		t.Run(r.Plural, func(t *testing.T) {
			w := supersededWorld(t)
			w.kube.failKind = r.Plural
			if err := w.sync(); err == nil || !strings.Contains(err.Error(), r.Plural+" in app-a") {
				t.Errorf("the pass does not say what it could not list: %v", err)
			}
			w.wantAnswers()
			if !w.grant("app-a", ch1).Active() {
				t.Fatal("the grant went without an answer")
			}
			if n := len(w.core.uses.reports); n != 2 {
				t.Errorf("%d reports in two passes: one with no answer in it is not worth a call", n)
			}
			w.kube.failKind = ""
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			w.wantAnswers(map[string]bool{ch1: false})
		})
	}
}

// The agent does not look at every kind. What a sync wrote is in the Application, of any kind: when that is of the change, and nothing
// that the agent looked at says whose it was, there is no answer. The change here has a Secret and a ClusterRole beside its Deployment.
func TestASyncThatWroteOnlyWhatTheAgentDoesNotLookAtGivesNoAnswer(t *testing.T) {
	wrote := func(group, kind, ns, name, status string) agent.SyncResource {
		return agent.SyncResource{Group: group, Version: "v1", Kind: kind, Namespace: ns, Name: name, Status: status}
	}
	aSecret, aRole := wrote("", "Secret", "app-a", "key", "Synced"), wrote("rbac.authorization.k8s.io", "ClusterRole", "", "web", "Synced")
	web := wrote("apps", "Deployment", "app-a", "web", "Synced")
	roleInNS := aRole
	roleInNS.Namespace = "app-a"
	no, yes := map[string]bool{ch1: false}, map[string]bool{ch1: true}
	for name, c := range map[string]struct {
		wrote []agent.SyncResource
		live  string // the tree of the live Deployment; "" is no Deployment
		want  map[string]bool
	}{
		"no sync wrote anything of it":                   {nil, newTree, no},
		"the Secret alone":                               {[]agent.SyncResource{aSecret}, newTree, nil},
		"the ClusterRole alone":                          {[]agent.SyncResource{aRole}, newTree, nil},
		"the ClusterRole, with the app's namespace":      {[]agent.SyncResource{roleInNS}, newTree, nil},
		"the Secret, and the Deployment is not there":    {[]agent.SyncResource{aSecret, web}, "", nil},
		"the Secret and the Deployment of another tree":  {[]agent.SyncResource{aSecret, web}, newTree, no},
		"the Secret, and the Deployment has the tree":    {[]agent.SyncResource{aSecret}, oldTree, yes},
		"the Secret was refused":                         {[]agent.SyncResource{wrote("", "Secret", "app-a", "key", "SyncFailed")}, newTree, no},
		"a Secret of another name":                       {[]agent.SyncResource{wrote("", "Secret", "app-a", "other", "Synced")}, newTree, no},
		"a Secret of that name in another namespace":     {[]agent.SyncResource{wrote("", "Secret", "app-b", "key", "Synced")}, newTree, no},
		"an object of that name and kind, another group": {[]agent.SyncResource{wrote("example.com", "Secret", "app-a", "key", "Synced")}, newTree, no},
	} {
		for _, phase := range []string{"Running", "Succeeded", "Failed"} {
			t.Run(name+", "+phase, func(t *testing.T) {
				w := newWorld(t)
				w.kube.protect("app-a", nil)
				change := claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")),
					token.Object{APIVersion: "v1", Kind: "Secret", Name: "key", Rendered: hex("b"), Op: "changed"})
				change.Objects = append(change.Objects, token.Object{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "web", Rendered: hex("c"), Op: "changed"})
				change.Subjects.TreeRoot = "sha256:" + oldTree
				w.passes(change)
				w.ask(ch1)
				if c.live != "" {
					w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", c.live)}
				}
				w.kube.apps = []agent.Application{{Namespace: "argocd", Name: "idle"}, {Namespace: "argocd", Name: "web", Op: &agent.Operation{Phase: phase, Resources: c.wrote}}}
				if err := w.sync(); err != nil {
					t.Fatal(err)
				}
				want := c.want
				if phase == "Running" && !want[ch1] && !slices.Contains(c.wrote, web) {
					want = nil // it can have written more than it says (the next test)
				}
				if want == nil {
					w.wantAnswers()
				} else {
					w.wantAnswers(want)
				}
				if w.hasGrant("app-a", ch1) != (want == nil || want[ch1]) {
					t.Errorf("answers %v, and the grants are %v", want, keysOf(w.kube.grants))
				}
			})
		}
	}
}

// Argo CD saves what a step of a sync wrote after the step. While a sync of the change's Application runs, it can have written a
// ClusterRole that nothing names yet, or be about to write its first object.
func TestARunningSyncThatNamesNothingYetGivesNoAnswer(t *testing.T) {
	secret := token.Object{APIVersion: "v1", Kind: "Secret", Name: "key", Rendered: hex("b"), Op: "changed"}
	policy := token.Object{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Name: "np", Rendered: hex("b"), Op: "changed"}
	ingress := token.Object{APIVersion: "networking.k8s.io/v1", Kind: "Ingress", Name: "in", Rendered: hex("b"), Op: "changed"}
	role := token.Object{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "web", Rendered: hex("c"), Op: "changed"}
	web := agent.SyncResource{Group: "apps", Version: "v1", Kind: "Deployment", Namespace: "app-a", Name: "web", Status: "Synced"}
	job := agent.SyncResource{Group: "batch", Version: "v1", Kind: "Job", Namespace: "app-a", Name: "wait", Status: "Synced"}
	for name, c := range map[string]struct {
		app, ns, phase string
		wrote          []agent.SyncResource
		beside         []token.Object // of the change, in app-a
		cluster        []token.Object // of the change, cluster-scoped
		answer         bool
	}{
		"it names nothing, beside a ClusterRole":        {app: "web", ns: "app-a", phase: "Running", cluster: []token.Object{role}},
		"it names nothing, beside a Secret":             {app: "web", ns: "app-a", phase: "Running", beside: []token.Object{secret}},
		"it names an object that is not the change's":   {app: "web", ns: "app-a", phase: "Running", wrote: []agent.SyncResource{job}, cluster: []token.Object{role}},
		"it is being ended":                             {app: "web", ns: "app-a", phase: "Terminating", cluster: []token.Object{role}},
		"an Application of another name, the namespace": {app: "other", ns: "app-a", phase: "Running", cluster: []token.Object{role}},
		"the Application's name, another namespace":     {app: "web", ns: "app-b", phase: "Running", cluster: []token.Object{role}},
		"another Application in another namespace":      {app: "other", ns: "app-b", phase: "Running", cluster: []token.Object{role}, answer: true},
		"it names the Deployment, of another tree":      {app: "web", ns: "app-a", phase: "Running", wrote: []agent.SyncResource{web}, cluster: []token.Object{role}, answer: true},
		"it has ended": {app: "web", ns: "app-a", phase: "Succeeded", cluster: []token.Object{role}, answer: true},
		"it names nothing, and the agent looks at all kinds":        {app: "web", ns: "app-a", phase: "Running", beside: []token.Object{policy, ingress}},
		"it names the wait Job, and the agent looks at all kinds":   {app: "web", ns: "app-a", phase: "Running", wrote: []agent.SyncResource{job}},
		"it names the Deployment, and the agent looks at all kinds": {app: "web", ns: "app-a", phase: "Running", wrote: []agent.SyncResource{web}, answer: true},
		"it has ended, and the agent looks at all kinds":            {app: "web", ns: "app-a", phase: "Failed", answer: true},
		"another one runs, and the agent looks at all kinds":        {app: "other", ns: "app-b", phase: "Running", answer: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", nil)
			change := claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), append([]token.Object{deploy("web", hex("a"))}, c.beside...)...)
			change.Objects = append(change.Objects, c.cluster...)
			change.Subjects.TreeRoot = oldTree
			w.passes(change)
			w.ask(ch1)
			w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", newTree)}
			w.kube.apps = []agent.Application{{Namespace: "argocd", Name: c.app, DestNS: c.ns, Op: &agent.Operation{Phase: c.phase, Resources: c.wrote}}}
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			if c.answer {
				w.wantAnswers(map[string]bool{ch1: false})
			} else {
				w.wantAnswers()
			}
			if w.hasGrant("app-a", ch1) == c.answer {
				t.Errorf("the grants are %v", keysOf(w.kube.grants))
			}
		})
	}
}

// The same with the real core. The change A is superseded while a sync of its Application runs that names only a wait Job. When the sync
// is A's, it writes A's objects after some minutes, and A keeps its grant. When it is a later version's that waits for its own grant, A
// keeps its grant for the core's 15 minutes of reports and no longer.
func TestASyncThatWaitsKeepsAReplacedVersionForTheWaitOnly(t *testing.T) {
	for _, own := range []bool{true, false} {
		t.Run(map[bool]string{true: "the sync is the version's own", false: "the sync is a later version's"}[own], func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", nil)
			st := memory.New()
			svc := gate.NewService(gate.Config{Verifiers: []string{"ci"}, Protected: []string{"hangar-none/*"}}, st, w.clock.now)
			svc.Tokens = &gate.Tokens{Signer: w.feeds.signer, Issuer: "clearance", TTL: 15 * time.Minute}
			w.core.uses.gate = svc
			register := func(head, tree, hash string) *gate.Change {
				t.Helper()
				raw, _ := json.Marshal(map[string]any{"app": "web", "env": "prod", "cluster": "hangar-prod", "repo": "acme/gitops", "pr": 7,
					"head": strings.Repeat(head, 40), "base": strings.Repeat("b", 40), "proposer": "user:dana", "proposerKind": "person", "owner": "group:default/team",
					"protected": true, "treeDigest": tree, "paths": []string{"x.yaml"}, "linesChanged": 1,
					"objects": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "app-a", "name": "web", "op": "changed",
						"fields": []string{"/spec/replicas"}, "images": []string{}, "digest": hash}},
					"checks": map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok", "admission": "pass"}})
				body, err := pycompat.Decode(strings.NewReader(string(raw)))
				if err != nil {
					t.Fatal(err)
				}
				c, err := svc.Register(bg, authn.Principal{ID: "ci", Kind: "workload"}, body)
				if err != nil || c.State != gate.StateCleared {
					t.Fatalf("%+v %v", c, err)
				}
				return c
			}
			pass := func() {
				t.Helper()
				if _, _, err := svc.Refresh(bg); err != nil {
					t.Fatal(err)
				}
				if _, err := svc.RefreshFeeds(bg); err != nil {
					t.Fatal(err)
				}
				row, err := st.Feed(bg, "hangar-prod")
				if err != nil {
					t.Fatal(err)
				}
				w.feeds.raw, _ = json.Marshal(map[string]any{"cluster": "hangar-prod", "seq": row.Seq, "feed": row.Envelope, "tokens": row.Tokens})
				if err := w.sync(); err != nil {
					t.Fatal(err)
				}
			}
			a := register("a", oldTree, hex("a"))
			pass() // the core learns that this agent answers
			w.clock.add(time.Second)
			b := register("d", newTree, hex("d"))
			w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", hex("7"))} // the version before A
			w.kube.apps = []agent.Application{{Namespace: "argocd", Name: "web", DestNS: "app-a", Op: &agent.Operation{Phase: "Running",
				Resources: []agent.SyncResource{{Group: "batch", Version: "v1", Kind: "Job", Namespace: "app-a", Name: "wait", Status: "Synced"}}}}}
			gone := -1
			for minute := 0; minute <= 30 && gone < 0; minute++ {
				if own && minute == 5 {
					w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", oldTree)}
				}
				pass()
				if tk, err := st.Token(bg, a.ID); err != nil {
					t.Fatal(err)
				} else if tk.RevokedAt != nil {
					gone = minute
				}
				w.clock.add(time.Minute)
			}
			pass()
			if !w.hasGrant("app-a", b.ID) {
				t.Error("the later version has no grant")
			}
			if own {
				w.wantAnswers(map[string]bool{a.ID: true})
				if gone >= 0 || !w.hasGrant("app-a", a.ID) {
					t.Errorf("the version that is applied lost its grant in minute %d", gone)
				}
				return
			}
			w.wantAnswers()
			if gone != 15 || w.hasGrant("app-a", a.ID) {
				t.Errorf("the replaced version's token ended in minute %d, want 15; its grant is there: %t", gone, w.hasGrant("app-a", a.ID))
			}
		})
	}
}

// A stamp that was found is an answer, whichever kind could not be listed: no answer would end the grant after the wait.
func TestAStampThatWasFoundCountsBesideAKindThatCannotBeListed(t *testing.T) {
	for _, r := range agent.DefaultResources {
		if r.Plural == "configmaps" {
			continue // the kind that has the stamp
		}
		t.Run(r.Plural, func(t *testing.T) {
			w := supersededWorld(t)
			w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("v1", "ConfigMap", "cfg", oldTree)}
			w.kube.failKind = r.Plural
			if err := w.sync(); err == nil || !strings.Contains(err.Error(), r.Plural+" in app-a") {
				t.Errorf("the pass does not say what it could not list: %v", err)
			}
			w.wantAnswers(map[string]bool{ch1: true})
			if !w.grant("app-a", ch1).Active() {
				t.Error("the grant of a change that is in use is not active")
			}
		})
	}
}

// Without the Applications a missing stamp proves nothing, and one that was found is still an answer.
func TestApplicationsThatCannotBeListedGiveNoFalse(t *testing.T) {
	w := supersededWorld(t)
	w.kube.listAppErr = errors.New("the API server is away")
	if err := w.sync(); err == nil || !strings.Contains(err.Error(), "listing the Applications") {
		t.Errorf("the pass does not say what it could not list: %v", err)
	}
	w.wantAnswers()
	if !w.hasGrant("app-a", ch1) {
		t.Fatal("the grant went without an answer")
	}
	w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", oldTree)}
	_ = w.sync()
	w.wantAnswers(map[string]bool{ch1: true})
}

// A copy of an earlier version's annotations on what a controller made, and the wait Job of a change that has not started, are
// not the change in use.
func TestWhatIsNoSignOfUse(t *testing.T) {
	owned := treeObj("apps/v1", "Deployment", "web-1", oldTree) // of a kind that the agent lists, made by an operator
	owned.Owned = true
	job := treeObj("batch/v1", "Job", waitname.For("web", "prod", "hangar-prod"), oldTree)
	job.Labels = map[string]string{"clearance.hangar.io/injected": "wait"}
	job.Annotations["argocd.argoproj.io/hook"] = "PreSync"
	job.Spec = agent.LiveWaitSpec
	unstamped := treeObj("v1", "ConfigMap", "cfg", "")
	for name, o := range map[string]agent.ObjectDetail{"an owned object": owned, "the wait Job": job, "no stamp": unstamped} {
		t.Run(name, func(t *testing.T) {
			w := supersededWorld(t)
			w.kube.objs["app-a"] = []agent.ObjectDetail{o}
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			w.wantAnswers(map[string]bool{ch1: false})
		})
	}
	// The same Job without the gate's own spec is an object like any other.
	w := supersededWorld(t)
	job.Spec = nil
	w.kube.objs["app-a"] = []agent.ObjectDetail{job}
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantAnswers(map[string]bool{ch1: true})
}

// in_use is in every report, empty when there is nothing to say: that is how the core knows that this agent answers.
func TestEveryReportSaysThatTheAgentAnswers(t *testing.T) {
	w := newWorld(t)
	w.feeds.publish()
	for range 2 {
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(w.core.uses.reports); n != 2 {
		t.Fatalf("%d reports in two passes", n)
	}
	for _, r := range w.core.uses.reports {
		if r == nil || len(r) != 0 {
			t.Errorf("in_use is %#v, want present and empty", r)
		}
	}
}

func TestACoreFromBeforeTheFieldGetsTheOldForm(t *testing.T) {
	w := supersededWorld(t)
	w.core.uses.old, w.core.uses.reports = true, nil
	w.core.grantAnswer = client.GrantReportResult{Holding: 1}
	if err := w.sync(); err != nil {
		t.Fatalf("a core from before the field fails the pass: %v", err)
	}
	if got := w.core.uses.reports; len(got) != 1 || got[0] != nil {
		t.Errorf("the reports it took: %#v, want one without in_use", got)
	}
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1}) {
		t.Errorf("granted: %v", got)
	}
	if got := w.a.GrantDelay(); got != 5*time.Second {
		t.Errorf("the answer to the old form was not used: delay %v", got)
	}
	// The core is upgraded under the agent: the next pass answers.
	w.core.uses.old = false
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	w.wantAnswers(map[string]bool{ch1: false})
}

// Another refusal is a refusal, and is not tried again in the old form (which would say that this agent does not answer).
func TestAnotherRefusalIsNotSentAgainInTheOldForm(t *testing.T) {
	for _, e := range []*client.APIError{
		{Op: "reportGranted", Status: 400, Message: "a change id is 1 to 200 bytes"},
		{Op: "reportGranted", Status: 400, Message: `bad request: json: unknown field "changes"`},
		{Op: "reportGranted", Status: 503, Message: `unknown field "in_use"`},
	} {
		w := supersededWorld(t)
		n := len(w.core.uses.reports)
		w.core.grantRefused = e
		if err := w.sync(); err == nil {
			t.Errorf("%v is not reported", e)
		}
		if w.core.uses.refused != 1 {
			t.Errorf("%v: %d reports were sent, want the one that was refused", e, w.core.uses.refused)
		}
		if len(w.core.uses.reports) != n || !w.grant("app-a", ch1).Active() {
			t.Errorf("after %v", e)
		}
	}
}

// The grants of an opted-in namespace are one merged grant. The same answers hold there, also while the installed CRD lacks the
// opt-in's fields and the merged grant is only kept.
func TestTheAnswersWithAMergedGrant(t *testing.T) {
	for _, frozen := range []bool{false, true} {
		for _, used := range []bool{true, false} {
			t.Run(map[bool]string{false: "merged", true: "frozen"}[frozen]+map[bool]string{true: " in use", false: " not in use"}[used], func(t *testing.T) {
				w := newOptWorld(t)
				w.addApp("web-prod", "app-a", protect())
				w.addApp("api-prod", "app-a", protect())
				w.mustReconcile()
				feedObjs(w, "web", "app-a", ch1, t0, deploy("web", hex("a")))
				feedObjs(w, "api", "app-a", ch2, t0, deploy("api", hex("c")))
				w.feeds.claims[0].Subjects.TreeRoot = oldTree
				w.publishSync()
				if got := w.mergedObjects("app-a"); got != "apps/Deployment/api=c,apps/Deployment/web=a" {
					t.Fatalf("setup: %s", got)
				}
				if frozen {
					w.kube.schemaMissing = []string{"objects.app", "objects.expiresAt"}
				}
				live, want := newTree, "apps/Deployment/api=c"
				if used {
					live, want = oldTree, "apps/Deployment/api=c,apps/Deployment/web=a"
				}
				w.kube.objs["app-a"] = []agent.ObjectDetail{treeObj("apps/v1", "Deployment", "web", live)}
				w.ask(ch1)
				if err := w.sync(); err != nil {
					t.Fatal(err)
				}
				w.wantAnswers(map[string]bool{ch1: used})
				if got := w.mergedObjects("app-a"); got != want {
					t.Errorf("the merged grant after the pass: %s, want %s", got, want)
				}
			})
		}
	}
}

// With a product domain the stamp can be under either prefix, and a removed grant goes from both API groups in the same pass.
func TestTheAnswersWithAProductDomain(t *testing.T) {
	stampedAs := func(key string) agent.ObjectDetail {
		o := treeObj("apps/v1", "Deployment", "web", "")
		o.Annotations = map[string]string{key: oldTree}
		return o
	}
	for name, c := range map[string]struct {
		obj  agent.ObjectDetail
		used bool
	}{
		"the domain's stamp": {stampedAs(testDomain + "/tree"), true},
		"the legacy stamp":   {stampedAs(agent.AnnTree), true},
		"another tree":       {treeObj("apps/v1", "Deployment", "web", newTree), false},
	} {
		t.Run(name, func(t *testing.T) {
			w := supersededWorld(t)
			mirror := newGroup()
			w.a = w.domainAgent(migration(t, "1"), agent.GrantGroups{Mirror: mirror})
			w.ask()
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			if _, ok := mirror.grants["app-a/"+ch1]; !ok {
				t.Fatal("setup: the mirror holds no grant")
			}
			w.kube.objs["app-a"] = []agent.ObjectDetail{c.obj}
			w.ask(ch1)
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			w.wantAnswers(map[string]bool{ch1: c.used})
			if _, ok := mirror.grants["app-a/"+ch1]; ok != c.used || w.hasGrant("app-a", ch1) != c.used {
				t.Errorf("in use %v: the mirror holds the grant %v, the agent's own group %v", c.used, ok, w.hasGrant("app-a", ch1))
			}
		})
	}
}

// The grant lists a Namespace that the change renders, so its stamp is a sign of use like any other object's. It can be the only
// one: the change has nothing else, or its sync has written nothing else yet.
func TestTheNamespaceOfAChangeIsASignOfUse(t *testing.T) {
	alone := func(w *world) token.Claims {
		return withNS(claim(w.feeds, ch1, "", t0.Add(-time.Minute)), "app-a", hex("1"))
	}
	beside := func(w *world) token.Claims {
		return withNS(claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a"))), "app-a", hex("1"))
	}
	for name, c := range map[string]struct {
		change func(w *world) token.Claims
		stamps map[string]string
		used   bool
	}{
		"the Namespace alone":                       {alone, map[string]string{agent.AnnTree: oldTree}, true},
		"the Namespace, and nothing else yet":       {beside, map[string]string{agent.AnnTree: "sha256:" + oldTree}, true},
		"the Namespace alone, of another tree":      {alone, map[string]string{agent.AnnTree: newTree}, false},
		"the Namespace of another tree, no object":  {beside, map[string]string{agent.AnnTree: newTree}, false},
		"the Namespace alone, that nothing stamped": {alone, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", nil)
			change := c.change(w)
			change.Subjects.TreeRoot = "sha256:" + oldTree
			w.passes(change)
			w.active("app-a")
			w.kube.nsStamps = map[string]map[string]string{"app-a": c.stamps}
			w.ask(ch1)
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			w.wantAnswers(map[string]bool{ch1: c.used})
			if w.hasGrant("app-a", ch1) != c.used {
				t.Errorf("in use %v, and the grants are %v", c.used, keysOf(w.kube.grants))
			}
		})
	}
}

// A Namespace that is gone is not in use. One that cannot be read gives no answer.
func TestANamespaceThatCannotBeReadGivesNoAnswer(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	change := withNS(claim(w.feeds, ch1, "", t0.Add(-time.Minute)), "app-a", hex("1"))
	change.Subjects.TreeRoot = oldTree
	w.passes(change)
	w.ask(ch1)
	w.kube.nsReadErr["app-a"] = errors.New("the API server is away")
	if err := w.sync(); err == nil || !strings.Contains(err.Error(), "reading the Namespace app-a") {
		t.Errorf("the pass does not say what it could not read: %v", err)
	}
	w.wantAnswers()
	w.active("app-a")
	delete(w.kube.nsReadErr, "app-a")
	delete(w.kube.ns, "app-a")
	_ = w.sync()
	w.wantAnswers(map[string]bool{ch1: false})
}
