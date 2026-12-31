package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/packet"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/token"
)

// Argo CD applies the render it kept from the hold: the tree and the hashes are on the objects, and no change id.

// keptRender is the Application web's two objects as a held render of tree left them, and their hashes.
func keptRender(t *testing.T, tree string) (objs []agent.ObjectDetail, web, cfg string) {
	t.Helper()
	d, dHash := stamped(t, "Deployment", "web", "app-a", "web", "", tree)
	c, cHash := stamped(t, "ConfigMap", "cfg", "app-a", "web", "", tree)
	delete(d.Annotations, agent.AnnGrant)
	delete(c.Annotations, agent.AnnGrant)
	return []agent.ObjectDetail{d, c}, dHash, cHash
}

// opFrom is a finished operation: it began at start and took ten seconds.
func opFrom(phase string, start time.Time, revision string, res ...agent.SyncResource) *agent.Operation {
	return &agent.Operation{Phase: phase, StartedAt: start.Format(time.RFC3339), FinishedAt: start.Add(10 * time.Second).Format(time.RFC3339),
		Revisions: []string{revision}, Resources: res}
}

func TestTheOutcomeOfAKeptRenderNamesTheApprovedChange(t *testing.T) {
	tree := hex("c")
	aRevision := strings.Repeat("a", 40) // the commit of claim's changes
	both := []agent.SyncResource{syncedWeb("Synced"), syncedCfg("Synced")}
	for name, tc := range map[string]struct {
		phase  string // Succeeded when empty
		res    []agent.SyncResource
		claims func(c token.Claims) []token.Claims // c fits; what the feed lists
		objs   func(o []agent.ObjectDetail) []agent.ObjectDetail
		rev    string
		want   string // "" is no change id
		mixed  bool
	}{
		"one clearance fits": {want: ch1},
		"none is listed":     {claims: func(token.Claims) []token.Claims { return nil }},
		"another app":        {claims: func(c token.Claims) []token.Claims { c.Target.App = "api"; return []token.Claims{c} }},
		"another environment": {claims: func(c token.Claims) []token.Claims {
			c.Target.Env = "staging"
			return []token.Claims{c}
		}},
		"another tree": {claims: func(c token.Claims) []token.Claims {
			c.Subjects.TreeRoot = hex("d")
			return []token.Claims{c}
		}},
		"one object at another hash": {claims: func(c token.Claims) []token.Claims {
			c.Objects[1].Rendered = hex("e")
			return []token.Claims{c}
		}},
		"one object is not listed": {claims: func(c token.Claims) []token.Claims { c.Objects = c.Objects[:1]; return []token.Claims{c} }},
		"decided after the operation ended": {claims: func(c token.Claims) []token.Claims {
			c.Clearance.DecidedAt = t0.Add(time.Minute).Format(time.RFC3339)
			return []token.Claims{c}
		}},
		"an object without the gate's stamps does not count": {want: ch1, objs: func(o []agent.ObjectDetail) []agent.ObjectDetail {
			return append(o, agent.ObjectDetail{Object: agent.Object{APIVersion: "v1", Kind: "ConfigMap", Namespace: "app-a", Name: "plain",
				Annotations: map[string]string{agent.AnnTracking: "web:/ConfigMap:app-a/plain"}}})
		}},
		"an object with the tree and no hash": {objs: func(o []agent.ObjectDetail) []agent.ObjectDetail {
			delete(o[1].Annotations, agent.AnnRendered)
			return o
		}},
		"two trees": {mixed: true, objs: func(o []agent.ObjectDetail) []agent.ObjectDetail {
			o[1].Annotations[agent.AnnTree] = "sha256:" + hex("d")
			return o
		}},
		"a stamp wins": {want: ch2, objs: func(o []agent.ObjectDetail) []agent.ObjectDetail {
			o[0].Annotations[agent.AnnGrant] = ch2
			return o
		}},
		"two fit, and one has the commit": {want: ch1, rev: aRevision, claims: func(c token.Claims) []token.Claims {
			later := c
			later.Subject, later.Nonce, later.Clearance.ID = ch2, "n-2", ch2
			later.Subjects.Commit, later.Clearance.DecidedAt = strings.Repeat("b", 40), t0.Add(-time.Minute).Format(time.RFC3339)
			return []token.Claims{c, later}
		}},
		"two fit, and neither has the commit": {want: ch2, claims: func(c token.Claims) []token.Claims {
			later := c
			later.Subject, later.Nonce, later.Clearance.ID = ch2, "n-2", ch2
			later.Clearance.DecidedAt = t0.Add(-time.Minute).Format(time.RFC3339)
			return []token.Claims{later, c}
		}},
		"a failed operation that wrote one of the two": {phase: "Failed", want: ch1,
			res: []agent.SyncResource{syncedWeb("SyncFailed"), syncedCfg("Synced")}},
		"a failed operation that wrote both":    {phase: "Failed", res: both, want: ch1},
		"a failed operation that wrote nothing": {phase: "Failed", res: []agent.SyncResource{syncedWeb("SyncFailed")}},
		"a failed operation with no clearance":  {phase: "Failed", res: both, claims: func(token.Claims) []token.Claims { return nil }},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
			objs, dHash, cHash := keptRender(t, tree)
			if tc.objs != nil {
				objs = tc.objs(objs)
			}
			w.kube.objs["app-a"] = objs
			c := claim(w.feeds, ch1, "app-a", t0.Add(-2*time.Minute), deploy("web", dHash), cmap("cfg", cHash))
			w.feeds.claims = []token.Claims{c}
			if tc.claims != nil {
				w.feeds.claims = tc.claims(c)
			}
			w.feeds.publish()
			phase := tc.phase
			if phase == "" {
				phase = "Succeeded"
			}
			rev := tc.rev
			if rev == "" {
				rev = "abc123"
			}
			w.clock.add(20 * time.Second)
			// The agent has read the feed before, and it has not (a restart): the same answer.
			for _, read := range []bool{false, true} {
				if read {
					if err := w.sync(); err != nil {
						t.Fatal(err)
					}
				}
				req, err := w.a.OutcomeRecord(bg, webApp(opFrom(phase, t0, rev, tc.res...)))
				if err != nil {
					t.Fatal(err)
				}
				r := req.Record
				if got, _ := r.Change["id"].(string); got != tc.want {
					t.Errorf("feed read before: %t: the outcome names %q, want %q", read, got, tc.want)
				}
				if (r.Outcome["mixed_stamps"] == true) != tc.mixed {
					t.Errorf("mixed_stamps %v", r.Outcome["mixed_stamps"])
				}
				whole := phase == "Succeeded" && !tc.mixed
				if (r.Outcome["digests"] != nil) != whole || (r.Subject != nil) != whole {
					t.Errorf("digests %v, subject %v", r.Outcome["digests"], r.Subject)
				}
				if phase == "Failed" && (r.Change["tree"] != nil) != (tc.want != "") {
					t.Errorf("a failed operation's tree %v with change %q", r.Change["tree"], tc.want)
				}
			}
		})
	}
}

// Under a product domain the stamps have other keys, and in step 2 both.
func TestTheApprovedChangeIsFoundUnderEachPrefix(t *testing.T) {
	for _, step := range []string{"1", "2", "3"} {
		w := newWorld(t)
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
		m := migration(t, step)
		objs, dHash, cHash := keptRender(t, hex("c"))
		for i := range objs {
			old := objs[i].Annotations
			ann := map[string]string{agent.AnnTracking: old[agent.AnnTracking]}
			for _, n := range m.WriteNames() {
				ann[n.Key("tree")], ann[n.Key("rendered")] = old[agent.AnnTree], old[agent.AnnRendered]
			}
			objs[i].Annotations = ann
		}
		w.kube.objs["app-a"] = objs
		w.a = w.domainAgent(m, agent.GrantGroups{})
		w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0, deploy("web", dHash), cmap("cfg", cHash))}
		w.feeds.publish()
		req, err := w.a.OutcomeRecord(bg, webApp(opFrom("Succeeded", t0, "abc123")))
		if err != nil {
			t.Fatal(err)
		}
		if req.Record.Change["id"] != ch1 {
			t.Errorf("step %s: the outcome names %v", step, req.Record.Change["id"])
		}
	}
}

// An outcome without an id waits for the feed: it is posted once, with the id when the feed can be read again within ten minutes of the
// operation's end, and without it after that.
func TestTheOutcomeWaitsForTheFeed(t *testing.T) {
	for _, comesBack := range []bool{true, false} {
		w := newWorld(t)
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
		objs, dHash, cHash := keptRender(t, hex("c"))
		w.kube.objs["app-a"] = objs
		w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0, deploy("web", dHash), cmap("cfg", cHash))}
		w.feeds.publish()
		w.feeds.down = true
		app := webApp(opFrom("Succeeded", t0, "abc123"))
		for _, after := range []time.Duration{11 * time.Second, 9 * time.Minute} {
			w.clock.t = t0.Add(after)
			if err := w.a.HandleApplication(bg, app); err == nil || len(w.core.of("deploy.outcome")) != 0 {
				t.Fatalf("%s after the start, with no feed: err %v, %d outcomes; want an error and none", after, err, len(w.core.of("deploy.outcome")))
			}
		}
		// What changes during the wait is not of this operation.
		w.kube.objs["app-a"] = nil
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "staging"})
		want := any(nil)
		if comesBack {
			w.feeds.down, want = false, ch1
			w.feeds.publish()
		} else {
			w.clock.t = t0.Add(11 * time.Minute)
		}
		for range 2 {
			if err := w.a.HandleApplication(bg, app); err != nil {
				t.Fatal(err)
			}
		}
		got := w.core.of("deploy.outcome")
		if len(got) != 1 || got[0].Record.Change["id"] != want {
			t.Fatalf("the feed comes back %t: %d outcomes, %+v; want one with id %v", comesBack, len(got), got, want)
		}
		if r := got[0].Record; r.Change["tree"] != "sha256:"+hex("c") || r.Outcome["objects"] != 2 || r.Destination["environment"] != "prod" {
			t.Errorf("the outcome is of tree %v, %v objects, in %v; want what the operation left", r.Change["tree"], r.Outcome["objects"], r.Destination["environment"])
		}
		// Another replica has no memory of it and posts the same operation under the same id, which the core answers as a duplicate.
		if !comesBack {
			continue
		}
		w.kube.data = map[string]map[string]string{}
		w.core.duplicate = true
		if err := w.agent().HandleApplication(bg, app); err != nil || len(w.core.of("deploy.outcome")) != 1 || w.core.posts != 2 {
			t.Errorf("a second replica: %v, %d outcomes, %d posts", err, len(w.core.of("deploy.outcome")), w.core.posts)
		}
	}
}

// The Application can get another destination while the outcome waits: the outcome still names the one its operation wrote to.
func TestAWaitingOutcomeKeepsItsDestination(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w.kube.protect("app-b", map[string]string{agent.LabelEnvironment: "prod"})
	objs, dHash, cHash := keptRender(t, hex("c"))
	w.kube.objs["app-a"] = objs
	w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0, deploy("web", dHash), cmap("cfg", cHash))}
	w.feeds.publish()
	w.feeds.down = true
	w.clock.add(11 * time.Second)
	app := webApp(opFrom("Succeeded", t0, "abc123"))
	if err := w.a.HandleApplication(bg, app); err == nil {
		t.Fatal("the outcome did not wait for the feed")
	}
	app.DestNS = "app-b"
	w.feeds.down = false
	w.feeds.publish()
	if err := w.a.HandleApplication(bg, app); err != nil {
		t.Fatal(err)
	}
	got := w.core.of("deploy.outcome")
	if len(got) != 1 {
		t.Fatalf("%d outcomes, want one", len(got))
	}
	r := got[0].Record
	if r.Destination["namespace"] != "app-a" || r.Target == nil || *r.Target != "app-a/web@abc123" || r.Change["id"] != ch1 {
		t.Errorf("the outcome is of %v in %v, want %s in app-a", r.Change["id"], r.Destination["namespace"], ch1)
	}
}

// The next operation takes the place of the one whose outcome waits for the feed. That outcome is posted first all the same, with what its own
// operation applied: with the id when the feed can be read again, and without it once the next operation has ended.
func TestTheWaitingOutcomeIsPostedWhenTheNextOperationBegins(t *testing.T) {
	for _, comesBack := range []bool{true, false} {
		w := newWorld(t)
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
		objs, dHash, cHash := keptRender(t, hex("c"))
		w.kube.objs["app-a"] = objs
		w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0, deploy("web", dHash), cmap("cfg", cHash))}
		w.feeds.publish()
		w.feeds.down = true
		w.clock.add(11 * time.Second)
		if err := w.a.HandleApplication(bg, webApp(opFrom("Succeeded", t0, "abc123"))); err == nil {
			t.Fatal("the outcome did not wait for the feed")
		}
		start := t0.Add(time.Minute)
		w.clock.t = start.Add(time.Second)
		next := opFrom("Running", start, "def456")
		next.FinishedAt = ""
		if err := w.a.HandleApplication(bg, webApp(next)); err == nil || len(w.core.of("deploy.outcome")) != 0 {
			t.Fatalf("the next operation runs, with no feed: err %v, %d outcomes; want an error and none", err, len(w.core.of("deploy.outcome")))
		}
		d, _ := stamped(t, "Deployment", "web", "app-a", "web", ch2, hex("d"))
		c, _ := stamped(t, "ConfigMap", "cfg", "app-a", "web", ch2, hex("d"))
		w.kube.objs["app-a"] = []agent.ObjectDetail{d, c}
		w.clock.t = start.Add(11 * time.Second)
		want := any(nil)
		if comesBack {
			w.feeds.down, want = false, ch1
			w.feeds.publish()
		}
		for range 2 {
			if err := w.a.HandleApplication(bg, webApp(opFrom("Succeeded", start, "def456"))); err != nil {
				t.Fatal(err)
			}
		}
		got := w.core.of("deploy.outcome")
		if len(got) != 2 {
			t.Fatalf("the feed comes back %t: %d outcomes, want one for each operation", comesBack, len(got))
		}
		first, second := got[0].Record, got[1].Record
		if first.Change["id"] != want || first.Change["tree"] != "sha256:"+hex("c") || first.Outcome["observed_revision"] != "abc123" {
			t.Errorf("the feed comes back %t: the first outcome is of %v at %v, want id %v", comesBack, first.Change, first.Outcome["observed_revision"], want)
		}
		if second.Change["id"] != ch2 || second.Outcome["observed_revision"] != "def456" {
			t.Errorf("the second outcome is of %v at %v", second.Change, second.Outcome["observed_revision"])
		}
	}
}

// A waiting outcome stays until the core has it, however long the core is away, and the one after it waits too, since the core goes by their
// order. One that the core refuses for what it says is given up, and so holds back no later one.
func TestAWaitingOutcomeStaysUntilTheCoreHasIt(t *testing.T) {
	for _, status := range []int{0, 403, 400} { // 0: the core cannot be reached
		w := newWorld(t)
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
		w.kube.objs["app-a"], _, _ = keptRender(t, hex("c"))
		w.feeds.down = true
		w.clock.add(11 * time.Second)
		if err := w.a.HandleApplication(bg, webApp(opFrom("Succeeded", t0, "abc123"))); err == nil {
			t.Fatal("the outcome did not wait for the feed")
		}
		d, _ := stamped(t, "Deployment", "web", "app-a", "web", ch2, hex("d"))
		w.kube.objs["app-a"] = []agent.ObjectDetail{d}
		next := webApp(opFrom("Succeeded", t0.Add(time.Minute), "def456"))
		refused := 0
		w.core.refuseRecord = func(req *client.RecordRequest) error {
			switch {
			case status == 0:
				return errors.New("core unreachable")
			case req.Record.Outcome["observed_revision"] == "abc123":
				refused++
				return &client.APIError{Op: "record", Status: status, Message: "refused"}
			}
			return nil
		}
		want := []any{"abc123", "def456"}
		if status == 400 {
			want = want[1:]
		}
		for _, after := range []time.Duration{2 * time.Minute, time.Hour} {
			w.clock.t = t0.Add(after)
			if err := w.a.HandleApplication(bg, next); (err == nil) != (status == 400) {
				t.Fatalf("status %d, %s after the start: %v", status, after, err)
			}
			if n := len(w.core.of("deploy.outcome")); status != 400 && n != 0 {
				t.Fatalf("status %d, %s after the start: %d outcomes, want none before the waiting one", status, after, n)
			}
		}
		if status == 400 && refused != 1 {
			t.Errorf("a refused outcome was sent %d times", refused)
		}
		w.core.refuseRecord = nil
		if err := w.a.HandleApplication(bg, next); err != nil {
			t.Fatal(err)
		}
		var got []any
		for _, r := range w.core.of("deploy.outcome") {
			got = append(got, r.Record.Outcome["observed_revision"])
		}
		if !slices.Equal(got, want) {
			t.Errorf("status %d: outcomes of %v, want %v", status, got, want)
		}
	}
}

// Two changes have the same tree and objects. The agent has read only the older one's clearance when the sync of the newer one's commit ends:
// the outcome names the newer, or the older when the feed cannot be read.
func TestTheSyncedCommitIsLookedForInTheFeed(t *testing.T) {
	for _, down := range []bool{false, true} {
		w := newWorld(t)
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
		objs, dHash, cHash := keptRender(t, hex("c"))
		w.kube.objs["app-a"] = objs
		older := claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", dHash), cmap("cfg", cHash))
		w.feeds.claims = []token.Claims{older}
		w.feeds.publish()
		w.clock.add(time.Second)
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
		newer := claim(w.feeds, ch2, "app-a", t0.Add(2*time.Second), deploy("web", dHash), cmap("cfg", cHash))
		newer.Subjects.Commit = strings.Repeat("b", 40)
		w.feeds.claims = []token.Claims{older, newer}
		w.feeds.publish()
		w.feeds.down = down
		w.clock.add(11 * time.Second)
		req, err := w.a.OutcomeRecord(bg, webApp(opFrom("Succeeded", t0, newer.Subjects.Commit)))
		if err != nil {
			t.Fatal(err)
		}
		want := ch2
		if down {
			want = ch1
		}
		if req.Record.Change["id"] != want {
			t.Errorf("the feed is down %t: the outcome names %v, want %s", down, req.Record.Change["id"], want)
		}
	}
}

// A change that a later feed no longer lists was approved when its tree was applied, so the outcome names it. One that was gone before
// the operation began is not named.
func TestAChangeThatLeftTheFeedDuringTheOperation(t *testing.T) {
	for _, began := range []time.Duration{0, time.Minute} {
		w := newWorld(t)
		w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
		objs, dHash, cHash := keptRender(t, hex("c"))
		w.kube.objs["app-a"] = objs
		w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0, deploy("web", dHash), cmap("cfg", cHash))}
		w.feeds.publish()
		w.clock.add(5 * time.Second)
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
		w.feeds.claims = nil
		w.feeds.publish()
		w.clock.add(2 * time.Minute)
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
		req, err := w.a.OutcomeRecord(bg, webApp(opFrom("Succeeded", t0.Add(began), "abc123")))
		if err != nil {
			t.Fatal(err)
		}
		if want := began == 0; (req.Record.Change["id"] == ch1) != want {
			t.Errorf("an operation from %s after the approval: the outcome names %v", began, req.Record.Change["id"])
		}
	}
}

// The clearances that left the feed are remembered up to a number of objects in all, and the first to leave is the first to go. Those in the
// feed do not count.
func TestTheRememberedClearancesHaveALimit(t *testing.T) {
	old := agent.SetApprovedMax(2)
	defer agent.SetApprovedMax(old)
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	const n = 5
	var hashes []string
	var claims []token.Claims
	for i := range n {
		o, hash := stamped(t, "ConfigMap", fmt.Sprintf("cfg-%d", i), "app-a", "web", "", hex("c"))
		delete(o.Annotations, agent.AnnGrant)
		w.kube.objs["app-a"] = append(w.kube.objs["app-a"], o)
		hashes = append(hashes, hash)
		id := fmt.Sprintf("ch-%016d", i)
		c := claim(w.feeds, id, "app-a", t0, cmap(o.Name, hash))
		c.Nonce = fmt.Sprintf("n-%d", i)
		if i == n-1 { // the last one to leave has the whole limit for itself
			c = claim(w.feeds, id, "app-a", t0, cmap(o.Name, hash), cmap("more", hex("e")))
		}
		claims = append(claims, c)
	}
	objs := w.kube.objs["app-a"]
	named := func(i int) bool {
		t.Helper()
		w.kube.objs["app-a"] = objs[i : i+1]
		req, err := w.a.OutcomeRecord(bg, webApp(opFrom("Succeeded", t0, "abc123")))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := req.Record.Change["id"].(string)
		if id != "" && id != claims[i].Subject {
			t.Fatalf("object %d (%s): the outcome names %s", i, hashes[i], id)
		}
		return id != ""
	}
	// All in the feed: more than the limit, and none is dropped. Then they leave it one by one, the first one first.
	for left := range n + 1 {
		w.clock.add(time.Minute)
		w.feeds.claims = claims[left:]
		w.feeds.publish()
		if err := w.sync(); err != nil {
			t.Fatal(err)
		}
		for i := range n {
			want := i >= left-2 && (left < n || i == n-1)
			if got := named(i); got != want {
				t.Errorf("%d have left the feed: clearance %d is remembered %t, want %t", left, i, got, want)
			}
		}
	}
}

type groups map[string][]string

func (g groups) Groups(_ context.Context, person string) []string { return g[person] }

// realCore is a core whose signed feed the agent reads and whose record it writes, with one Application on a merged grant.
type realCore struct {
	*optWorld
	st   *memory.Store
	svc  *gate.Service
	hash string
}

func newRealCore(t *testing.T) *realCore {
	t.Helper()
	w := newOptWorld(t)
	w.kube.strict, w.kube.live = false, nil // the feed is the core's, not the fake's claims
	w.addApp("web-prod", "app-a", protect())
	w.mustReconcile()
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	live, hash := stamped(t, "Deployment", "web", "app-a", "web-prod", "", hex("c"))
	delete(live.Annotations, agent.AnnGrant)
	w.kube.objs["app-a"] = []agent.ObjectDetail{live}
	st := memory.New()
	svc := gate.NewService(gate.Config{Verifiers: []string{"ci"}, Protected: []string{"hangar-prod/*"}}, st, w.clock.now)
	svc.Tokens = &gate.Tokens{Signer: w.feeds.signer, Issuer: "clearance", TTL: 15 * time.Minute}
	svc.Directory = groups{"user:erin": {"group:default/team"}}
	return &realCore{w, st, svc, hash}
}

// held registers pull request pr with the one tree of these tests, which waits for a person.
func (r *realCore) held(pr int, head string) string {
	r.t.Helper()
	raw, _ := json.Marshal(map[string]any{"app": "web", "env": "prod", "cluster": "hangar-prod", "repo": "acme/gitops", "pr": pr,
		"head": strings.Repeat(head, 40), "base": strings.Repeat("0", 40), "proposer": "user:dana", "proposerKind": "person", "owner": "group:default/team",
		"protected": true, "treeDigest": hex("c"), "paths": []string{"x.yaml"}, "linesChanged": 1,
		"objects": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "app-a", "name": "web", "op": "added",
			"fields": []string{}, "images": []string{}, "digest": r.hash}},
		"checks": map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok", "admission": "pass"}})
	body, err := pycompat.Decode(strings.NewReader(string(raw)))
	if err != nil {
		r.t.Fatal(err)
	}
	c, err := r.svc.Register(bg, authn.Principal{ID: "ci", Kind: "workload"}, body)
	if err != nil || c.State != gate.StateHolding {
		r.t.Fatalf("want a held change: %+v %v", c, err)
	}
	return c.ID
}

func (r *realCore) approve(id string) {
	r.t.Helper()
	if _, err := r.svc.Clear(bg, authn.Principal{ID: "user:erin", Kind: authn.KindPerson}, id, ""); err != nil {
		r.t.Fatal(err)
	}
}

// pass is one round of the core's upkeep and of the agent's grant loop.
func (r *realCore) pass() {
	r.t.Helper()
	if _, _, err := r.svc.Refresh(bg); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.svc.RefreshFeeds(bg); err != nil {
		r.t.Fatal(err)
	}
	row, err := r.st.Feed(bg, "hangar-prod")
	if err != nil {
		r.t.Fatal(err)
	}
	r.feeds.raw, _ = json.Marshal(map[string]any{"cluster": "hangar-prod", "seq": row.Seq, "feed": row.Envelope, "tokens": row.Tokens})
	if err := r.sync(); err != nil {
		r.t.Fatal(err)
	}
}

// granted fails the test when the running object has no active, valid grant.
func (r *realCore) granted(when string) {
	r.t.Helper()
	if g, _ := r.merged("app-a"); !r.kube.hasActiveValid("app-a") || g.Spec.Objects["apps/Deployment/web"].Rendered != r.hash {
		r.t.Errorf("%s: no active grant lists the running object: %+v", when, g)
	}
}

// synced is a sync of the Application that ends now: the agent's outcome goes into the record. It returns the change that it names.
func (r *realCore) synced() string {
	r.t.Helper()
	app := r.app("web-prod")
	app.UID, app.SyncState, app.Health = "uid-app", "Synced", "Healthy"
	r.clock.add(10 * time.Second)
	app.Op = opFrom("Succeeded", r.clock.now().Add(-10*time.Second), "abc123")
	req, err := r.a.OutcomeRecord(bg, app)
	if err != nil {
		r.t.Fatal(err)
	}
	raw, _ := json.Marshal(req.Record)
	ev := map[string]any{}
	if err := json.Unmarshal(raw, &ev); err != nil {
		r.t.Fatal(err)
	}
	for k, v := range map[string]any{"ts": r.clock.now().Format(time.RFC3339), "tool": "deploy.outcome", "boundary": "deployment", "principal": "p"} {
		ev[k] = v
	}
	rec, err := r.svc.RecordOutcome(bg, ev, evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}})
	if err != nil {
		r.t.Fatal(err)
	}
	if rec["unattached"] != nil {
		r.t.Errorf("not attached: %v", rec["unattached"])
	}
	id, _ := req.Record.Change["id"].(string)
	return id
}

func (r *realCore) runs() string {
	r.t.Helper()
	row, err := r.st.LastApplied(bg, "hangar-prod", "prod", "web")
	if err != nil {
		return err.Error()
	}
	return row.ChangeID
}

// From the approval to the packet, and past the horizon: a change whose kept render was applied is the version that runs, so it keeps its
// grant for as long as it runs.
func TestAnApprovedChangeFromAKeptRenderKeepsItsGrantWhileItRuns(t *testing.T) {
	r := newRealCore(t)
	id := r.held(7, "a")
	r.clock.add(time.Minute)
	r.approve(id)
	r.pass()
	r.granted("at the approval")
	if got := r.synced(); got != id {
		t.Errorf("the outcome names %q, want %s", got, id)
	}
	row, err := r.st.Change(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	var c gate.Change
	if err := json.Unmarshal(row.Record, &c); err != nil {
		t.Fatal(err)
	}
	if c.Outcome == nil || !c.Outcome.Applied || !c.Outcome.Matched {
		t.Errorf("the change's outcome: %+v", c.Outcome)
	}
	if got := r.runs(); got != id {
		t.Errorf("the core says that %s runs", got)
	}
	now := r.clock.now()
	res, err := packet.Build(bg, r.st, packet.Params{From: t0.Add(-time.Hour), To: now.Add(time.Hour), Now: now.Add(time.Hour), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if n := slices.IndexFunc(res.Packet.Changes, func(p packet.Change) bool { return p.ID == id }); n < 0 || res.Packet.Changes[n].State != "applied" {
		t.Errorf("the packet's changes: %+v", res.Packet.Changes)
	}
	r.clock.add(8 * 24 * time.Hour)
	r.pass()
	r.granted("8 days on")
}

// Two pull requests with one tree, approved in the opposite order to their registration. The outcome names the one that was decided last; the
// core answers the next render with the one that was registered last. The running version has its grant all the way through, whether that
// render is synced or not.
func TestTheRunningVersionKeepsItsGrantWhenTheNextRenderNamesTheOtherChange(t *testing.T) {
	for _, renders := range []bool{true, false} {
		t.Run(fmt.Sprintf("the next render is synced %t", renders), func(t *testing.T) {
			r := newRealCore(t)
			first := r.held(7, "a")
			r.clock.add(time.Minute)
			second := r.held(8, "b")
			if first == second {
				t.Fatal("one change")
			}
			for _, id := range []string{second, first} {
				r.clock.add(time.Minute)
				r.approve(id)
				r.pass()
				r.granted("after an approval")
			}
			if got := r.synced(); got != first {
				t.Fatalf("the outcome names %q, want the one decided last, %s (the other is %s)", got, first, second)
			}
			r.pass()
			r.granted("after the first sync")
			want := first
			if renders {
				r.kube.objs["app-a"][0].Annotations[agent.AnnGrant] = second // the next render's stamp
				if got := r.synced(); got != second {
					t.Fatalf("the second outcome names %q", got)
				}
				want = second
				r.pass()
				r.granted("after the second sync")
			}
			if got := r.runs(); got != want {
				t.Errorf("the core says that %s runs, want %s", got, want)
			}
			for day := range 8 {
				r.clock.add(24 * time.Hour)
				r.pass()
				r.granted(fmt.Sprintf("day %d", day+1))
			}
		})
	}
}

// With the policy in Warn an unapproved tree goes live, and its change can be approved before the outcome of that sync is posted. The
// approval is not what let it through, so the outcome does not name the change, and the log has both times.
func TestALateApprovalIsNotNamedByTheSyncBeforeIt(t *testing.T) {
	r := newRealCore(t)
	var logs bytes.Buffer
	agent.SetLog(r.a, slog.New(slog.NewTextHandler(&logs, nil)))
	id := r.held(7, "a")
	r.clock.add(time.Minute)
	early := r.app("web-prod")
	early.UID, early.SyncState, early.Health = "uid-app", "Synced", "Healthy"
	early.Op = opFrom("Succeeded", r.clock.now(), "abc123")
	r.clock.add(2 * time.Minute)
	decided := r.clock.now()
	r.approve(id)
	r.pass()
	req, err := r.a.OutcomeRecord(bg, early)
	if err != nil {
		t.Fatal(err)
	}
	if req.Record.Change["id"] != nil {
		t.Errorf("the outcome of the sync before the approval names %v", req.Record.Change["id"])
	}
	for _, want := range []string{"decided after the operation ended", "change=" + id, "ended=" + early.Op.FinishedAt, "decided=" + decided.UTC().Format("2006-01-02T15:04:05")} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not have %q:\n%s", want, logs.String())
		}
	}
	// The next sync, after the approval, is the change's.
	if got := r.synced(); got != id {
		t.Errorf("the sync after the approval names %q, want %s", got, id)
	}
}
