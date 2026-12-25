package githubapp_test

// What the deployment protection rule answers when a commit has changes for more than one app, and when a pushed commit's
// tree was cleared under another commit: every one of them must be cleared. Everything goes the way it does in the core: registrations, clears
// and denies over POST /v1/clearances, GitHub's event over the signed webhook route, the App's one worker, and the
// gate's OnAnswered poke.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/githubapp"
	"github.com/jfillman/clearance/internal/store"
)

const mergeHead = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// The trees are not changeBody's: 64 copies of one digit is a placeholder (gate.Unbound), which no change is found by.
var apiTree, webTree = strings.Repeat("c1", 32), strings.Repeat("d2", 32)

// workflow is the GitHub Actions job of the repository: one principal registers both apps, as `clearance register` does.
var workflow = authn.Principal{ID: "github:repo:" + repo + ":ref:refs/heads/main", Kind: authn.KindGitHubActions,
	Claims: map[string]any{"repository": repo}}

// ruleRig is the core's wiring of the gate and the App, with the worker running.
type ruleRig struct {
	*env
	t     *testing.T
	f     *fakeGitHub
	a     *githubapp.App
	mux   *http.ServeMux
	marks int
	stop  func()
}

func newRuleRig(t *testing.T) *ruleRig {
	e := newEnv(t)
	e.gate.Config.Verifiers = append(e.gate.Config.Verifiers, "github:repo:jfillman/*")
	f := newFake(t, "alice", nil, head)
	r := &ruleRig{env: e, t: t, f: f}
	r.wire()
	return r
}

// wire puts the App and the routes on the rig's gate, as a start of the core does, and runs the App's worker.
func (r *ruleRig) wire() {
	if r.stop != nil {
		r.stop()
	}
	r.a, r.mux = r.app(r.t, r.f, "off"), http.NewServeMux()
	r.gate.OnAnswered = append(r.gate.OnAnswered, r.a.Poke) // as core.go does
	(&gate.Handler{Svc: r.gate}).Routes(r.mux)
	(&githubapp.Handler{App: r.a}).Routes(r.mux)
	ctx, cancel := context.WithCancel(context.Background())
	done, a := make(chan struct{}), r.a
	go func() { a.Run(ctx); close(done) }()
	r.stop = func() { cancel(); <-done }
	r.t.Cleanup(r.stop)
}

// fail makes GitHub refuse the answers, or take them again.
func (r *ruleRig) fail(on bool) {
	r.f.mu.Lock()
	r.f.failRev = on
	r.f.mu.Unlock()
}

// call is a person's or a verifier's POST; it returns the change in the answer.
func (r *ruleRig) call(p authn.Principal, path string, body map[string]any) gate.Change {
	r.t.Helper()
	*r.clk = r.clk.Add(time.Second) // "newest" is by created_at: no two changes of a test share one
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
	w := httptest.NewRecorder()
	r.mux.ServeHTTP(w, req.WithContext(authn.WithPrincipal(req.Context(), p)))
	var c gate.Change
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &c) != nil {
		r.t.Fatal(path, w.Code, w.Body.String())
	}
	return c
}

func (r *ruleRig) registerAs(state string, objects []any, over map[string]any) gate.Change {
	r.t.Helper()
	body := changeBody(r.t, objects, map[string]any{"treeDigest": apiTree})
	for k, v := range over {
		body[k] = v
	}
	c := r.call(workflow, "/v1/clearances", body)
	if c.State != state {
		r.t.Fatalf("%s is %s, want %s: %+v", c.App, c.State, state, c.Reasons)
	}
	return c
}

func (r *ruleRig) clear(id string) {
	r.t.Helper()
	if c := r.call(erin, "/v1/clearances/"+id+"/clear", map[string]any{}); c.State != gate.StateCleared {
		r.t.Fatal(c.State)
	}
	r.settle()
}

func (r *ruleRig) deny(id string) {
	r.t.Helper()
	if c := r.call(erin, "/v1/clearances/"+id+"/deny", map[string]any{"reason": "not this week"}); c.State != gate.StateDenied {
		r.t.Fatal(c.State)
	}
	r.settle()
}

func (r *ruleRig) webhook(event string, payload map[string]any) {
	r.t.Helper()
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest("POST", "/v1/github/webhook", strings.NewReader(string(body)))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-Hub-Signature-256", sign(body))
	w := httptest.NewRecorder()
	r.mux.ServeHTTP(w, req)
	if w.Code != 202 {
		r.t.Fatal(w.Code, w.Body.String())
	}
}

// deploy is GitHub asking whether run 555 may deploy sha to prod.
func (r *ruleRig) deploy(sha string) {
	r.t.Helper()
	r.webhook("deployment_protection_rule", depEvent(r.t, r.f, "prod", sha, ""))
	r.settle()
}

// settle waits until the worker has done all that was queued, then delivers what a sweep would. The worker takes one
// item at a time in order, so the record of an installation event queued last says the rest is done.
func (r *ruleRig) settle() {
	r.t.Helper()
	r.marks++
	r.webhook("installation", map[string]any{"action": "created", "installation": map[string]any{"id": 9, "account": map[string]any{"login": "jfillman"}}})
	deadline := time.Now().Add(5 * time.Second)
	for len(r.records(r.t, "app.installation")) < r.marks {
		if time.Now().After(deadline) {
			r.t.Fatal("the worker did not finish")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := r.a.DeliverAnswers(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

// posted compares everything GitHub was sent, in order, each "<state>: <part of the comment>"; no state is a status
// report, which leaves the run waiting.
func (r *ruleRig) posted(want ...string) {
	r.t.Helper()
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	var got []string
	ok := len(r.f.reviews) == len(want)
	for i, rv := range r.f.reviews {
		state, _ := rv.body["state"].(string)
		if state == "" {
			state = "waiting"
		}
		line := fmt.Sprintf("%s: %s", state, rv.body["comment"])
		got = append(got, line)
		if ok {
			s, part, _ := strings.Cut(want[i], ": ")
			ok = s == state && strings.Contains(line, part)
		}
	}
	r.t.Logf("posted to GitHub (%d):\n  %s", len(got), strings.Join(got, "\n  "))
	if !ok {
		r.t.Fatalf("GitHub was sent\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// ruleRecords compares the records of tool, each "<decision> <rule> <app>".
func (r *ruleRig) ruleRecords(tool string, want ...string) {
	r.t.Helper()
	var got []string
	for _, rec := range r.records(r.t, tool) {
		if rec["principal"] == "app:9" { // not the registration's own deploy.request
			got = append(got, fmt.Sprintf("%v %v %v", rec["decision"], rec["rule"], rec["app"]))
		}
	}
	if !reflect.DeepEqual(got, want) {
		r.t.Fatalf("%s records %q, want %q", tool, got, want)
	}
}

func (r *ruleRig) state(id string) string {
	r.t.Helper()
	row, err := r.st.Change(context.Background(), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return row.State
}

func (r *ruleRig) forHead(sha string) []store.Change {
	r.t.Helper()
	rows, err := r.st.ChangesForHead(context.Background(), repo, sha)
	if err != nil {
		r.t.Fatal(err)
	}
	return rows
}

func web(over map[string]any) map[string]any {
	m := map[string]any{"app": "web", "treeDigest": webTree}
	for k, v := range over {
		m[k] = v
	}
	return m
}

// Two apps, whichever registered first: the run waits for the one that holds, and gets one answer for both.
func TestTwoAppsWaitForTheHoldingOneInEitherOrder(t *testing.T) {
	for _, heldFirst := range []bool{true, false} {
		for _, end := range []string{"cleared", "denied"} {
			t.Run(fmt.Sprintf("held first %v, %s", heldFirst, end), func(t *testing.T) {
				r := newRuleRig(t)
				var held, other gate.Change
				records := []string{"allow <nil> gate-api", "allow <nil> web"} // in the order of registration
				if heldFirst {
					held = r.registerAs(gate.StateHolding, replicas, nil)
					other = r.registerAs(gate.StateCleared, imageBump, web(nil))
				} else {
					other = r.registerAs(gate.StateCleared, imageBump, web(nil))
					held = r.registerAs(gate.StateHolding, replicas, nil)
					records[0], records[1] = records[1], records[0]
				}
				r.deploy(dhead)
				waiting := "waiting: Held for people: 1 of 2 changes. gate-api on hangar-prod (tier 2)"
				r.posted(waiting)
				r.ruleRecords("deploy.request", records...)
				r.ruleRecords("deploy.answer")
				if end == "cleared" {
					r.clear(held.ID)
					r.posted(waiting, "approved: change `"+held.ID+"`")
					r.posted(waiting, "approved: change `"+other.ID+"`")
					r.ruleRecords("deploy.answer", records...)
				} else {
					r.deny(held.ID)
					r.posted(waiting, "rejected: gate-api on hangar-prod: denied by user:erin: not this week")
					r.ruleRecords("deploy.answer", "deny DG-NOT-CLEARED gate-api")
				}
			})
		}
	}
}

// Two apps that both hold: the first clear sends nothing and the last one sends one answer, also over a restart of the
// core and when GitHub does not take the first delivery.
func TestTwoHoldingAppsGetOneAnswerFromTheLastClear(t *testing.T) {
	for _, how := range []string{"plain", "restart", "failed delivery"} {
		t.Run(how, func(t *testing.T) {
			r := newRuleRig(t)
			a := r.registerAs(gate.StateHolding, replicas, nil)
			b := r.registerAs(gate.StateHolding, replicas, web(nil))
			r.deploy(dhead)
			waiting := "waiting: Held for people: 2 of 2 changes"
			r.posted(waiting)
			r.clear(b.ID) // the change that keeps the entry
			r.posted(waiting)
			switch how {
			case "restart":
				old := r.gate
				r.gate = gate.NewService(old.Config, r.st, old.Clock)
				r.gate.Directory, r.gate.Tools, r.gate.Parse = old.Directory, old.Tools, old.Parse
				r.wire()
			case "failed delivery":
				r.fail(true)
			}
			r.clear(a.ID)
			if how == "failed delivery" {
				r.posted(waiting)
				r.ruleRecords("deploy.answer")
				r.fail(false)
				r.settle()
			}
			r.posted(waiting, "approved: Cleared: ")
			r.settle()
			r.posted(waiting, "approved: Cleared: ")
			r.ruleRecords("deploy.answer", "allow <nil> gate-api", "allow <nil> web")
		})
	}
}

// While a run waits: another app joins the wait, and a denial or an expiry of any change rejects the run at once.
func TestAWaitingRunFollowsEveryChangeOfItsCommit(t *testing.T) {
	for _, end := range []string{"cleared", "denied", "expired"} {
		t.Run(end, func(t *testing.T) {
			r := newRuleRig(t)
			a := r.registerAs(gate.StateHolding, replicas, nil)
			r.deploy(dhead)
			waiting := "waiting: Held for people (tier 2)"
			b := r.registerAs(gate.StateHolding, replicas, web(nil))
			r.settle()
			switch end {
			case "cleared":
				r.clear(a.ID)
				r.posted(waiting)
				r.clear(b.ID)
				r.posted(waiting, "approved: Cleared: ")
			case "denied":
				r.deny(b.ID)
				r.posted(waiting, "rejected: web on hangar-prod: denied by user:erin")
				r.ruleRecords("deploy.answer", "deny DG-NOT-CLEARED web")
				r.clear(a.ID)
				r.posted(waiting, "rejected: web on hangar-prod: denied by user:erin")
			case "expired":
				*r.clk = r.clk.Add(8 * 24 * time.Hour)
				if _, err := r.gate.Expire(context.Background()); err != nil {
					t.Fatal(err)
				}
				r.settle()
				r.posted(waiting, "rejected: push a new commit")
			}
		})
	}
}

// A repeated event finds the run's entry on whichever change keeps it: one run never gets a second, opposite answer.
func TestARepeatedEventAfterAnotherAppRegistersKeepsOneEntry(t *testing.T) {
	r := newRuleRig(t)
	held := r.registerAs(gate.StateHolding, replicas, nil)
	r.deploy(dhead)
	r.registerAs(gate.StateCleared, imageBump, web(nil))
	r.settle()
	r.posted("waiting: Held for people") // the second registration alone sends nothing
	r.deploy(dhead)
	r.posted("waiting: Held for people", "waiting: Held for people: 1 of 2 changes")
	r.deny(held.ID)
	r.posted("waiting: Held for people", "waiting: Held for people: 1 of 2 changes", "rejected: denied by user:erin: not this week")
	r.ruleRecords("deploy.answer", "deny DG-NOT-CLEARED gate-api")
	n := 0
	for _, row := range r.forHead(dhead) {
		c, err := gate.FromRecord(row.Record)
		if err != nil {
			t.Fatal(err)
		}
		n += len(c.Deployments)
	}
	if n != 1 {
		t.Fatalf("%d entries for one run", n)
	}
}

// pushClearedTree clears gate-api's tree on pull request 7 at dhead, then registers the same tree for the pushed merge
// commit (pr 0): the answer is the earlier change and the merge commit has none.
func (r *ruleRig) pushClearedTree() {
	r.t.Helper()
	first := r.registerAs(gate.StateCleared, imageBump, nil)
	records := len(r.records(r.t, ""))
	again := r.registerAs(gate.StateCleared, imageBump, map[string]any{"pr": 0, "head": mergeHead})
	if again.ID != first.ID || again.Head != dhead {
		r.t.Fatalf("got %s at %s, want %s at %s", again.ID, again.Head, first.ID, dhead)
	}
	if rows, n := r.forHead(mergeHead), len(r.records(r.t, "")); len(rows) != 0 || n != records {
		r.t.Fatalf("%d changes for the pushed commit, %d new records", len(rows), n-records)
	}
}

func TestAPushOfAnAlreadyClearedTreeIsAnsweredFromTheChangeThatClearedIt(t *testing.T) {
	r := newRuleRig(t)
	r.pushClearedTree()
	id := r.forHead(dhead)[0].ID
	r.deploy(mergeHead)
	says := "ommit bbbbbbb has the tree cleared as " + id + " at " + dhead[:7]
	r.posted("approved: Clearance change `" + id + "`. C" + says)
	r.ruleRecords("deploy.request", "allow <nil> gate-api")
	r.ruleRecords("deploy.answer", "allow <nil> gate-api")
	for _, tool := range []string{"deploy.request", "deploy.answer"} {
		recs := r.records(t, tool)
		if got, _ := recs[len(recs)-1]["result"].(string); !strings.HasSuffix(got, "c"+says) {
			t.Fatalf("%s: %s", tool, got)
		}
	}
	if n := len(r.records(t, "deploy.clear")); n != 1 {
		t.Fatalf("%d clearing records, want the earlier commit's only", n)
	}
}

func TestAPushOfAnAlreadyClearedTreeBesideAnotherAppNeedsBoth(t *testing.T) {
	r := newRuleRig(t)
	r.pushClearedTree()
	held := r.registerAs(gate.StateHolding, replicas, web(map[string]any{"pr": 0, "head": mergeHead}))
	r.deploy(mergeHead)
	waiting := "waiting: Held for people: 1 of 2 changes. web on hangar-prod (tier 2)"
	r.posted(waiting)
	r.clear(held.ID)
	r.posted(waiting, "approved: Cleared: ")
	r.ruleRecords("deploy.request", "allow <nil> gate-api", "allow <nil> web")
	r.ruleRecords("deploy.answer", "allow <nil> gate-api", "allow <nil> web")
}
