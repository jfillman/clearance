package githubapp_test

// GitHub asks again under one run id: a run that is run again, or two jobs of one run with one environment. Each request has
// its own deployment id; the answer GitHub takes names only the run and the environment.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// request is GitHub asking for deployment id of run 555.
func (r *ruleRig) request(sha string, id int) {
	r.t.Helper()
	ev := depEvent(r.t, r.f, "prod", sha, "")
	ev["deployment"].(map[string]any)["id"] = json.Number(fmt.Sprint(id))
	r.webhook("deployment_protection_rule", ev)
	r.settle()
}

// entries are what the commit's changes keep for the run, each "<app> <answer> <delivered>".
func (r *ruleRig) entries(sha string) string {
	r.t.Helper()
	var out []string
	for _, row := range r.forHead(sha) {
		c, err := gate.FromRecord(row.Record)
		if err != nil {
			r.t.Fatal(err)
		}
		for _, d := range c.Deployments {
			a := "waiting"
			if d.Answer != nil {
				a = *d.Answer
			}
			out = append(out, fmt.Sprintf("%s %s %v", c.App, a, d.Delivered))
		}
	}
	return strings.Join(out, ", ")
}

func (r *ruleRig) closedRecords(want int) {
	r.t.Helper()
	n := 0
	for _, rec := range r.records(r.t, "deploy.request") {
		if s, _ := rec["result"].(string); strings.Contains(s, "is closed and not answered") {
			n++
		}
	}
	if n != want {
		r.t.Fatalf("%d records of a closed request, want %d", n, want)
	}
}

func TestARunThatIsRunAgainIsAnsweredAgain(t *testing.T) {
	r := newRuleRig(t)
	r.registerAs(gate.StateCleared, imageBump, nil)
	r.request(dhead, 1001)
	r.posted("approved: Cleared by policy")
	r.request(dhead, 1001) // the same event again
	r.posted("approved: Cleared by policy")
	r.request(dhead, 1002)
	r.posted("approved: Cleared by policy", "approved: Cleared by policy")
	r.ruleRecords("deploy.answer", "allow <nil> gate-api", "allow <nil> gate-api")
	r.closedRecords(0) // GitHub had taken the first
	r.deploy(dhead)    // no id: the run was answered
	r.posted("approved: Cleared by policy", "approved: Cleared by policy")
}

func TestWithoutADeploymentIdARunIsAnsweredOnce(t *testing.T) {
	r := newRuleRig(t)
	r.registerAs(gate.StateCleared, imageBump, nil)
	r.deploy(dhead)
	r.deploy(dhead)
	r.posted("approved: Cleared by policy")
}

// An approval that GitHub has not taken is not sent for the next request: that one is judged on the changes as they are now.
func TestANewRequestClosesTheOlderOneAndIsJudgedAfresh(t *testing.T) {
	r := newRuleRig(t)
	r.registerAs(gate.StateCleared, imageBump, nil)
	r.fail(true)
	r.request(dhead, 1001)
	if got := r.entries(dhead); got != "gate-api approved false" {
		t.Fatal(got)
	}
	held := r.registerAs(gate.StateHolding, replicas, web(nil))
	r.request(dhead, 1002)
	if got := r.entries(dhead); got != "web waiting false" {
		t.Fatal(got)
	}
	r.closedRecords(1)
	r.fail(false)
	r.settle()
	r.posted()
	r.request(dhead, 1001) // the older event, delivered late: nothing opens, nothing closes, nothing is sent
	r.posted()
	r.closedRecords(1)
	if got := r.entries(dhead); got != "web waiting false" {
		t.Fatal(got)
	}
	r.clear(held.ID)
	r.posted("approved: Cleared: ")
	r.request(dhead, 1001)
	r.posted("approved: Cleared: ")
}

// A run that was rejected and is run again after a newer change was cleared is approved, and the other way round.
func TestARunAgainDoesNotCopyTheEarlierAnswer(t *testing.T) {
	r := newRuleRig(t)
	held := r.registerAs(gate.StateHolding, replicas, nil)
	r.request(dhead, 1001)
	r.deny(held.ID)
	r.posted("waiting: Held", "rejected: denied by user:erin")
	r.registerAs(gate.StateCleared, imageBump, map[string]any{"pr": 8})
	r.request(dhead, 1002)
	r.posted("waiting: Held", "rejected: denied by user:erin", "approved: Cleared")
}

func TestTwoJobsOfOneRunWithOneEnvironmentBothGetAnAnswer(t *testing.T) {
	t.Run("both wait", func(t *testing.T) {
		r := newRuleRig(t)
		held := r.registerAs(gate.StateHolding, replicas, nil)
		r.request(dhead, 1001)
		r.request(dhead, 1002)
		r.posted("waiting: Held", "waiting: Held")
		r.closedRecords(1)
		r.clear(held.ID) // one answer: it names the run and the environment, so it is for both
		r.posted("waiting: Held", "waiting: Held", "approved: Cleared by people")
	})
	t.Run("the second waits after GitHub took an approval", func(t *testing.T) {
		r := newRuleRig(t)
		r.registerAs(gate.StateCleared, imageBump, nil)
		r.request(dhead, 1001)
		r.posted("approved: Cleared by policy")
		held := r.registerAs(gate.StateHolding, replicas, web(nil))
		r.request(dhead, 1002)
		r.posted("approved: Cleared by policy") // no "waiting" after it
		r.request(dhead, 1001)                  // the first job's event again
		r.posted("approved: Cleared by policy")
		r.clear(held.ID)
		r.posted("approved: Cleared by policy", "approved: Cleared: ")
	})
}

// An approval that GitHub did not take is judged again before it is sent.
func TestAnApprovalNotTakenIsJudgedAgainBeforeItIsSent(t *testing.T) {
	withdrawn := func(r *ruleRig, want ...string) {
		r.t.Helper()
		var got []string
		for _, rec := range r.records(r.t, "deploy.request") {
			if s, _ := rec["result"].(string); strings.Contains(s, "the approval that GitHub had not taken is withdrawn; now ") {
				got = append(got, fmt.Sprintf("%v %s", rec["app"], s[strings.LastIndex(s, " ")+1:]))
			}
		}
		if strings.Join(got, ", ") != strings.Join(want, ", ") {
			r.t.Fatalf("withdrawn: %q, want %q", got, want)
		}
	}
	refused := func(t *testing.T) *ruleRig {
		r := newRuleRig(t)
		r.registerAs(gate.StateCleared, imageBump, nil)
		r.fail(true)
		r.request(dhead, 1001)
		if got := r.entries(dhead); got != "gate-api approved false" {
			t.Fatal(got)
		}
		return r
	}
	t.Run("still right", func(t *testing.T) {
		r := refused(t)
		r.fail(false)
		r.settle()
		r.posted("approved: Cleared by policy")
		withdrawn(r)
	})
	t.Run("another change was denied", func(t *testing.T) {
		r := refused(t)
		r.deny(r.registerAs(gate.StateHolding, replicas, web(nil)).ID)
		r.fail(false)
		r.settle()
		r.posted("rejected: web on hangar-prod: denied by user:erin")
		withdrawn(r, "web rejected")
		r.settle()
		r.posted("rejected: web on hangar-prod: denied by user:erin")
	})
	t.Run("another change holds", func(t *testing.T) {
		r := refused(t)
		held := r.registerAs(gate.StateHolding, replicas, web(nil))
		r.fail(false)
		r.settle()
		r.posted()
		withdrawn(r, "web waiting")
		if got := r.entries(dhead); got != "web waiting false" {
			t.Fatal(got)
		}
		r.request(dhead, 1001) // the same event again finds the entry where it is now
		r.posted("waiting: Held for people: 1 of 2 changes")
		r.closedRecords(0)
		r.clear(held.ID)
		r.posted("waiting: Held for people: 1 of 2 changes", "approved: Cleared: ")
	})
	t.Run("it stood on another commit's change", func(t *testing.T) {
		r := newRuleRig(t)
		r.pushClearedTree()
		r.fail(true)
		r.request(mergeHead, 1001)
		held := r.registerAs(gate.StateHolding, replicas, web(map[string]any{"pr": 0, "head": mergeHead}))
		r.fail(false)
		r.settle()
		r.posted()
		if a, b := r.entries(dhead), r.entries(mergeHead); a != "" || b != "web waiting false" {
			t.Fatal(a, b)
		}
		r.clear(held.ID)
		r.posted("approved: Cleared: ")
	})
	t.Run("GitHub took it", func(t *testing.T) {
		r := newRuleRig(t)
		r.registerAs(gate.StateCleared, imageBump, nil)
		r.request(dhead, 1001)
		r.registerAs(gate.StateHolding, replicas, web(nil))
		r.settle()
		r.posted("approved: Cleared by policy")
		withdrawn(r)
		if got := r.entries(dhead); got != "gate-api approved true" {
			t.Fatal(got)
		}
	})
}
