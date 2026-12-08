package agent_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// releasedWorld has web-prod gated by the rule, then released by an exemption the core took (its pair removed from the
// report), with the exemption still in the file. Revoking it (the core now refuses the request) makes the rule gate it again.
func releasedWorld(t *testing.T) *ruleWorld {
	w := newRuleWorld(t, tenantsRule)
	w.addApp("web-prod", "app-web-prod", nil)
	w.mustReconcile()
	w.writeRule(exemptRule(t0.Add(30 * 24 * time.Hour).Format(time.RFC3339)))
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	if w.isSwitched("web-prod") {
		t.Fatal("setup: released")
	}
	return w
}

func revoke(w *ruleWorld) {
	w.core.exempt = func(state, env string) error {
		if state == "requested" {
			return &client.APIError{Op: "record", Status: 409, Message: "refused: static: protected"}
		}
		return nil
	}
}

// CF-4: the core answers (it refuses the report with a 4xx), so it is reachable: the re-gated Application waits for the
// core to take its pair, like every other switch.
func TestAReGatedApplicationWaitsWhenTheCoreRefusesItsPair(t *testing.T) {
	w := releasedWorld(t)
	revoke(w)
	w.core.refuse = func(*client.ProtectionRequest) error {
		return &client.APIError{Op: "reportProtection", Status: 400, Message: "refused for the test"}
	}
	for i := 0; i < 3; i++ {
		w.clock.add(11 * time.Minute)
		_ = w.reconcile()
		if w.isSwitched("web-prod") {
			t.Fatalf("pass %d: switched while the core has not taken its pair", i)
		}
	}
	if st := w.status()["argocd-apps/web-prod"]; !strings.HasPrefix(st, "waiting for the core to take its pair") {
		t.Fatalf("status: %q", st)
	}
	w.core.refuse = nil
	w.clock.add(11 * time.Minute)
	_ = w.reconcile()
	if !w.isSwitched("web-prod") {
		t.Fatalf("switched once the core holds the pair: %v", w.status())
	}
	if !w.core.heldHas("web", "prod") {
		t.Fatal("the core holds the pair")
	}
}

// A 5xx is not an answer the plugin can use (an unhealthy core cannot take a registration either): the core counts as
// unreachable, and the re-gate switches at once.
func TestAReGatedApplicationIsSwitchedAtOnceWhenTheCoreAnswersWithAServerError(t *testing.T) {
	w := releasedWorld(t)
	revoke(w)
	w.core.refuse = func(*client.ProtectionRequest) error {
		return &client.APIError{Op: "reportProtection", Status: 503, Message: "busy"}
	}
	w.clock.add(11 * time.Minute)
	_ = w.reconcile()
	if !w.isSwitched("web-prod") {
		t.Fatal("not switched while the core answers with a server error")
	}
}

// CF-4: the core is up and takes reports, but the 5,000-pair cap leaves the target pair out: not switched until there is room.
func TestAReGatedApplicationWaitsWhenTheCapLeavesItsPairOut(t *testing.T) {
	old := agent.SetMaxReportPairs(1)
	defer agent.SetMaxReportPairs(old)
	w := releasedWorld(t)
	w.addApp("other-prod", "app-other-prod", nil) // the rule gates it; its pair takes the only slot
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	if !w.isSwitched("other-prod") {
		t.Fatal("setup: the other Application holds the slot")
	}
	revoke(w)
	for i := 0; i < 2; i++ {
		w.clock.add(11 * time.Minute)
		_ = w.reconcile()
		if w.isSwitched("web-prod") || w.core.heldHas("web", "prod") {
			t.Fatalf("pass %d: switched, or its pair held, with no room for it", i)
		}
	}
	// The other Application goes: there is room.
	for i := range w.kube.apps {
		if w.kube.apps[i].Name == "other-prod" {
			w.kube.apps = append(w.kube.apps[:i], w.kube.apps[i+1:]...)
			break
		}
	}
	for i := 0; i < 4 && !w.isSwitched("web-prod"); i++ {
		w.clock.add(11 * time.Minute)
		_ = w.reconcile()
	}
	if !w.isSwitched("web-prod") || !w.core.heldHas("web", "prod") {
		t.Fatalf("switched once the core holds its pair: %v", w.status())
	}
}

// CF-4: the core is up and takes the report: the Application is switched in the same pass.
func TestAReGatedApplicationIsSwitchedAtOnceWhenTheCoreTakesItsPair(t *testing.T) {
	w := releasedWorld(t)
	revoke(w)
	w.clock.add(11 * time.Minute)
	_ = w.reconcile()
	if !w.isSwitched("web-prod") || !w.core.heldHas("web", "prod") {
		t.Fatalf("gated again in the pass, the core holds the pair: %v", w.status())
	}
}

// CF-4: a call that runs out of its deadline (the exemption recheck's) is a core that did not answer; only the agent's own
// cancellation leaves the note as it was.
func TestACoreCallThatRunsOutOfTimeCountsAsUnanswered(t *testing.T) {
	w := releasedWorld(t)
	if !agent.CoreAnswered(w.a) {
		t.Fatal("setup: the core answered")
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	agent.NoteCoreCall(w.a, ctx, ctx.Err())
	if !agent.CoreAnswered(w.a) {
		t.Fatal("the agent's own cancellation changed the note")
	}
	dctx, dcancel := context.WithTimeout(bg, time.Nanosecond)
	defer dcancel()
	<-dctx.Done()
	agent.NoteCoreCall(w.a, dctx, dctx.Err())
	if agent.CoreAnswered(w.a) {
		t.Fatal("a deadline left the core marked reachable")
	}
	agent.NoteCoreCall(w.a, bg, &client.APIError{Op: "x", Status: 429})
	if !agent.CoreAnswered(w.a) {
		t.Fatal("a 429 is an answer")
	}
}

// CF-4: only a 2xx or 4xx is an answer; a redirect (the feeds do not follow one) and a 5xx are not.
func TestOnlyA2xxOr4xxCountsAsTheCoreAnswering(t *testing.T) {
	w := releasedWorld(t)
	for status, want := range map[int]bool{204: true, 302: false, 304: false, 400: true, 404: true, 429: true, 500: false, 503: false} {
		agent.NoteCoreCall(w.a, bg, nil)
		agent.NoteCoreCall(w.a, bg, &client.APIError{Op: "x", Status: status})
		if got := agent.CoreAnswered(w.a); got != want {
			t.Errorf("HTTP %d: answered = %v, want %v", status, got, want)
		}
		agent.NoteCoreCall(w.a, bg, &client.APIError{Op: "x", Status: 503})
		agent.NoteCoreCall(w.a, bg, &client.APIError{Op: "x", Status: status})
		if got := agent.CoreAnswered(w.a); got != want {
			t.Errorf("HTTP %d after a 503: answered = %v, want %v", status, got, want)
		}
	}
}

var _ = errors.New
