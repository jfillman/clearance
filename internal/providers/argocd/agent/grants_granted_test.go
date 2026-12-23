package agent_test

import (
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"slices"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

func (c *fakeCore) lastGranted() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.granted) == 0 {
		return nil
	}
	return c.granted[len(c.granted)-1]
}

// CF-38: after a grant pass the agent tells the core which cleared changes an active grant lists, and the core's answer
// (a change held or cleared and not yet granted) shortens the next pass's wait.
func TestGrantPassReportsTheGrantedChanges(t *testing.T) {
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
	// ch2 is the active grant of app-a, ch1 is carried (its deployment hash differs, its configmap hash is ch2's), ch3 is active in its own namespace.
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1, ch2, ch3}) {
		t.Errorf("reported granted: %v", got)
	}
	// The same feed again reports the same set (one call a pass; the core keeps the newest).
	if err := w.sync(); err != nil || len(w.core.granted) != 2 || !slices.Equal(w.core.granted[0], w.core.granted[1]) {
		t.Errorf("a repeat: %v %v", err, w.core.granted)
	}
}

// A change whose objects no active grant lists is not reported: its grant is not written yet.
func TestAChangeNoActiveGrantListsIsNotReported(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")))}
	w.feeds.publish()
	w.kube.failName = map[string]bool{ch1: true}
	_ = w.sync()
	if got := w.core.lastGranted(); got == nil || len(got) != 0 {
		t.Errorf("a change with no grant in the cluster was reported granted: %v", got)
	}
	w.kube.failName = nil
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if got := w.core.lastGranted(); !slices.Equal(got, []string{ch1}) {
		t.Errorf("once its grant is written: %v", got)
	}
}

func TestACoreThatHoldsOrAwaitsAGrantSpeedsUpThePass(t *testing.T) {
	w := newWorld(t)
	if got := w.a.GrantDelay(); got != 30*time.Second {
		t.Fatalf("idle delay %v", got)
	}
	w.feeds.publish()
	w.core.grantAnswer = client.GrantReportResult{Holding: 1}
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if got := w.a.GrantDelay(); got != 5*time.Second {
		t.Errorf("a held change: delay %v, want the fast interval", got)
	}
	w.core.grantAnswer = client.GrantReportResult{Pending: []string{ch1}}
	_ = w.sync()
	if got := w.a.GrantDelay(); got != 5*time.Second {
		t.Errorf("a cleared change not yet granted: delay %v", got)
	}
	w.core.grantAnswer = client.GrantReportResult{}
	_ = w.sync()
	if got := w.a.GrantDelay(); got != 30*time.Second {
		t.Errorf("nothing waits: delay %v", got)
	}
}

// A core that refuses the report (the principal has no protection entry) fails the pass visibly and leaves the grants written.
func TestARefusedGrantedReportLeavesTheGrants(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")))}
	w.feeds.publish()
	w.core.grantRefused = &client.APIError{Op: "reportGranted", Status: 403, Message: "no"}
	if err := w.sync(); err == nil {
		t.Error("a refused report is not reported as success")
	}
	if !w.grant("app-a", ch1).Active() {
		t.Error("the grant was not written")
	}
}

// A namespace with two active grants (a flip that could not deactivate the old one) grants nothing: admission wants both to pass.
func TestTwoActiveGrantsInANamespaceGrantNothing(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	claims := []token.Claims{claim(w.feeds, ch1, "app-a", t0.Add(-time.Minute), deploy("web", hex("a")))}
	w.feeds.claims = claims
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	g := w.grant("app-a", ch1)
	other := g
	other.Name = ch2
	cs := []*token.Claims{&claims[0]}
	if got := agent.GrantedIDs(cs, []agent.Grant{g}, t0); len(got) != 1 {
		t.Fatalf("one active grant: %v", got)
	}
	if got := agent.GrantedIDs(cs, []agent.Grant{g, other}, t0); len(got) != 0 {
		t.Errorf("two active grants in a namespace: %v", got)
	}
}
