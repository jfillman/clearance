package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// CF-1: a pair the plugin still carries never drops out of the agent's report. These tests put the pairs the agent's
// report holds into a real gate (the core's own ProtectsApp decides) and register changes under them.

// gateHolding is a gate whose protected list names nothing the tests use, so only the agent's reported pairs protect.
type gateHolding struct {
	svc *gate.Service
	st  store.Store
	ctx context.Context
	n   int // registrations so far: each probe gets its own PR, so its change ID is its own
}

func newGateHolding(t *testing.T) *gateHolding {
	st := memory.New()
	svc := gate.NewService(gate.Config{Verifiers: []string{"app-*-cicd/pipeline-runner"}, Protected: []string{"hangar-none/*"}}, st, func() time.Time { return t0 })
	return &gateHolding{svc: svc, st: st, ctx: context.Background()}
}

// take stores what the core holds now (the fake core's last report), as the route does.
func (g *gateHolding) take(t *testing.T, w *optWorld) {
	t.Helper()
	pairs := []map[string]string{}
	for _, p := range w.core.held {
		pairs = append(pairs, map[string]string{"app": p.App, "env": p.Env})
	}
	doc, _ := json.Marshal(pairs)
	err := g.st.Atomic(g.ctx, func(tx store.Tx) error {
		return tx.PutProtection(g.ctx, store.ProtectionSet{Cluster: "hangar-prod", Digest: "d", Doc: doc})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// register registers a change for app/env the way the plugin's verifier does.
func (g *gateHolding) register(t *testing.T, app, env, tree string) *gate.Change {
	t.Helper()
	g.n++
	body := map[string]any{"app": app, "env": env, "cluster": "hangar-prod", "repo": "example/gitops-" + app,
		"pr": json.Number(fmt.Sprint(6 + g.n)), "head": strings.Repeat("a", 40), "base": strings.Repeat("b", 40), "proposer": "user:dana",
		"proposerKind": "person", "owner": "group:default/team", "protected": true, "treeDigest": tree,
		"paths": []any{"hangar-prod/" + env + "/release.yaml"}, "linesChanged": json.Number("4"),
		"objects": []any{},
		"checks":  map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok", "admission": "pass"}}
	c, err := g.svc.Register(g.ctx, authn.Principal{ID: "app-" + app + "-cicd/pipeline-runner"}, body)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (g *gateHolding) mustProtect(t *testing.T, w *optWorld, app, env, when string) *gate.Change {
	t.Helper()
	g.take(t, w)
	c := g.register(t, app, env, hex("c"))
	if !c.Protected {
		t.Errorf("%s: a change under %s/%s was not protected (tier %d, reasons %v)", when, app, env, c.Tier, c.Reasons)
	}
	for _, r := range c.Reasons {
		if r.Rule == "unprotected" {
			t.Errorf("%s: a change under %s/%s was cleared as unprotected: %v", when, app, env, c.Reasons)
		}
	}
	return c
}

func heldPairs(w *optWorld) string {
	var out []string
	for _, p := range w.core.held {
		out = append(out, p.App+"/"+p.Env)
	}
	return strings.Join(out, ",")
}

// switchedWeb is a prod namespace with one Application, switched to the plugin and reported as web/prod.
func switchedWeb(t *testing.T) *optWorld {
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.addApp("web-prod", "app-a", protect())
	w.mustReconcile()
	if !w.isSwitched("web-prod") || heldPairs(w) != "web/prod" {
		t.Fatalf("setup: switched %v, held %q", w.isSwitched("web-prod"), heldPairs(w))
	}
	return w
}

func setLabel(w *optWorld, name, key, v string) {
	for i := range w.kube.apps {
		if w.kube.apps[i].Name == name {
			m := map[string]string{}
			for a, b := range w.kube.apps[i].Labels {
				m[a] = b
			}
			m[key] = v
			w.kube.apps[i].Labels = m
		}
	}
}

// An Application whose own env label now disagrees with its namespace's is blocked and not rewritten: the plugin still
// registers under the old pair, so the old pair stays in every report.
func TestABlockedRelabelKeepsThePairThePluginStillCarries(t *testing.T) {
	g := newGateHolding(t)
	w := switchedWeb(t)
	g.mustProtect(t, w, "web", "prod", "before the relabel")

	setLabel(w, "web-prod", agent.LabelAppEnv, "dev") // disagrees with the namespace's prod
	for i := 0; i < 3; i++ {                          // a removal is debounced a minute and a heartbeat is five: go past both
		w.clock.add(6 * time.Minute)
		_ = w.reconcile()
		if _, p := w.plugin("web-prod"); p["env"] != "prod" {
			t.Fatalf("a blocked Application was rewritten: %v", p)
		}
		if heldPairs(w) != "web/prod" {
			t.Fatalf("pass %d: the core holds %q, the plugin still registers under web/prod", i, heldPairs(w))
		}
		g.mustProtect(t, w, "web", "prod", "after the relabel")
	}
}

// The same, across an agent restart that has lost its state: the pair is read back from the plugin source on the
// Application, not remembered.
func TestTheCarriedPairSurvivesARestartThatLostTheAgentsState(t *testing.T) {
	g := newGateHolding(t)
	w := switchedWeb(t)
	setLabel(w, "web-prod", agent.LabelAppEnv, "dev")
	delete(w.kube.data, "clearance-system/clearance-argocd-agent-state")
	w.a = w.restart()
	before := len(w.core.reports)
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if len(w.core.reports) == before || strings.Join(lastReport(w), ",") != "web/prod" {
		t.Fatalf("the restarted agent reports %v, want web/prod read back from the Application", lastReport(w))
	}
	if heldPairs(w) != "web/prod" {
		t.Fatalf("after the restart the core holds %q", heldPairs(w))
	}
	g.mustProtect(t, w, "web", "prod", "after the restart")
}

// A relabel that completes: the namespace and the Application agree on the new environment. The new pair is held before
// the rewrite; the old one leaves only after the rewrite has been read back.
func TestACompletedRelabelDropsTheOldPairOnlyAfterTheRewriteIsObserved(t *testing.T) {
	g := newGateHolding(t)
	w := switchedWeb(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "staging"}
	setLabel(w, "web-prod", agent.LabelAppEnv, "staging")

	// The core does not take the report: the rewrite waits, and the old pair is the only one anyone can register under.
	w.core.reportDown = true
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if _, p := w.plugin("web-prod"); p["env"] != "prod" {
		t.Fatalf("rewritten before the core held the new pair: %v", p)
	}
	g.mustProtect(t, w, "web", "prod", "report down")
	w.core.reportDown = false

	// The report goes through: both pairs, then the rewrite lands in the same pass.
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if _, p := w.plugin("web-prod"); p["env"] != "staging" {
		t.Fatalf("not rewritten: %v", p)
	}
	if heldPairs(w) != "web/prod,web/staging" {
		t.Fatalf("until the rewrite is observed the core holds both pairs: %q", heldPairs(w))
	}
	g.mustProtect(t, w, "web", "prod", "rewrite written, not yet read back")
	g.mustProtect(t, w, "web", "staging", "rewrite written, not yet read back")

	// The next pass reads the rewrite back: the old pair leaves, the new one is held throughout.
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if heldPairs(w) != "web/staging" {
		t.Fatalf("after the rewrite was observed the core holds %q", heldPairs(w))
	}
	g.mustProtect(t, w, "web", "staging", "after the old pair left")
	if r := w.core.reports[len(w.core.reports)-1]; !strings.Contains(r.Reason, "no Application carries the pair any more (web/prod)") || strings.Contains(r.Reason, "read back") {
		t.Errorf("the removal's reason: %q", r.Reason)
	}
}

// A deleted Application makes no pair: once it is gone no render can register under it, so its pair leaves.
func TestADeletedApplicationsPairLeavesTheReport(t *testing.T) {
	w := switchedWeb(t)
	w.kube.apps = nil
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if heldPairs(w) != "" {
		t.Fatalf("a deleted Application's pair stays: %q", heldPairs(w))
	}
}

// An outcome posted after the relabel is filed under the pair the change was registered under, and attaches to it.
func TestAnOutcomeAfterARelabelAttachesToTheChangeItAnswers(t *testing.T) {
	g := newGateHolding(t)
	w := switchedWeb(t)
	c := g.mustProtect(t, w, "web", "prod", "before the relabel")
	setLabel(w, "web-prod", agent.LabelAppEnv, "dev")
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()

	tree := hex("c")
	d, _ := stamped(t, "Deployment", "web", "app-a", "web-prod", c.ID, tree)
	w.kube.objs["app-a"] = []agent.ObjectDetail{d}
	app := w.app("web-prod")
	app.UID, app.SyncState, app.Health, app.Revisions, app.Op = "uid-1", "Synced", "Healthy", []string{"abc123"}, succeeded("2026-11-07T12:00:00Z")
	req, err := w.a.OutcomeRecord(bg, app)
	if err != nil {
		t.Fatal(err)
	}
	if *req.Record.App != "web" || req.Record.Destination["environment"] != "prod" {
		t.Fatalf("the outcome is filed under %v/%v, the change was registered under web/prod", *req.Record.App, req.Record.Destination["environment"])
	}
	raw, _ := json.Marshal(req.Record)
	ev := store.Event{"ts": "2026-11-07T12:00:01Z", "tool": "deploy.outcome", "boundary": "deployment", "principal": "p",
		"decision": nil, "tier": nil, "task_id": nil, "session": nil, "parent": nil, "agent": nil, "rule": nil, "args_sha256": nil}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		ev[k] = v
	}
	rec, err := g.svc.RecordOutcome(g.ctx, ev, evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if rec["unattached"] != nil {
		t.Fatalf("the outcome did not attach: %v", rec["unattached"])
	}
	row, _ := g.st.Change(g.ctx, c.ID)
	var got gate.Change
	_ = json.Unmarshal(row.Record, &got)
	if got.Outcome == nil {
		t.Fatal("the change has no outcome")
	}
}

func pluginSrc(app, env string) string {
	return `{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/x","plugin":{"name":"clearance","parameters":[{"name":"app","string":"` + app + `"},{"name":"env","string":"` + env + `"},{"name":"cluster","string":"hangar-prod"}]}}`
}

// An Application with two plugin sources renders under each source's own pair: blocked, both stay reported and protected.
func TestEveryPluginSourceOfABlockedApplicationKeepsItsPair(t *testing.T) {
	g := newGateHolding(t)
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	a := w.addApp("web-prod", "app-a", protect(), pluginSrc("web", "prod"), pluginSrc("web-worker", "prod"))
	a.Labels[agent.LabelAppEnv] = "dev" // disagrees with the namespace: blocked, never rewritten
	w.mustReconcile()
	if heldPairs(w) != "web-worker/prod,web/prod" && heldPairs(w) != "web/prod,web-worker/prod" {
		t.Fatalf("the core holds %q", heldPairs(w))
	}
	g.mustProtect(t, w, "web", "prod", "first source")
	g.mustProtect(t, w, "web-worker", "prod", "second source")
}

// A plugin source with an empty or invalid app or env names no pair: the plugin refuses to run on it (cmp/config.go validate),
// so nothing is registered under it and there is no fallback to carry.
func TestAPluginSourceWithoutAValidPairCarriesNone(t *testing.T) {
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	a := w.addApp("web-prod", "app-a", protect(), pluginSrc("web", ""))
	a.Labels[agent.LabelAppEnv] = "dev"
	w.mustReconcile()
	if heldPairs(w) != "" {
		t.Fatalf("a pair the plugin cannot register under was reported: %q", heldPairs(w))
	}
}

// Deleting web/prod while web/staging remains is not told apart from a move: the reason makes no claim about a rewrite.
func TestARemovalReasonDoesNotClaimAMoveItCannotSee(t *testing.T) {
	w := switchedWeb(t)
	w.addApp("web-staging", "app-b", protect())
	w.kube.ns["app-b"] = map[string]string{agent.LabelEnvironment: "staging"}
	setLabel(w, "web-staging", agent.LabelAppName, "web")
	setLabel(w, "web-staging", agent.LabelAppEnv, "staging")
	w.clock.add(6 * time.Minute)
	w.mustReconcile()
	w.clock.add(6 * time.Minute)
	w.mustReconcile()
	if heldPairs(w) != "web/prod,web/staging" {
		t.Fatalf("setup: %q", heldPairs(w))
	}
	for i := range w.kube.apps {
		if w.kube.apps[i].Name == "web-prod" {
			w.kube.apps = append(w.kube.apps[:i], w.kube.apps[i+1:]...)
			break
		}
	}
	w.clock.add(6 * time.Minute)
	w.mustReconcile()
	r := w.core.reports[len(w.core.reports)-1]
	if heldPairs(w) != "web/staging" || strings.Contains(r.Reason, "read back") || strings.Contains(r.Reason, "moved") ||
		!strings.Contains(r.Reason, "no Application carries the pair any more (web/prod)") {
		t.Fatalf("held %q, reason %q", heldPairs(w), r.Reason)
	}
}

// A switched Application whose plugin source carries no pair the core could hold is not rewritten to its target pair until
// the core holds that pair.
func TestARewriteFromNoValidPairWaitsForTheCore(t *testing.T) {
	g := newGateHolding(t)
	w := switchedWeb(t)
	for i := range w.kube.apps { // the plugin's env parameter is emptied by hand
		if w.kube.apps[i].Name == "web-prod" {
			w.kube.apps[i].Source = json.RawMessage(strings.Replace(string(w.kube.apps[i].Source), `"string":"prod"`, `"string":""`, 1))
		}
	}
	if _, p := w.plugin("web-prod"); p["env"] != "" {
		t.Fatalf("setup: %v", p)
	}
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "staging"}
	setLabel(w, "web-prod", agent.LabelAppEnv, "staging")
	w.core.reportDown = true
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if _, p := w.plugin("web-prod"); p["env"] != "" {
		t.Fatalf("rewritten to web/staging before the core held it: %v", p)
	}
	w.core.reportDown = false
	w.clock.add(6 * time.Minute)
	w.mustReconcile()
	if _, p := w.plugin("web-prod"); p["env"] != "staging" {
		t.Fatalf("not rewritten once the core held the pair: %v", p)
	}
	g.mustProtect(t, w, "web", "staging", "after the rewrite")
}

// The re-gate of an exempted Application switches at once; with the core reachable its pair is held when it does.
func TestAReGatedApplicationsPairIsHeldWhenItIsSwitched(t *testing.T) {
	w := newRuleWorld(t, tenantsRule)
	w.addApp("web-prod", "app-web-prod", nil)
	w.mustReconcile()
	w.writeRule(exemptRule(t0.Add(30 * 24 * time.Hour).Format(time.RFC3339)))
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	if w.isSwitched("web-prod") || len(w.core.held) != 0 {
		t.Fatalf("setup: switched %v, held %v", w.isSwitched("web-prod"), w.core.held)
	}
	w.clock.add(31 * 24 * time.Hour)
	w.mustReconcile()
	if !w.isSwitched("web-prod") || len(w.core.held) != 1 || w.core.held[0].App != "web" {
		t.Fatalf("re-gated: switched %v, the core holds %v", w.isSwitched("web-prod"), w.core.held)
	}
}

// An Application relabelled to another app still exists: once the rewrite is read back the removal must not say it was deleted.
func TestAnAppNameChangeIsNotReportedAsADeletion(t *testing.T) {
	w := switchedWeb(t)
	setLabel(w, "web-prod", agent.LabelAppName, "api")
	for i := 0; i < 3; i++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
	}
	if heldPairs(w) != "api/prod" {
		t.Fatalf("the core holds %q", heldPairs(w))
	}
	var removal string
	for _, r := range w.core.reports {
		if strings.Contains(r.Reason, "web/prod") {
			removal = r.Reason
		}
	}
	if removal == "" || strings.Contains(removal, "deleted") || !strings.Contains(removal, "no Application carries the pair any more (web/prod)") {
		t.Fatalf("removal reason %q", removal)
	}
}

// The agent's cap is the core's.
func TestTheReportCapIsTheCores(t *testing.T) {
	if agent.DefaultMaxReportPairs != gate.MaxProtectedPairs {
		t.Fatalf("agent %d, core %d", agent.DefaultMaxReportPairs, gate.MaxProtectedPairs)
	}
}

// A relabel of more Applications than the report can hold twice over (their old pairs and their new ones) moves in batches:
// no report passes the cap, every old pair stays held until its rewrite is read back, and every rewrite waits for the core.
func TestABulkRelabelAboveTheCapMovesInBatches(t *testing.T) {
	old := agent.SetMaxReportPairs(10)
	defer agent.SetMaxReportPairs(old)
	g := newGateHolding(t)
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	const n = 8
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("w%d", i)
		w.addApp(names[i]+"-prod", "app-a", protect())
	}
	w.mustReconcile()
	for _, nm := range names {
		if !w.isSwitched(nm + "-prod") {
			t.Fatalf("setup: %s not switched", nm)
		}
	}
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "staging"}
	for _, nm := range names {
		setLabel(w, nm+"-prod", agent.LabelAppEnv, "staging")
	}
	done := func() bool {
		for _, nm := range names {
			if _, p := w.plugin(nm + "-prod"); p["env"] != "staging" {
				return false
			}
		}
		return true
	}
	for pass := 0; pass < 20 && !(done() && heldN(w) == n); pass++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
		if r := w.core.reports[len(w.core.reports)-1]; len(r.Pairs) > 10 {
			t.Fatalf("pass %d: a report of %d pairs passes the cap of 10", pass, len(r.Pairs))
		}
		// 8 carried pairs under a cap of 10 leave room for 2 targets a pass: that is a batch, not a stall.
		var st map[string]string
		_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
		if got := st["core/protection-cap"]; got != "" {
			t.Fatalf("pass %d: a batch where some targets fit is reported as a stall: %q", pass, got)
		}
		g.take(t, w)
		for _, nm := range names {
			_, p := w.plugin(nm + "-prod")
			if c := g.register(t, nm, p["env"], hex("c")); !c.Protected {
				t.Fatalf("pass %d: a change under %s/%s was not protected", pass, nm, p["env"])
			}
		}
	}
	if !done() || heldN(w) != n {
		t.Fatalf("the relabel did not complete: done %v, held %q", done(), heldPairs(w))
	}
	for _, p := range w.core.held {
		if p.Env != "staging" {
			t.Fatalf("an old pair is still held: %q", heldPairs(w))
		}
	}
}

func heldN(w *optWorld) int { return len(w.core.held) }

// Carried pairs that fill the cap leave no room for a target: nothing is rewritten, no carried pair is dropped, no report
// passes the cap, every change under the current pairs stays protected, and the stall is surfaced in the agent's status.
func TestACarriedSetThatFillsTheCapStallsTheRelabelAndSaysSo(t *testing.T) {
	old := agent.SetMaxReportPairs(6)
	defer agent.SetMaxReportPairs(old)
	g := newGateHolding(t)
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	const n = 6
	var names []string
	for i := 0; i < n; i++ {
		names = append(names, fmt.Sprintf("w%d", i))
		w.addApp(names[i]+"-prod", "app-a", protect())
	}
	w.mustReconcile()
	if heldN(w) != n {
		t.Fatalf("setup: the core holds %q", heldPairs(w))
	}
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "staging"}
	for _, nm := range names {
		setLabel(w, nm+"-prod", agent.LabelAppEnv, "staging")
	}
	for pass := 0; pass < 4; pass++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
		for _, r := range w.core.reports {
			if len(r.Pairs) > 6 {
				t.Fatalf("a report of %d pairs passes the cap of 6", len(r.Pairs))
			}
		}
		g.take(t, w)
		for _, nm := range names {
			if _, p := w.plugin(nm + "-prod"); p["env"] != "prod" {
				t.Fatalf("pass %d: %s was rewritten with no room in the report: %v", pass, nm, p)
			}
			if c := g.register(t, nm, "prod", hex("c")); !c.Protected {
				t.Fatalf("pass %d: a change under %s/prod was not protected", pass, nm)
			}
		}
	}
	var st map[string]string
	_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
	if got := st["core/protection-cap"]; !strings.Contains(got, "full of pairs the plugin sources still carry (6 of the core's cap of 6)") || !strings.Contains(got, "6 more wait") {
		t.Fatalf("the stall is not surfaced: %q", got)
	}
}

// A full report is not a stall when an Application moves to a pair another Application already carries: that rewrite
// needs no room, and once it is read back its old pair leaves and makes room for the next target.
func TestAMoveToAPairAlreadyCarriedIsNotAStall(t *testing.T) {
	old := agent.SetMaxReportPairs(2)
	defer agent.SetMaxReportPairs(old)
	g := newGateHolding(t)
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.addApp("a-prod", "app-a", protect())
	w.addApp("b-prod", "app-a", protect())
	w.mustReconcile()
	if heldPairs(w) != "a/prod,b/prod" {
		t.Fatalf("setup: the core holds %q", heldPairs(w))
	}
	setLabel(w, "a-prod", agent.LabelAppName, "b") // to b/prod, which b-prod carries: needs no room
	setLabel(w, "b-prod", agent.LabelAppName, "c") // to c/prod, which waits for room
	for pass := 0; pass < 12 && heldPairs(w) != "b/prod,c/prod"; pass++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
		for _, r := range w.core.reports {
			if len(r.Pairs) > 2 {
				t.Fatalf("a report of %d pairs passes the cap of 2", len(r.Pairs))
			}
		}
		var st map[string]string
		_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
		if got := st["core/protection-cap"]; got != "" {
			t.Fatalf("pass %d: a move to a pair already carried is reported as a stall: %q", pass, got)
		}
		g.take(t, w)
		for _, nm := range []string{"a-prod", "b-prod"} {
			_, p := w.plugin(nm)
			if c := g.register(t, p["app"], p["env"], hex("c")); !c.Protected {
				t.Fatalf("pass %d: a change under %s/%s was not protected", pass, p["app"], p["env"])
			}
		}
	}
	if heldPairs(w) != "b/prod,c/prod" {
		t.Fatalf("the moves did not complete: the core holds %q", heldPairs(w))
	}
}

// An Application the agent cannot rewrite (here one set up on the plugin by hand) never frees the pair it carries, so a
// move to that pair does not count as one that needs no room: with the set full, the managed Application that waits for
// room is reported as a stall.
func TestAForeignApplicationDoesNotHideAStall(t *testing.T) {
	old := agent.SetMaxReportPairs(2)
	defer agent.SetMaxReportPairs(old)
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.addApp("b-prod", "app-a", protect())
	w.mustReconcile()
	if heldPairs(w) != "b/prod" {
		t.Fatalf("setup: the core holds %q", heldPairs(w))
	}
	hand := strings.Replace(handPlugin, `"string":"web"`, `"string":"a"`, 1) // carries a/prod
	w.addApp("f-prod", "app-a", protect(), hand)
	setLabel(w, "f-prod", agent.LabelAppName, "b") // targets b/prod, which b-prod carries; the agent never rewrites it
	setLabel(w, "b-prod", agent.LabelAppName, "c") // to c/prod, which waits for room that never comes
	var stall string
	for pass := 0; pass < 6 && stall == ""; pass++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
		var st map[string]string
		_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
		stall = st["core/protection-cap"]
	}
	if stall == "" {
		t.Fatalf("the full set is not reported as a stall; the core holds %q", heldPairs(w))
	}
	if heldPairs(w) != "a/prod,b/prod" {
		t.Fatalf("a carried pair was dropped to make room: the core holds %q", heldPairs(w))
	}
}

// The same for an Application the agent switched whose destination has since moved to a namespace the agent is not configured
// for: switchApp blocks it, so it keeps carrying its old pair and a move to a carried pair frees no room for it.
func TestAnApplicationAimedOutsideTheConfiguredNamespacesDoesNotHideAStall(t *testing.T) {
	old := agent.SetMaxReportPairs(2)
	defer agent.SetMaxReportPairs(old)
	w := newOptWorld(t)
	a, err := agent.New(agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		OptIn: agent.OptIn{Enabled: true, DenyApps: agent.DefaultDenyApps, Namespaces: []string{"app-*"}}},
		w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(bg); err != nil {
		t.Fatal(err)
	}
	w.a = a
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.addApp("a-prod", "app-a", protect())
	w.addApp("b-prod", "app-a", protect())
	w.mustReconcile()
	if heldPairs(w) != "a/prod,b/prod" {
		t.Fatalf("setup: the core holds %q", heldPairs(w))
	}
	for i := range w.kube.apps {
		if w.kube.apps[i].Name == "a-prod" {
			w.kube.apps[i].DestNS = "elsewhere" // not app-*: switchApp blocks it
		}
	}
	setLabel(w, "a-prod", agent.LabelAppName, "b") // targets b/prod, which b-prod carries
	setLabel(w, "b-prod", agent.LabelAppName, "c") // to c/prod, which waits for room that never comes
	var stall string
	for pass := 0; pass < 6 && stall == ""; pass++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
		var st map[string]string
		_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
		stall = st["core/protection-cap"]
	}
	if stall == "" {
		t.Fatalf("the full set is not reported as a stall; the core holds %q", heldPairs(w))
	}
	if heldPairs(w) != "a/prod,b/prod" {
		t.Fatalf("a carried pair was dropped to make room: the core holds %q", heldPairs(w))
	}
}

// The same for an Application with several sources, one of them already on the plugin: it is not foreign (the foreign
// check reads a single plugin source), but switchApp refuses it because a source already uses a plugin, so it never frees
// the pair its plugin source carries.
func TestAMultiSourcePluginApplicationDoesNotHideAStall(t *testing.T) {
	old := agent.SetMaxReportPairs(2)
	defer agent.SetMaxReportPairs(old)
	w := newOptWorld(t)
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.addApp("b-prod", "app-a", protect())
	w.mustReconcile()
	if heldPairs(w) != "b/prod" {
		t.Fatalf("setup: the core holds %q", heldPairs(w))
	}
	hand := strings.Replace(handPlugin, `"string":"web"`, `"string":"a"`, 1) // carries a/prod
	w.addApp("x-prod", "app-a", protect(), hand, origHelm)
	setLabel(w, "x-prod", agent.LabelAppName, "b") // targets b/prod, which b-prod carries; switchApp refuses it
	setLabel(w, "b-prod", agent.LabelAppName, "c") // to c/prod, which waits for room that never comes
	var stall string
	var st map[string]string
	for pass := 0; pass < 6 && stall == ""; pass++ {
		w.clock.add(6 * time.Minute)
		w.mustReconcile()
		st = nil
		_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
		stall = st["core/protection-cap"]
	}
	if stall == "" {
		t.Fatalf("the full set is not reported as a stall; the core holds %q, status %v", heldPairs(w), st)
	}
	if heldPairs(w) != "a/prod,b/prod" {
		t.Fatalf("a carried pair was dropped to make room: the core holds %q", heldPairs(w))
	}
}

// A report whose answer was lost may have been committed by the core without a pair the agent's last acknowledged
// report held. An Application that wants that pair is not rewritten on the strength of the old acknowledgement, and the
// agent does not skip the next report because the set matches the last acknowledged digest.
func TestALostReportAnswerDoesNotLetARewriteUseAnOlderAcknowledgement(t *testing.T) {
	w := switchedWeb(t)
	w.kube.ns["app-b"] = map[string]string{agent.LabelEnvironment: "staging"}
	addAPI := func() {
		w.addApp("api-staging", "app-b", protect())
		setLabel(w, "api-staging", agent.LabelAppName, "api")
		setLabel(w, "api-staging", agent.LabelAppEnv, "staging")
	}
	addAPI()
	w.mustReconcile()
	if heldPairs(w) != "api/staging,web/prod" {
		t.Fatalf("setup: %q", heldPairs(w))
	}
	gone := func() {
		for i := range w.kube.apps {
			if w.kube.apps[i].Name == "api-staging" {
				w.kube.apps = append(w.kube.apps[:i], w.kube.apps[i+1:]...)
				return
			}
		}
		t.Fatal("setup: no api-staging")
	}
	gone()
	w.core.loseReport = true // the core commits the removal, the answer never arrives
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if heldPairs(w) != "web/prod" {
		t.Fatalf("setup: the lost report did not commit: %q", heldPairs(w))
	}
	// The Application comes back (a new one, not switched), wanting api/staging again.
	addAPI()
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if w.isSwitched("api-staging") && !strings.Contains(heldPairs(w), "api/staging") {
		t.Fatalf("api-staging was switched while the core holds %q", heldPairs(w))
	}
	// Once the core answers, the pair is held and the Application is switched.
	w.clock.add(6 * time.Minute)
	w.mustReconcile()
	if !strings.Contains(heldPairs(w), "api/staging") || !w.isSwitched("api-staging") {
		t.Fatalf("held %q, switched %v", heldPairs(w), w.isSwitched("api-staging"))
	}
}

// Two probes for different environments of one app are two changes: a stored result is never read for the second.
func TestProtectionProbesHaveDistinctChangeIDs(t *testing.T) {
	g := newGateHolding(t)
	a, b := g.register(t, "web", "prod", hex("c")), g.register(t, "web", "staging", hex("c"))
	if a.ID == b.ID {
		t.Fatalf("both probes are change %s", a.ID)
	}
}
