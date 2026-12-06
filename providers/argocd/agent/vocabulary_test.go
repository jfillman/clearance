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

	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/token"

	"github.com/jfillman/clearance/providers/argocd/agent"
)

// defaultsAgent is the agent over the world's cluster with the three vocabulary settings left empty (the built-in
// fallback: what an install with no platform vocabulary gets).
func defaultsAgent(t *testing.T, w *world, mod func(*agent.Config)) *agent.Agent {
	t.Helper()
	cfg := agent.Config{Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system"}
	if mod != nil {
		mod(&cfg)
	}
	a, err := agent.New(cfg, w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

// OS-12: with the three settings empty, an Application with no labels is registered under its own name, there is no
// environment label (the namespace's decides), and the release id is the plugin's stamp: what the chart's annotation
// says is not read, even when the Application carries labels with the old names.
func TestWithTheDefaultsAnApplicationIsRecordedUnderItsNameAndTheStamp(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "stage"})
	c, _ := stamped(t, "ConfigMap", "cfg", "app-a", "web", ch2, hex("c")) // carries the chart's annotation, no stamp
	w.kube.objs["app-a"] = []agent.ObjectDetail{c}
	a := defaultsAgent(t, w, nil)
	app := webApp(succeeded("2026-11-07T12:00:00Z"))
	app.Labels = map[string]string{agent.LabelAppName: "labelled-app", agent.LabelAppEnv: "labelled-env"}
	if err := a.HandleApplication(bg, app); err != nil {
		t.Fatal(err)
	}
	r := w.core.of("deploy.outcome")[0].Record
	if r.App == nil || *r.App != "web" || r.Destination["environment"] != "stage" {
		t.Errorf("app %v, destination %v: want the Application's name and the namespace's environment", r.App, r.Destination)
	}
	if r.Release != nil {
		t.Errorf("release %v: the chart's annotation is not read when the setting is empty", r.Release)
	}

	// the plugin's stamp is the release id
	c.Annotations[agent.AnnStampRelease] = "chain-9:hangar-prod/prod"
	w.kube.objs["app-a"] = []agent.ObjectDetail{c}
	app2 := webApp(succeeded("2026-11-07T12:05:00Z"))
	if err := a.HandleApplication(bg, app2); err != nil {
		t.Fatal(err)
	}
	outs := w.core.of("deploy.outcome")
	if r := outs[len(outs)-1].Record; r.Release["id"] != "chain-9:hangar-prod/prod" {
		t.Errorf("release %v: want the plugin's stamp", r.Release)
	}
}

// OS-12: with the three set to the names that used to be built in, the same fixture is registered under the
// label values and the chart's annotation (the existing fixtures, whose tests set them, show the rest is unchanged).
func TestWithTheHangarNamesSetTheLabelsAndTheAnnotationAreRead(t *testing.T) {
	w := newWorld(t) // newWorld's agent sets the three
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	c, _ := stamped(t, "ConfigMap", "cfg", "app-a", "web", ch2, hex("c"))
	w.kube.objs["app-a"] = []agent.ObjectDetail{c}
	app := webApp(succeeded("2026-11-07T12:00:00Z"))
	app.Labels = map[string]string{agent.LabelAppName: "shop", agent.LabelAppEnv: "prod"}
	if err := w.a.HandleApplication(bg, app); err != nil {
		t.Fatal(err)
	}
	r := w.core.of("deploy.outcome")[0].Record
	if r.App == nil || *r.App != "shop" || r.Release["id"] != "chain-1:hangar-prod/prod" {
		t.Errorf("app %v, release %v", r.App, r.Release)
	}
}

func TestAMalformedVocabularySettingIsRefused(t *testing.T) {
	for _, bad := range []string{"has space", "-lead", "a/b/c", strings.Repeat("a", 400)} {
		_, err := agent.New(agent.Config{AppLabel: bad, Cluster: "c", ArgoNamespace: "argocd", StateNS: "s", Version: "v"}, nil, nil, nil, nil, nil)
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// OS-12: the release annotation is the chart's own; a key in the gate's key space is refused, under the legacy group and
// under the active product domain's.
func TestTheReleaseAnnotationMayNotBeAGateKey(t *testing.T) {
	m, err := product.NewMigration("clearance.example", "2")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		p   product.Migration
		key string
	}{
		{product.Migration{}, "clearance.hangar.io/release"},
		{product.Migration{}, "clearance.hangar.io/tree"},
		{m, "clearance.example/release"},
		{m, "clearance.hangar.io/rendered"},
	} {
		_, err := agent.New(agent.Config{ReleaseAnnotation: tc.key, Product: tc.p, Cluster: "c", ArgoNamespace: "argocd", StateNS: "s", Version: "v"}, nil, nil, nil, nil, nil)
		if err == nil {
			t.Errorf("%q accepted", tc.key)
		}
	}
	if _, err := agent.New(agent.Config{ReleaseAnnotation: "example.com/release-id", Product: m, Cluster: "c", ArgoNamespace: "argocd", StateNS: "s", Version: "v"}, nil, nil, nil, nil, nil); err != nil {
		t.Errorf("a chart's own key refused: %v", err)
	}
}

// OS-12: the agent and the plugin read the release id from the same place, the annotation and never a label, so a chart
// that puts it only in a label gives neither a release. (The plugin's side is in the cmp package's test of the same name.)
func TestAReleaseIdThatIsOnlyALabelIsNoReleaseForTheAgent(t *testing.T) {
	w := newWorld(t) // the three settings at the hangar names
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	c, _ := stamped(t, "ConfigMap", "cfg", "app-a", "web", ch2, hex("c"))
	delete(c.Annotations, agent.AnnRelease)
	c.Labels = map[string]string{agent.AnnRelease: "label-only:hangar-prod/prod"}
	w.kube.objs["app-a"] = []agent.ObjectDetail{c}
	if err := w.a.HandleApplication(bg, webApp(succeeded("2026-11-07T12:00:00Z"))); err != nil {
		t.Fatal(err)
	}
	if r := w.core.of("deploy.outcome")[0].Record; r.Release != nil {
		t.Errorf("release %v: a label was read as a release id", r.Release)
	}
}

// defaultOptInAgent is an opt-in agent with no app label setting (the Application's name is its app).
func defaultOptInAgent(t *testing.T, w *optWorld) *agent.Agent {
	t.Helper()
	a, err := agent.New(agent.Config{ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		OptIn: agent.OptIn{Enabled: true, DenyApps: agent.DefaultDenyApps, Namespaces: []string{"*"}}},
		w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(bg); err != nil {
		t.Fatal(err)
	}
	return a
}

// OS-12: a switched Application keeps the pair its plugin parameters carry (what its changes were registered under), and its
// outcomes are recorded under it, so the core attaches them, even when the agent would now derive another pair.
func TestASwitchedApplicationsOutcomeIsRecordedUnderItsRetainedIdentity(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	a := defaultOptInAgent(t, w)
	w.core.reportDown = true
	_ = a.ReconcileOptIn(bg)
	app := w.app("web-prod")
	app.Op = succeeded("2026-11-07T12:00:00Z")
	req, err := a.OutcomeRecord(bg, app)
	if err != nil {
		t.Fatal(err)
	}
	if req.Record.App == nil || *req.Record.App != "web" || req.Record.Destination["environment"] != "prod" {
		t.Errorf("recorded under %v / %v, want the retained web/prod, not the derived web-prod", req.Record.App, req.Record.Destination["environment"])
	}
}

// OS-12: the core takes an app that is a DNS label (63 characters), so with no app label setting an Application whose name is
// not one cannot be switched. It is reported as blocked at once, with the way out, and never waits for the core.
func TestAnApplicationNameThatIsNotADNSLabelIsBlockedWithTheWayOut(t *testing.T) {
	for _, name := range []string{"web.prod", strings.Repeat("a", 64)} {
		w := newOptWorld(t)
		w.addApp(name, "app-a", protect()).Labels = nil
		a := defaultOptInAgent(t, w)
		before := w.writes()
		_ = a.ReconcileOptIn(bg)
		w.noNewWrites(before, "a name the core would refuse", "put")
		var st map[string]string
		if err := jsonUnmarshal(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"], &st); err != nil {
			t.Fatal(err)
		}
		got := st["argocd-apps/"+name]
		if !strings.HasPrefix(got, "blocked: ") || !strings.Contains(got, "not a DNS label") || !strings.Contains(got, "labels.app") {
			t.Errorf("%.20s: status %q: want blocked, the reason and labels.app", name, got)
		}
		if len(w.core.reports) != 0 {
			t.Errorf("a pair the core would refuse was reported: %v", w.core.reports)
		}
	}
}

// OS-12: the plugin trims its parameters (ParseConfig), so a retained identity read from them is trimmed too.
func TestARetainedIdentityIsTrimmedLikeThePlugin(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	app := w.app("web-prod")
	for _, src := range []*json.RawMessage{&app.Source} {
		var d map[string]any
		_ = json.Unmarshal(*src, &d)
		for _, p := range d["plugin"].(map[string]any)["parameters"].([]any) {
			m := p.(map[string]any)
			if m["name"] == "app" || m["name"] == "env" {
				m["string"] = " " + m["string"].(string) + " "
			}
		}
		*src, _ = json.Marshal(d)
	}
	app.Op = succeeded("2026-11-07T12:00:00Z")
	req, err := w.a.OutcomeRecord(bg, app)
	if err != nil {
		t.Fatal(err)
	}
	if req.Record.App == nil || *req.Record.App != "web" || req.Record.Destination["environment"] != "prod" {
		t.Errorf("recorded under %v / %v: the parameters were not trimmed", req.Record.App, req.Record.Destination["environment"])
	}
}

func optInStatus(t *testing.T, w *optWorld, key string) string {
	t.Helper()
	var st map[string]string
	if err := jsonUnmarshal(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"], &st); err != nil {
		t.Fatal(err)
	}
	return st[key]
}

// OS-12: a switched Application whose desired app or environment differs from the pair its plugin source carries is not
// rewritten. It is reported blocked with the way out, and is still reported, matched and recorded under the carried pair.
func TestAnIdentityChangeIsBlockedNotApplied(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	w.feeds.claims = []token.Claims{claim(w.feeds, ch1, "app-web-prod", t0, deploy("web", hex("a")))}
	w.feeds.claims[0].Target.App = "web"
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	a := defaultOptInAgent(t, w) // the app label setting is dropped: web-prod would now be the app
	before := w.writes()
	for i := 0; i < 3; i++ {
		_ = a.ReconcileOptIn(bg)
		w.clock.add(70 * time.Second)
	}
	w.feeds.publish()
	if err := a.SyncGrants(bg); err != nil {
		t.Fatal(err)
	}
	w.noNewWrites(before, "an identity change", "put")
	if _, p := w.plugin("web-prod"); p["app"] != "web" || p["env"] != "prod" {
		t.Fatalf("the plugin source was rewritten: %v", p)
	}
	got := optInStatus(t, w, "argocd-apps/web-prod")
	want := "blocked: identity change from web/prod to web-prod/prod is not applied automatically; set labels.app/labels.env to keep web/prod, or remove and re-add protection"
	if got != want {
		t.Errorf("status %q, want %q", got, want)
	}
	if r := fmt.Sprint(lastReport(w)); r != "[web/prod]" {
		t.Errorf("reported %s: want the carried pair only", r)
	}
	if g, ok := w.merged("app-web-prod"); !ok || len(g.Spec.Objects) == 0 || !w.labelled("app-web-prod") {
		t.Errorf("the clearances of the carried pair were dropped (%v)", w.kube.log)
	}
}

// OS-12: with the settings unchanged nothing is blocked: a switched Application whose pair is the carried one is just switched.
func TestNoIdentityChangeIsNotBlocked(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	w.mustReconcile()
	if got := optInStatus(t, w, "argocd-apps/web-prod"); got != "switched" {
		t.Errorf("status %q, want switched", got)
	}
}
