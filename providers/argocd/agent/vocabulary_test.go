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

func optInStatus(t *testing.T, w *optWorld, key string) string {
	t.Helper()
	var st map[string]string
	if err := jsonUnmarshal(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"], &st); err != nil {
		t.Fatal(err)
	}
	return st[key]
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

const blockedTail = "; until resolved, new syncs of this Application are not cleared"

// switchedWithClaims is a switched web-prod (the app label names it web, the environment is prod) whose namespace holds an
// active merged grant from a cleared web/prod change; devOnly is a cleared web/dev change with an object of its own.
func switchedWithClaims(t *testing.T) *optWorld {
	t.Helper()
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	prod := claim(w.feeds, ch1, "app-web-prod", t0, deploy("web", hex("a")))
	prod.Target.App = "web"
	dev := claim(w.feeds, ch2, "app-web-prod", t0, deploy("devonly", hex("b")))
	dev.Target.App, dev.Target.Env = "web", "dev"
	w.feeds.claims = []token.Claims{prod, dev}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	g, ok := w.merged("app-web-prod")
	if !ok || !grantHas(g, "web") || grantHas(g, "devonly") || !w.labelled("app-web-prod") {
		t.Fatalf("setup: the merged grant should hold the web/prod clearance only: %+v", g.Spec.Objects)
	}
	return w
}

func grantHas(g agent.Grant, name string) bool {
	for k := range g.Spec.Objects {
		if strings.Contains(k, name) {
			return true
		}
	}
	return false
}

// OS-12: a switched Application whose desired app or environment differs from the pair its plugin source carries is not
// rewritten. It is reported blocked with the way out. It fails closed: it is reported and matched under the desired, trusted pair
// (never the carried one), so clearances of the pair its plugin registers under no longer admit its objects.
func TestAnIdentityChangeIsBlockedNotApplied(t *testing.T) {
	w := switchedWithClaims(t)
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
	if _, p := w.plugin("web-prod"); p["app"] != "web" || p["env"] != "prod" {
		t.Fatalf("the plugin source was rewritten: %v", p)
	}
	got := optInStatus(t, w, "argocd-apps/web-prod")
	want := "blocked: identity change from web/prod to web-prod/prod is not applied automatically; set labels.app/labels.env to keep web/prod, or remove and re-add protection" + blockedTail
	if got != want {
		t.Errorf("status %q, want %q", got, want)
	}
	if r := fmt.Sprint(lastReport(w)); r != "[web-prod/prod]" {
		t.Errorf("reported %s: want the desired pair only", r)
	}
	if g, ok := w.merged("app-web-prod"); ok && grantHas(g, "web") {
		t.Errorf("the clearance of the carried pair still admits the Application's objects: %+v", g.Spec.Objects)
	}
	_ = before
}

// OS-12: the plugin parameters are editable by whoever can edit the spec. A tampered environment must not select another
// environment's clearance: the Application is blocked and matched under its own pair.
func TestATamperedPluginEnvironmentDoesNotMatchAnotherEnvironmentsGrant(t *testing.T) {
	w := switchedWithClaims(t)
	setPluginParam(t, w, "web-prod", "env", "dev")
	for i := 0; i < 3; i++ {
		_ = w.reconcile()
		w.clock.add(70 * time.Second)
	}
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if g, ok := w.merged("app-web-prod"); !ok || grantHas(g, "devonly") || !grantHas(g, "web") {
		t.Errorf("the merged grant after tampering should still be the web/prod one: %+v", g.Spec.Objects)
	}
	if _, p := w.plugin("web-prod"); p["env"] != "dev" {
		t.Errorf("the agent rewrote the tampered source: %v", p)
	}
	if got := optInStatus(t, w, "argocd-apps/web-prod"); !strings.HasPrefix(got, "blocked: identity change from web/dev to web/prod") {
		t.Errorf("status %q", got)
	}
}

// OS-12: a missing or invalid plugin parameter is an identity change too: it does not fall back to the desired pair and bypass
// the wait for the core.
func TestAMissingOrInvalidPluginParameterIsBlocked(t *testing.T) {
	for name, v := range map[string]string{"missing": "", "invalid": "Not_A_Label"} {
		t.Run(name, func(t *testing.T) {
			w := newOptWorld(t)
			w.addApp("web-prod", "app-web-prod", protect())
			w.mustReconcile()
			setPluginParam(t, w, "web-prod", "app", v)
			w.core.reportDown = true
			before := w.writes()
			_ = w.reconcile()
			w.noNewWrites(before, "a switched Application with a bad parameter", "put")
			if got := optInStatus(t, w, "argocd-apps/web-prod"); !strings.HasPrefix(got, "blocked: identity change from ") || !strings.HasSuffix(got, blockedTail) {
				t.Errorf("status %q", got)
			}
		})
	}
}

// setPluginParam sets (or, for "", removes) one string parameter of an Application's plugin source, as a person editing the spec would.
func setPluginParam(t *testing.T, w *optWorld, app, name, value string) {
	t.Helper()
	for i := range w.kube.apps {
		if w.kube.apps[i].Name != app {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(w.kube.apps[i].Source, &d); err != nil {
			t.Fatal(err)
		}
		plugin := d["plugin"].(map[string]any)
		var kept []any
		for _, p := range plugin["parameters"].([]any) {
			m := p.(map[string]any)
			if m["name"] == name {
				if value == "" {
					continue
				}
				m["string"] = value
			}
			kept = append(kept, m)
		}
		plugin["parameters"] = kept
		w.kube.apps[i].Source, _ = json.Marshal(d)
		return
	}
	t.Fatalf("no Application %s", app)
}
