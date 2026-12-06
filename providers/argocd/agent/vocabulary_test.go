package agent_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/product"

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

// OS-12: the app label is a setting, so a settings change can give every switched Application a new identity at once. Such a
// rewrite waits until the core holds the new pair: a switched Application keeps its plugin parameters while the core is
// down, and is rewritten once a report has been taken.
func TestASwitchedApplicationIsNotRewrittenToANewPairBeforeTheCoreHoldsIt(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	if _, p := w.plugin("web-prod"); p["app"] != "web" {
		t.Fatalf("setup: %v", p)
	}
	// the app label setting is dropped (the new default): the Application's name is now its app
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
	w.core.reportDown = true
	before := w.writes()
	_ = a.ReconcileOptIn(bg)
	w.noNewWrites(before, "a pass while the core cannot take the new pair", "put") // put: the status ConfigMap
	if _, p := w.plugin("web-prod"); p["app"] != "web" {
		t.Fatalf("the plugin source was rewritten to %q before the core held the new pair", p["app"])
	}
	w.core.reportDown = false
	for i := 0; i < 3; i++ {
		_ = a.ReconcileOptIn(bg)
	}
	if _, p := w.plugin("web-prod"); p["app"] != "web-prod" {
		t.Fatalf("the plugin source is %q after the core took the new pair", p["app"])
	}
}
