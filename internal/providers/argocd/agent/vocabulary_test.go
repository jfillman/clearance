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

	"github.com/jfillman/clearance/internal/providers/argocd/agent"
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

// OS-12: with all three settings empty, a valid Application is switched through the opt-in workflow and its plugin source
// carries the defaults: the Application's name as the app and the agent's environment.
func TestAValidApplicationIsSwitchedWithAllThreeSettingsEmpty(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web", "app-web", protect()).Labels = nil
	a, err := agent.New(agent.Config{Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		OptIn: agent.OptIn{Enabled: true, DenyApps: agent.DefaultDenyApps, Namespaces: []string{"*"}}},
		w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(bg); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = a.ReconcileOptIn(bg)
		w.clock.add(70 * time.Second)
	}
	if got := optInStatus(t, w, "argocd-apps/web"); got != "switched" {
		t.Fatalf("status %q, want switched", got)
	}
	if _, p := w.plugin("web"); p["app"] != "web" || p["env"] != "prod" {
		t.Errorf("the plugin source carries %v, want app web and env prod", p)
	}
}

const handPlugin = `{"repoURL":"https://git.example.test/o/r.git","path":".","plugin":{"name":"clearance","parameters":[{"name":"app","string":"web"},{"name":"env","string":"prod"}]}}`

// OS-12: an Application set up on the plugin by hand is left alone, so the rename advice for a name that is not a DNS label
// (which is for an Application the agent would switch) is not given for it, and its status is not overwritten.
func TestAForeignApplicationWithAnInvalidNameGetsNoRenameAdvice(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web.prod", "app-web", protect(), handPlugin).Labels = nil
	a := defaultOptInAgent(t, w)
	before := w.writes()
	_ = a.ReconcileOptIn(bg)
	w.noNewWrites(before, "a hand-configured plugin Application", "put")
	if got := optInStatus(t, w, "argocd-apps/web.prod"); strings.Contains(got, "not a DNS label") || strings.Contains(got, "labels.app") {
		t.Errorf("status %q: the agent leaves this Application alone and gives no rename advice", got)
	}
}

// OS-12: a refused sync of an Application set up by hand is attributed to the app its plugin registered under (its own app
// parameter), so an app-scoped break-glass window for that app is found. This is attribution only: the agent's own gateApp is
// still used for an Application it switched, and nothing here selects a grant.
func TestARefusalOfAForeignApplicationUsesThePluginsApp(t *testing.T) {
	for name, tc := range map[string]struct {
		srcs    []string
		wantApp string
	}{
		"hand-configured":                    {[]string{handPlugin}, "web"},
		"multi-source with a ref-only one":   {[]string{handPlugin, origVals}, "web"},
		"two plugin sources are not one app": {[]string{handPlugin, handPlugin}, "web-prod"},
		"not on the plugin":                  {[]string{origHelm}, "web-prod"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newOptWorld(t)
			w.kube.protect("app-web", map[string]string{agent.LabelEnvironment: "prod"})
			w.addApp("web-prod", "app-web", nil, tc.srcs...).Labels = nil
			web := "web"
			w.core.windows = []agent.Window{{ID: "bg-1", Cluster: "hangar-prod", Env: "prod", App: &web}}
			a := defaultOptInAgent(t, w)
			app := w.app("web-prod")
			app.UID = "uid-web"
			app.Op = &agent.Operation{Phase: "Failed", StartedAt: "2026-11-07T12:00:00Z", FinishedAt: "2026-11-07T12:00:01Z",
				Message: "admission webhook: ValidatingAdmissionPolicy refused"}
			if err := a.HandleApplication(bg, app); err != nil {
				t.Fatal(err)
			}
			ex := w.core.of("deploy.exception")
			if len(ex) != 1 {
				t.Fatalf("%d exceptions, want 1", len(ex))
			}
			if got := *ex[0].Record.App; got != tc.wantApp {
				t.Errorf("attributed to %q, want %q", got, tc.wantApp)
			}
			has := strings.Contains(fmt.Sprint(ex[0].Record.Exception["detail"]), "break-glass window bg-1")
			if has != (tc.wantApp == "web") {
				t.Errorf("break-glass window found: %v (app %q)", has, tc.wantApp)
			}
		})
	}
}

// OS-12: an outcome is attributed like a refusal: an Application the agent leaves alone is filed under its plugin's own app and
// env parameters (the identity the plugin registered the change under), one the agent switched under the agent's gateApp.
func TestAnOutcomeIsFiledUnderThePluginsIdentityForAForeignApplication(t *testing.T) {
	foreign := strings.Replace(handPlugin, `"string":"prod"`, `"string":" staging "`, 1)
	for name, tc := range map[string]struct {
		src, wantApp, wantEnv string
		switchFirst           bool
	}{
		"foreign":  {foreign, "web", "staging", false},
		"switched": {origHelm, "web-prod", "prod", true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newOptWorld(t)
			w.kube.protect("app-web", map[string]string{agent.LabelEnvironment: "prod"})
			w.addApp("web-prod", "app-web", protect(), tc.src).Labels = nil
			a := defaultOptInAgent(t, w)
			if tc.switchFirst {
				for i := 0; i < 3; i++ {
					_ = a.ReconcileOptIn(bg)
					w.clock.add(70 * time.Second)
				}
				if got := optInStatus(t, w, "argocd-apps/web-prod"); got != "switched" {
					t.Fatalf("setup: status %q, want switched", got)
				}
			}
			app := w.app("web-prod")
			app.UID = "uid-web"
			app.Op = &agent.Operation{Phase: "Succeeded", StartedAt: "2026-11-07T12:00:00Z", FinishedAt: "2026-11-07T12:00:01Z"}
			if err := a.HandleApplication(bg, app); err != nil {
				t.Fatal(err)
			}
			out := w.core.of("deploy.outcome")
			if len(out) != 1 {
				t.Fatalf("%d outcomes, want 1", len(out))
			}
			r := out[0].Record
			if *r.App != tc.wantApp || r.Destination["environment"] != tc.wantEnv {
				t.Errorf("outcome filed under %s/%v, want %s/%s", *r.App, r.Destination["environment"], tc.wantApp, tc.wantEnv)
			}
		})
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

// OS-12: the plugin parameters are editable by whoever can edit the spec, and the agent keeps them as it always has: a tampered
// parameter on a switched Application is rewritten back to the pair the Application's labels (the configured keys) give.
func TestATamperedPluginParameterIsRewrittenToTheDesiredPair(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	w.mustReconcile()
	if _, p := w.plugin("web-prod"); p["app"] != "web" || p["env"] != "prod" {
		t.Fatalf("setup: the plugin source should carry web/prod: %v", p)
	}
	setPluginParam(t, w, "web-prod", "env", "dev")
	setPluginParam(t, w, "web-prod", "app", "")
	for i := 0; i < 3; i++ {
		_ = w.reconcile()
		w.clock.add(70 * time.Second)
	}
	if _, p := w.plugin("web-prod"); p["app"] != "web" || p["env"] != "prod" {
		t.Errorf("the tampered source was not rewritten to the desired pair: %v", p)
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
