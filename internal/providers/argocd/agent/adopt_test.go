package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"text/template"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/client"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// The adoption form: an Application created on the plugin source with adopt and its real sources, and nothing else.

type param struct{ name, value string }

// formOf is a plugin source on repo, rev and path with these parameters.
func formOf(repo, rev, path string, params ...param) string {
	var ps []map[string]string
	for _, p := range params {
		ps = append(ps, map[string]string{"name": p.name, "string": p.value})
	}
	raw, _ := json.Marshal(map[string]any{"repoURL": repo, "targetRevision": rev, "path": path,
		"plugin": map[string]any{"name": "clearance", "parameters": ps}})
	return string(raw)
}

const formRepo = "https://git.example.test/org/gitops.git"

// form is the adoption form for srcs, whose first git source is origHelm's.
func form(srcs ...string) string {
	return formOf(formRepo, "main", "charts/web", param{"adopt", "true"}, param{"sources", arr(srcs...)})
}

// orderKube fails the test when an Application is written while the core does not hold its pair.
type orderKube struct {
	*fakeKube
	core *fakeCore
}

func (k orderKube) UpdateApplicationSource(ctx context.Context, app agent.Application, e agent.SourceEdit) error {
	if e.Switched != "" && !k.core.heldHas(strings.TrimSuffix(app.Name, "-prod"), "prod") {
		k.t.Errorf("%s is written to the plugin before the core holds its pair", app.Name)
	}
	return k.fakeKube.UpdateApplicationSource(ctx, app, e)
}

// formWorld is a rule world whose cluster checks that order.
func formWorld(t *testing.T, rule string, edit func(*agent.Config)) *ruleWorld {
	t.Helper()
	w := newRuleWorld(t, rule)
	cfg := agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		OptIn: agent.OptIn{Enabled: true, DenyApps: agent.DefaultDenyApps, Namespaces: []string{"*"}, Rule: agent.GateRule{File: w.file}}}
	if edit != nil {
		edit(&cfg)
	}
	a, err := agent.New(cfg, orderKube{w.kube, w.core}, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(bg); err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w
}

const noRule = "version: 1\nselect: []\n"

// setSpec puts sources on an Application as its creator or its parent would.
func (w *optWorld) setSpec(name, source string, sources ...string) {
	w.t.Helper()
	for i := range w.kube.apps {
		if w.kube.apps[i].Name != name {
			continue
		}
		a := &w.kube.apps[i]
		a.Source, a.Sources = nil, nil
		if source != "" {
			a.Source = json.RawMessage(source)
		}
		for _, s := range sources {
			a.Sources = append(a.Sources, json.RawMessage(s))
		}
		a.ResourceVersion += "0"
		return
	}
	w.t.Fatalf("no Application %s", name)
}

// putForm puts the adoption form for srcs on an Application, where a normal Application with srcs has them.
func (w *optWorld) putForm(name string, srcs ...string) {
	if len(srcs) == 1 {
		w.setSpec(name, form(srcs...))
	} else {
		w.setSpec(name, "", form(srcs...))
	}
}

func (w *optWorld) unadopted(waiting, blocked int) {
	w.t.Helper()
	got := w.metrics()
	for reason, n := range map[string]int{"waiting_for_core": waiting, "blocked": blocked} {
		if l := fmt.Sprintf("\nclearance_agent_unadopted_applications{reason=%q} %d\n", reason, n); !strings.Contains(got, l) {
			w.t.Errorf("no %q in\n%s", strings.TrimSpace(l), got)
		}
	}
}

func spec(a agent.Application) string {
	raw, _ := json.Marshal([]any{a.Source, a.Sources})
	return string(raw)
}

const formKey = "argocd-apps/web-prod"

// A new Application in the form is reported, waits while the core refuses or cannot be reached, and is then written to
// exactly what a normal switch writes: both shapes, with no parent and under both kinds, by the annotation and by the rule.
func TestANewApplicationInTheFormIsAdoptedOnceTheCoreHoldsItsPair(t *testing.T) {
	for shape, srcs := range map[string][]string{"source": {origHelm}, "sources": {origHelm, origVals}} {
		for _, parent := range []string{"none", "ApplicationSet", "app-of-apps"} {
			for _, by := range []string{"annotation", "rule"} {
				t.Run(shape+"/"+parent+"/"+by, func(t *testing.T) {
					world := func() *ruleWorld {
						rule, ann := noRule, protect()
						if by == "rule" {
							rule, ann = tenantsRule, map[string]string{}
						}
						w := formWorld(t, rule, nil)
						if parent == "app-of-apps" {
							root := w.addApp("root", "argocd-apps", nil)
							root.Project = "platform"
							root.IgnoreDifferences = []agent.IgnoreDifference{{Group: "argoproj.io", Kind: "Application", JSONPointers: []string{"/spec/source", "/spec/sources"}}}
							root.SyncOptions = []string{"RespectIgnoreDifferences=true"}
							ann[agent.AnnTracking] = "root:argoproj.io/Application:argocd-apps/web-prod"
						}
						c := w.addApp("web-prod", "app-web-prod", ann, srcs...)
						if parent == "ApplicationSet" {
							c.Owners = ownedBySet(w.optWorld)
						}
						return w
					}
					normal := world()
					normal.mustReconcile()
					want := normal.app("web-prod")
					if want.Annotations[agent.AnnSwitched] != shape {
						t.Fatalf("setup: a normal switch: %v", normal.status())
					}

					w := world()
					w.putForm("web-prod", srcs...)
					created := spec(w.app("web-prod"))
					waits := func(when string) {
						t.Helper()
						w.clock.add(2 * time.Minute)
						_ = w.reconcile()
						if got := spec(w.app("web-prod")); got != created || w.kube.verbs["app"] != 0 {
							t.Fatalf("%s: written: %s", when, got)
						}
						if st := w.status()[formKey]; !strings.HasPrefix(st, "waiting for the core to take its pair") {
							t.Fatalf("%s: status %q", when, st)
						}
						w.unadopted(1, 0)
					}
					w.core.refuse = func(*client.ProtectionRequest) error {
						return &client.APIError{Op: "reportProtection", Status: 400, Message: "refused for the test"}
					}
					waits("the core refuses the report")
					w.core.refuse = nil
					w.core.down = true
					waits("the core cannot be reached")
					w.core.down = false
					w.core.refuse = func(*client.ProtectionRequest) error {
						return &client.APIError{Op: "reportProtection", Status: 503, Message: "busy"}
					}
					waits("the core answers with a server error")
					w.core.refuse, w.core.loseReport = nil, true
					waits("the core's answer is lost")

					w.clock.add(2 * time.Minute)
					w.mustReconcile()
					got := w.app("web-prod")
					if spec(got) != spec(want) || !reflect.DeepEqual(got.Annotations, want.Annotations) {
						t.Fatalf("got  %s %v\nwant %s %v\nstatus %v", spec(got), got.Annotations, spec(want), want.Annotations, w.status())
					}
					if a, b := w.status()[formKey], normal.status()[formKey]; a != b || !strings.HasPrefix(a, agent.StatusSwitched) {
						t.Errorf("status %q, a normal switch has %q", a, b)
					}
					if !w.core.heldHas("web", "prod") {
						t.Error("the pair was not reported")
					}
					w.unadopted(0, 0)
					// It is a switched Application like any other: the next pass writes nothing.
					n := w.kube.verbs["app"]
					w.mustReconcile()
					if w.kube.verbs["app"] != n {
						t.Error("a second pass wrote again")
					}
				})
			}
		}
	}
}

// The re-gate of an Application that an exemption released does not wait for a core that cannot be reached, to stop an
// unprotected render. The form renders nothing, so it waits like any other.
func TestTheFormWaitsForTheCoreAlsoAfterAnExemption(t *testing.T) {
	for name, set := range map[string]func(*ruleWorld){
		"no answer": func(w *ruleWorld) { w.core.down = true },
		"a server error": func(w *ruleWorld) {
			w.core.refuse = func(*client.ProtectionRequest) error {
				return &client.APIError{Op: "reportProtection", Status: 503, Message: "busy"}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, inForm := range []bool{false, true} {
				w := releasedWorld(t)
				if inForm {
					w.putForm("web-prod", origHelm)
				}
				revoke(w)
				set(w)
				before := spec(w.app("web-prod"))
				for i := 0; i < 3; i++ {
					w.clock.add(11 * time.Minute)
					_ = w.reconcile()
					if wrote := spec(w.app("web-prod")) != before; wrote == inForm {
						t.Fatalf("in the form %v, pass %d: written %v (%v)", inForm, i, wrote, w.status())
					}
				}
				if !inForm {
					continue // the exception, as it is for an Application that renders its own sources
				}
				w.unadopted(1, 0)
				w.core.down, w.core.refuse = false, nil
				w.clock.add(11 * time.Minute)
				w.mustReconcile()
				if !w.core.heldHas("web", "prod") || !strings.HasPrefix(w.status()[formKey], agent.StatusSwitched) {
					t.Fatalf("adopted once the core holds the pair: %v", w.status())
				}
			}
		})
	}
}

// The core says that it holds another set than the one it last took from this agent: the pair in the agent's memory is not
// proof that the core holds it.
func TestTheFormWaitsWhenTheCoreHoldsAnotherSet(t *testing.T) {
	w := formWorld(t, noRule, nil)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile()
	w.putForm("web-prod", origHelm) // the parent put the form back
	w.core.held, w.core.heldSeq = []client.ProtectedPair{{App: "other", Env: "prod"}}, 40
	before := spec(w.app("web-prod"))
	w.clock.add(6 * time.Minute)
	_ = w.reconcile()
	if spec(w.app("web-prod")) != before {
		t.Fatal("written while the core holds another set")
	}
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	if !strings.HasPrefix(w.status()[formKey], agent.StatusSwitched) {
		t.Fatalf("adopted once the core holds the pair: %v", w.status())
	}
}

// Each Application that the agent does not adopt stays as it is, and its status says why.
func TestWhatIsNotAdopted(t *testing.T) {
	adopt, real := param{"adopt", "true"}, param{"sources", arr(origHelm)}
	with := func(p ...param) string {
		return formOf(formRepo, "main", "charts/web", append([]param{adopt, real}, p...)...)
	}
	sources := func(v string) string { return formOf(formRepo, "main", "charts/web", adopt, param{"sources", v}) }
	type app = agent.Application
	cases := map[string]struct {
		source  string
		sources []string
		rule    string
		edit    func(*ruleWorld, *app)
		cfg     func(*agent.Config)
		why     string
	}{
		"no annotation and no rule":  {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.Annotations = nil }, why: "neither the annotation nor the gate rule selects it"},
		"another annotation value":   {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.Annotations = map[string]string{agent.AnnProtect: "yes"} }, why: "neither the annotation nor the gate rule selects it"},
		"a leftover mark, no opt-in": {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.Annotations = map[string]string{agent.AnnSwitched: "source"} }, why: "neither the annotation nor the gate rule selects it"},
		"the parameter app":          {source: with(param{"app", "web"}), why: `the parameter "app"`},
		"the parameter App":          {source: with(param{"App", "web"}), why: `the parameter "App"`},
		"the parameter env":          {source: with(param{"env", "prod"}), why: `the parameter "env"`},
		"an empty env":               {source: with(param{"env", ""}), why: `the parameter "env"`},
		"the parameter cluster":      {source: with(param{"cluster", "hangar-prod"}), why: `the parameter "cluster"`},
		"the parameter switched":     {source: with(param{"switched", "source"}), why: `the parameter "switched"`},
		"both halves of the mark": {source: with(param{"switched", "source"}), edit: func(_ *ruleWorld, a *app) {
			a.Annotations = map[string]string{agent.AnnProtect: "true", agent.AnnSwitched: "source"}
		}, why: `the parameter "switched"`},
		"a parameter the adoption drops": {source: with(param{"kustomize-build.options", "--enable-helm"}), why: `the parameter "kustomize-build.options"`},
		"sources twice":                  {source: with(param{"Sources", arr(newHelm)}), why: "more than once"},
		"adopt is not true":              {source: formOf(formRepo, "main", "charts/web", param{"adopt", "yes"}, real), why: `the adopt parameter is "yes"`},
		"no sources":                     {source: formOf(formRepo, "main", "charts/web", adopt), why: "not a JSON array"},
		"sources is not a list":          {source: sources(origHelm), why: "not a JSON array"},
		"sources is an empty list":       {source: sources("[]"), why: "empty array"},
		"sources holds a string":         {source: sources(`["charts/web"]`), why: "not a JSON object"},
		"sources holds a plugin source":  {source: sources(arr(form(origHelm))), why: "uses a plugin"},
		"sources holds charts only":      {source: sources(`[{"repoURL":"https://charts.example.test","chart":"web","targetRevision":"2.0.0"}]`), why: "no git source"},
		"two sources in spec.source":     {source: form(origHelm, origVals), why: "more than one needs spec.sources"},
		"another repository":             {source: formOf("https://git.example.test/org/other.git", "main", "charts/web", adopt, real), why: "the repoURL of the adoption form"},
		"another revision":               {source: formOf(formRepo, "v1", "charts/web", adopt, real), why: "the targetRevision of the adoption form"},
		"another path":                   {source: formOf(formRepo, "main", ".", adopt, real), why: "the path of the adoption form"},
		"beside another source":          {sources: []string{form(origHelm), origVals}, why: "the only item of spec.sources"},
		"spec.source and spec.sources":   {source: form(origHelm), sources: []string{origHelm}, why: "both spec.source and spec.sources"},
		"on the deny list":               {source: form(origHelm), cfg: func(c *agent.Config) { c.OptIn.DenyApps = []string{"web-*"} }, why: "the deny list names it"},
		"on the deny list, not selected": {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.Annotations = nil }, cfg: func(c *agent.Config) { c.OptIn.DenyApps = []string{"web-*"} }, why: "the deny list names it"},
		"exempted from the rule":         {source: form(origHelm), rule: exemptRule(t0.Add(30 * 24 * time.Hour).Format(time.RFC3339)), edit: func(_ *ruleWorld, a *app) { a.Annotations = nil }, why: "an exemption lifts the gate rule from it"},
		"outside the agent's projects":   {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.Project = "other" }, why: `its project "other" is not one of the agent's`},
		"another cluster":                {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.DestServer = "https://192.0.2.1" }, why: "its destination is not the cluster"},
		"a namespace not configured":     {source: form(origHelm), cfg: func(c *agent.Config) { c.OptIn.Namespaces = []string{"other"} }, why: "protectedNamespaces"},
		"a laxer environment label":      {source: form(origHelm), edit: func(_ *ruleWorld, a *app) { a.Labels[agent.LabelAppEnv] = "dev" }, why: "differs from the environment of its namespace"},
		"a parent without the entries": {source: form(origHelm), edit: func(w *ruleWorld, a *app) {
			a.Owners = ownedBySet(w.optWorld)
			w.kube.appsets["tenants"] = agent.AppSet{Name: "tenants"}
		}, why: "does not ignore /spec/source"},
		"no answer about the environment": {source: form(origHelm), edit: func(w *ruleWorld, _ *app) { w.kube.nsReadErr["app-web-prod"] = errBoom }, why: "skipped this pass"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rule := tc.rule
			if rule == "" {
				rule = noRule
			}
			w := formWorld(t, rule, tc.cfg)
			if w.kube.nsReadErr == nil {
				w.kube.nsReadErr = map[string]error{}
			}
			w.addApp("web-prod", "app-web-prod", protect())
			w.setSpec("web-prod", tc.source, tc.sources...)
			if tc.edit != nil {
				tc.edit(w, &w.kube.apps[0])
			}
			before := w.app("web-prod")
			for i := 0; i < 3; i++ {
				_ = w.reconcile()
				w.clock.add(2 * time.Minute)
			}
			if got := w.app("web-prod"); w.kube.verbs["app"] != 0 || spec(got) != spec(before) || !reflect.DeepEqual(got.Annotations, before.Annotations) {
				t.Fatalf("written: %s", spec(got))
			}
			if st := w.status()[formKey]; !strings.Contains(st, tc.why) || strings.HasPrefix(st, agent.StatusSwitched) {
				t.Errorf("status %q, want %q in it", st, tc.why)
			}
			w.unadopted(0, 1)
			if name == "a leftover mark, no opt-in" && len(w.core.reports) != 0 {
				t.Errorf("the core was told of an opt-out that did not happen: %+v", w.core.reports)
			}
		})
	}
}

// What stops an adoption is said while the core cannot be reached too, not hidden behind the wait for it.
func TestABadFormIsNamedWhileTheCoreIsDown(t *testing.T) {
	w := formWorld(t, noRule, nil)
	w.addApp("web-prod", "app-web-prod", protect(), form(origHelm, origVals))
	w.core.down = true
	_ = w.reconcile()
	if st := w.status()[formKey]; !strings.HasPrefix(st, "blocked: ") || !strings.Contains(st, "more than one needs spec.sources") {
		t.Fatalf("status %q", st)
	}
	w.unadopted(0, 1)
}

// A plugin Application that somebody set up by hand has no adopt parameter: it is left alone, and it is not counted.
func TestAPluginApplicationSetUpByHandIsNotAdopted(t *testing.T) {
	for name, params := range map[string][]param{
		"its own values":       {{"app", "web"}, {"env", "prod"}, {"cluster", "hangar-prod"}, {"sources", arr(origHelm)}},
		"sources only":         {{"sources", arr(origHelm)}},
		"adopt with no value":  {{"adopt", ""}, {"sources", arr(origHelm)}},
		"another plugin's own": nil,
	} {
		for _, ann := range []map[string]string{nil, protect()} {
			w := formWorld(t, noRule, nil)
			src := formOf(formRepo, "main", "charts/web", params...)
			if params == nil {
				src = strings.Replace(form(origHelm), `"name":"clearance"`, `"name":"other"`, 1)
			}
			w.addApp("web-prod", "app-web-prod", ann, src)
			w.mustReconcile()
			w.mustReconcile()
			if w.kube.verbs["app"] != 0 || spec(w.app("web-prod")) != spec(agent.Application{Source: json.RawMessage(src)}) {
				t.Errorf("%s, %v: written", name, ann)
			}
			if st, ok := w.status()[formKey]; ann == nil && ok {
				t.Errorf("%s: an Application that never asked has a status: %q", name, st)
			}
			w.unadopted(0, 0)
		}
	}
}

// Only the repository, the revision and the path are compared: a ref or a directory on the git source does not matter, and
// a chart before it does not either.
func TestTheFormComparesThreeFieldsOfTheFirstGitSource(t *testing.T) {
	chart := `{"repoURL":"https://charts.example.test","chart":"web","targetRevision":"2.0.0","helm":{"valueFiles":["$vals/values.yaml"]}}`
	git := `{"repoURL":"https://git.example.test/org/gitops.git","targetRevision":"main","path":"charts/web","ref":"vals","directory":{"recurse":true}}`
	w := formWorld(t, noRule, nil)
	w.addApp("web-prod", "app-web-prod", protect())
	w.putForm("web-prod", chart, git)
	w.mustReconcile()
	if st := w.status()[formKey]; st != agent.StatusSwitched {
		t.Fatalf("status %q", st)
	}
	_, p := w.plugin("web-prod")
	sameRaw(t, p["sources"], arr(chart, git))
}

// A parent that puts the form back over a switched Application leaves the switched annotation: only the parameter stops an
// adoption, so it is adopted again.
func TestTheFormPutBackOverASwitchedApplicationIsAdoptedAgain(t *testing.T) {
	w := formWorld(t, noRule, nil)
	w.addApp("web-prod", "app-web-prod", protect(), form(origHelm))
	w.mustReconcile()
	want := spec(w.app("web-prod"))
	w.putForm("web-prod", newHelm2)
	if w.app("web-prod").Annotations[agent.AnnSwitched] != "source" {
		t.Fatal("setup: the annotation stays")
	}
	w.mustReconcile()
	if got := spec(w.app("web-prod")); got == want || !strings.HasPrefix(w.status()[formKey], agent.StatusSwitched) {
		t.Fatalf("not adopted again: %v %s", w.status(), got)
	}
	_, p := w.plugin("web-prod")
	sameRaw(t, p["sources"], arr(newHelm2))
}

// newHelm2 is origHelm with another value, at the same repository, revision and path.
const newHelm2 = `{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"main","helm":{"parameters":[{"name":"image.tag","value":"9.9.9"}]}}`

// At the report's limit, the pair of the form goes before that of an Application the agent cannot write.
func TestTheFormsPairGoesBeforeOneTheAgentCannotRewrite(t *testing.T) {
	old := agent.SetMaxReportPairs(1)
	defer agent.SetMaxReportPairs(old)
	w := formWorld(t, noRule, nil)
	w.addApp("aaa-prod", "app-aaa-prod", protect(), formOf(formRepo, "main", ".", param{"sources", arr(origHelm)})) // by hand, first by name
	w.addApp("web-prod", "app-web-prod", protect(), form(origHelm))
	w.mustReconcile()
	if !w.core.heldHas("web", "prod") || !strings.HasPrefix(w.status()[formKey], agent.StatusSwitched) {
		t.Fatalf("held %v, status %v", w.core.held, w.status())
	}
}

// An opt-out after the adoption puts back the real sources, not the form.
func TestAnOptOutAfterTheAdoptionGivesBackTheRealSources(t *testing.T) {
	for shape, srcs := range map[string][]string{"source": {origHelm}, "sources": {origHelm, origVals}} {
		t.Run(shape, func(t *testing.T) {
			w := formWorld(t, noRule, nil)
			w.addApp("web-prod", "app-web-prod", protect())
			w.putForm("web-prod", srcs...)
			w.mustReconcile()
			w.setAnn("web-prod", agent.AnnProtect, nil)
			w.clock.add(2 * time.Minute)
			w.mustReconcile()
			got := w.app("web-prod")
			if got.Annotations[agent.AnnSwitched] != "" {
				t.Fatalf("not put back: %v", w.status())
			}
			all := append([]json.RawMessage(nil), got.Sources...)
			if shape == "source" {
				all = append(all, got.Source)
			} else if len(got.Source) != 0 {
				t.Errorf("a source appeared: %s", got.Source)
			}
			if len(all) != len(srcs) {
				t.Fatalf("%d sources, want %d", len(all), len(srcs))
			}
			for i := range srcs {
				sameRaw(t, string(all[i]), srcs[i])
			}
		})
	}
}

// An Application that is deleted and created again under its name is adopted like a new one, and waits like a new one.
func TestAnApplicationCreatedAgainIsAdoptedAgain(t *testing.T) {
	for _, seen := range []bool{true, false} { // whether a pass ran while it was gone
		w := formWorld(t, noRule, nil)
		w.addApp("web-prod", "app-web-prod", protect(), form(origHelm))
		w.mustReconcile()
		want := spec(w.app("web-prod"))
		w.kube.apps = nil
		if seen {
			w.clock.add(2 * time.Minute)
			w.mustReconcile()
			if w.core.heldHas("web", "prod") {
				t.Fatal("setup: the pair of a deleted Application stays")
			}
		}
		w.addApp("web-prod", "app-web-prod", protect(), form(origHelm))
		w.core.down = true
		w.clock.add(6 * time.Minute)
		_ = w.reconcile()
		if w.app("web-prod").Annotations[agent.AnnSwitched] != "" {
			t.Fatalf("seen %v: adopted while the core cannot be reached", seen)
		}
		w.core.down = false
		w.clock.add(2 * time.Minute)
		w.mustReconcile()
		if got := spec(w.app("web-prod")); got != want {
			t.Fatalf("seen %v: %s\n%v", seen, got, w.status())
		}
	}
}

// Under an ApplicationSet with the parent-source annotation, an adopted Application follows its parent like a switched one.
func TestAnAdoptedApplicationFollowsItsParent(t *testing.T) {
	w := formWorld(t, noRule, nil)
	c := w.addApp("web-prod", "app-web-prod", map[string]string{agent.AnnProtect: "true", agent.AnnParentSource: arr(origHelm)}, form(origHelm))
	c.Owners = ownedBySet(w.optWorld)
	w.mustReconcile()
	_, p := w.plugin("web-prod")
	sameRaw(t, p["sources"], arr(origHelm))
	w.setAnn("web-prod", agent.AnnParentSource, str(arr(newHelm)))
	w.mustReconcile()
	_, p = w.plugin("web-prod")
	sameRaw(t, p["sources"], arr(newHelm))
	w.unadopted(0, 0)
}

// The state on disk can be older than what the core took last. After a restart its pairs are no proof, also when the pass sends no
// report, because another Application has no environment.
func TestTheFormWaitsForAReportOfThisRun(t *testing.T) {
	w := formWorld(t, noRule, nil)
	w.addApp("web-prod", "app-web-prod", protect())
	w.mustReconcile() // the core has taken the pair, and the state has it
	w.putForm("web-prod", origHelm)
	before := spec(w.app("web-prod"))
	w.addApp("api-prod", "app-api-prod", protect())
	w.kube.nsReadErr["app-api-prod"] = errBoom
	w.a = w.restartRule()
	_ = w.reconcile()
	if spec(w.app("web-prod")) != before {
		t.Fatal("adopted on the pairs that an earlier run left in the state")
	}
	delete(w.kube.nsReadErr, "app-api-prod")
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	w.clock.add(2 * time.Minute)
	w.mustReconcile()
	if !strings.HasPrefix(w.status()[formKey], agent.StatusSwitched) {
		t.Fatalf("adopted once the core has taken a report: %v", w.status())
	}
}

// A pass that stops early says why for each Application in the form, and keeps what the status said of the others.
func TestAPassThatStopsSaysWhyNothingIsAdopted(t *testing.T) {
	w := formWorld(t, "not a rule", nil)
	const other, was = "argocd-apps/api-prod", "from an earlier pass"
	w.kube.data["clearance-system/clearance-argocd-agent-state"] = map[string]string{"optin.json": fmt.Sprintf("{%q:%q}", other, was)}
	w.addApp("web-prod", "app-web-prod", protect(), form(origHelm))
	if err := w.reconcile(); err == nil {
		t.Fatal("setup: a rule that cannot be read stops the pass")
	}
	if st := w.status(); !strings.HasPrefix(st[formKey], "blocked: nothing is switched: ") || st[other] != was {
		t.Fatalf("the status of a pass that stopped: %v", st)
	}
	w.writeRule(noRule)
	w.mustReconcile()
	if st := w.status()[formKey]; strings.HasPrefix(st, "blocked") {
		t.Fatalf("the status after the rule is good again: %s", st)
	}
}

// The metric is there only with the opt-in on, and it counts the form also while a pass cannot adopt anything.
func TestTheUnadoptedMetric(t *testing.T) {
	if got := newWorld(t).metrics(); strings.Contains(got, "clearance_agent_unadopted_applications") {
		t.Errorf("the metric of an agent without the opt-in:\n%s", got)
	}
	w := formWorld(t, "not a rule", nil)
	w.addApp("web-prod", "app-web-prod", protect(), form(origHelm))
	w.addApp("api-prod", "app-api-prod", protect())
	w.unadopted(0, 0) // no pass yet
	if err := w.reconcile(); err == nil {
		t.Fatal("setup: a rule that cannot be read stops the pass")
	}
	w.unadopted(0, 1)
	w.writeRule(noRule)
	w.mustReconcile()
	w.unadopted(0, 0)
}

// The examples of the form in docs/gate/annotation-parent.md, given to the agent: each is adopted, and the parent-source
// annotation beside it names the same sources, so that the next pass follows nothing.
func TestAdoptionFormDocExamples(t *testing.T) {
	raw, err := os.ReadFile("../../../../docs/gate/annotation-parent.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "<!-- adoption form example: ", "<!-- parent-source example: adoption ")
	doc = strings.ReplaceAll(doc, "<domain>/", strings.TrimSuffix(agent.AnnProtect, "protect"))

	var set struct {
		Spec struct {
			Generators []struct {
				List struct {
					Elements []map[string]any `yaml:"elements"`
				} `yaml:"list"`
			} `yaml:"generators"`
			TemplatePatch string `yaml:"templatePatch"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(docExample(t, doc, "adoption applicationset")), &set); err != nil {
		t.Fatal(err)
	}
	tpl, err := template.New("patch").Option("missingkey=error").Funcs(template.FuncMap{
		"list":   func(v ...any) []any { return v },
		"toJson": func(v any) string { b, _ := json.Marshal(v); return string(b) },
		"quote":  func(v any) string { return fmt.Sprintf("%q", fmt.Sprint(v)) },
	}).Parse(set.Spec.TemplatePatch)
	if err != nil {
		t.Fatal(err)
	}
	var patched strings.Builder
	if err := tpl.Execute(&patched, set.Spec.Generators[0].List.Elements[0]); err != nil {
		t.Fatal(err)
	}

	for name, example := range map[string]string{"app-of-apps": docExample(t, doc, "adoption app-of-apps"), "applicationset": patched.String()} {
		t.Run(name, func(t *testing.T) {
			v, src := annotationOf(t, []byte(example))
			w := formWorld(t, noRule, nil)
			c := w.addApp("web-prod", "app-web-prod", map[string]string{agent.AnnProtect: "true", agent.AnnParentSource: v}, string(src))
			c.Owners = ownedBySet(w.optWorld)
			w.mustReconcile()
			if w.kube.verbs["app"] != 1 || w.app("web-prod").Annotations[agent.AnnSwitched] != "source" {
				t.Fatalf("not adopted: %v", w.status())
			}
			_, p := w.plugin("web-prod")
			sameRaw(t, p["sources"], v)
			w.mustReconcile()
			if w.kube.verbs["app"] != 1 {
				t.Error("the annotation names other sources than the form: the next pass wrote again")
			}
		})
	}
}
