package agent_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// CF-19: a switched Application follows its parent's source through the parent-source annotation.

const newHelm = `{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"2.0.0","helm":{"valueFiles":["values.yaml"],"parameters":[{"name":"image.tag","value":"9.9.9"}]}}`
const newVals = `{"repoURL":"https://git.example.test/org/gitops.git","targetRevision":"v2","ref":"vals"}`

// ownedBySet puts the tenants ApplicationSet (as "What the parent must say" asks) in the cluster and returns the owner.
func ownedBySet(w *optWorld) []agent.OwnerRef {
	w.kube.appsets["tenants"] = agent.AppSet{Name: "tenants",
		IgnoreApplicationDifferences: []agent.IgnoreDifference{{JSONPointers: []string{"/spec/source", "/spec/sources"}}},
		PreservedAnnotations:         []string{agent.AnnSwitched}}
	return []agent.OwnerRef{{Kind: "ApplicationSet", Name: "tenants"}}
}

// switchedChild is an Application the tenants ApplicationSet owns, switched by the agent from srcs.
func switchedChild(t *testing.T, srcs ...string) *optWorld {
	t.Helper()
	w := newOptWorld(t)
	c := w.addApp("web-prod", "app-web-prod", protect(), srcs...)
	c.Owners = ownedBySet(w)
	w.mustReconcile()
	if !w.isSwitched("web-prod") {
		t.Fatalf("the Application was not switched: %v", w.kube.log)
	}
	return w
}

func optStatus(w *optWorld, key string) string {
	var st map[string]string
	_ = json.Unmarshal([]byte(w.kube.data["clearance-system/clearance-argocd-agent-state"]["optin.json"]), &st)
	return st[key]
}

func arr(srcs ...string) string { return "[" + strings.Join(srcs, ",") + "]" }

// (a) a switched child whose annotation differs is rewritten with the new sources, and the shape marker is kept.
func TestParentSourceIsFollowed(t *testing.T) {
	for name, tc := range map[string]struct{ from, to []string }{
		"source":  {[]string{origHelm}, []string{newHelm}},
		"sources": {[]string{origHelm, origVals}, []string{newHelm, newVals}},
	} {
		t.Run(name, func(t *testing.T) {
			w := switchedChild(t, tc.from...)
			w.setAnn("web-prod", agent.AnnParentSource, str(arr(tc.to...)))
			before := w.writes()["app"]
			w.mustReconcile()
			if got := w.writes()["app"] - before; got != 1 {
				t.Fatalf("want one write of the Application, got %d: %v", got, w.kube.log)
			}
			v, p := w.plugin("web-prod")
			sameRaw(t, p["sources"], arr(tc.to...))
			if v.TargetRevision != "2.0.0" || v.Path != "charts/web" {
				t.Errorf("the plugin source carries the new git source: %+v", v)
			}
			app := w.app("web-prod")
			if app.Annotations[agent.AnnSwitched] != name || p["switched"] != name {
				t.Errorf("the shape marker is kept: annotation %q parameter %q", app.Annotations[agent.AnnSwitched], p["switched"])
			}
			if name == "sources" && (len(app.Sources) != 1 || len(app.Source) != 0) {
				t.Errorf("the shape is kept: %s %v", app.Source, app.Sources)
			}
			if st := optStatus(w, "argocd-apps/web-prod"); st != agent.StatusSwitched {
				t.Errorf("status: %q", st)
			}
			// And it stays: the next pass writes nothing.
			before = w.writes()["app"]
			w.mustReconcile()
			if w.writes()["app"] != before {
				t.Errorf("a second pass wrote again: %v", w.kube.log)
			}
		})
	}
}

// (b) the same sources: no write.
func TestParentSourceSameAsThePluginsIsNoWrite(t *testing.T) {
	w := switchedChild(t)
	// Same sources, other key order and spacing: compared as JSON.
	w.setAnn("web-prod", agent.AnnParentSource, str(`[ {"targetRevision":"main","path":"charts/web","repoURL":"https://git.example.test/org/gitops.git","helm":{"parameters":[{"value":"1.2.3","name":"image.tag"}],"valueFiles":["values.yaml"]}} ]`))
	before := w.writes()
	w.mustReconcile()
	w.noNewWrites(before, "the same sources", "put") // the status ConfigMap
	_, p := w.plugin("web-prod")
	sameRaw(t, p["sources"], arr(origHelm))
	if st := optStatus(w, "argocd-apps/web-prod"); st != agent.StatusSwitched {
		t.Errorf("status: %q", st)
	}
}

// (c) a value the agent refuses: blocked, warned, and the Application keeps its sources.
func TestParentSourceRefused(t *testing.T) {
	big := `[{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","helm":{"values":"` + strings.Repeat("a", agent.MaxParentSourceBytes) + `"}}]`
	cases := map[string]struct {
		srcs []string
		v    string
		why  string
	}{
		"invalid JSON":           {nil, `[{"repoURL":`, "not a JSON array"},
		"not an array":           {nil, newHelm, "not a JSON array"},
		"an empty array":         {nil, `[]`, "empty array"},
		"an item not an object":  {nil, `["charts/web"]`, "not a JSON object"},
		"over 64 KiB":            {nil, big, "over the limit"},
		"no git source":          {nil, `[{"repoURL":"https://charts.example.test","chart":"web","targetRevision":"2.0.0"}]`, "no git source"},
		"an OCI chart only":      {nil, `[{"repoURL":"oci://registry.example.test/charts","chart":"web","targetRevision":"2.0.0"}]`, "no git source"},
		"a source with a plugin": {nil, `[{"repoURL":"https://git.example.test/org/gitops.git","path":".","plugin":{"name":"other"}}]`, "uses a plugin"},
		"two sources for one":    {nil, arr(newHelm, newVals), "switched from one source"},
		"a Plugin field":         {nil, `[{"repoURL":"https://git.example.test/org/gitops.git","path":".","Plugin":{"name":"other"}}]`, "uses a plugin"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := switchedChild(t, tc.srcs...)
			w.setAnn("web-prod", agent.AnnParentSource, str(tc.v))
			before := w.writes()
			w.mustReconcile()
			w.noNewWrites(before, name, "put") // the status ConfigMap
			_, p := w.plugin("web-prod")
			sameRaw(t, p["sources"], arr(origHelm))
			st := optStatus(w, "argocd-apps/web-prod")
			if !strings.HasPrefix(st, "blocked: the parent-source annotation is refused, and the Application keeps its sources: ") || !strings.Contains(st, tc.why) {
				t.Errorf("status: %q", st)
			}
		})
	}
}

// (d) an Application that is not switched, or has no parent: the annotation is ignored, with a note, and not written.
func TestParentSourceIgnored(t *testing.T) {
	t.Run("not switched", func(t *testing.T) {
		w := newOptWorld(t)
		c := w.addApp("web-prod", "app-web-prod", map[string]string{agent.AnnProtect: "true", agent.AnnParentSource: arr(newHelm)})
		c.Owners = ownedBySet(w)
		w.mustReconcile()
		// It is switched from its own spec, which is live: the annotation is not what it is built from.
		_, p := w.plugin("web-prod")
		sameRaw(t, p["sources"], arr(origHelm))
		if st := optStatus(w, "argocd-apps/web-prod"); !strings.Contains(st, "the parent-source annotation is not read: the Application is not switched yet") {
			t.Errorf("status: %q", st)
		}
	})
	t.Run("not opted in", func(t *testing.T) {
		w := newOptWorld(t)
		c := w.addApp("web-prod", "app-web-prod", map[string]string{agent.AnnParentSource: arr(newHelm)})
		c.Owners = ownedBySet(w)
		w.mustReconcile()
		if w.isSwitched("web-prod") || w.writes()["app"] != 0 {
			t.Fatalf("an Application that does not ask was written: %v", w.kube.log)
		}
	})
	t.Run("no parent", func(t *testing.T) {
		w := newOptWorld(t)
		w.addApp("web-prod", "app-web-prod", protect())
		w.mustReconcile()
		w.setAnn("web-prod", agent.AnnParentSource, str(arr(newHelm)))
		before := w.writes()
		w.mustReconcile()
		w.noNewWrites(before, "an Application without a parent", "put") // the status ConfigMap
		_, p := w.plugin("web-prod")
		sameRaw(t, p["sources"], arr(origHelm))
		if st := optStatus(w, "argocd-apps/web-prod"); st != agent.StatusSwitched+" (the parent-source annotation is ignored: no parent owns the Application)" {
			t.Errorf("status: %q", st)
		}
	})
}

// (e) an opt-out after a follow puts back the followed sources: the parent's current intent.
func TestRestoreAfterAFollowRestoresTheFollowedSources(t *testing.T) {
	w := switchedChild(t)
	w.setAnn("web-prod", agent.AnnParentSource, str(arr(newHelm)))
	w.mustReconcile()
	_, p := w.plugin("web-prod")
	sameRaw(t, p["sources"], arr(newHelm))
	w.setAnn("web-prod", agent.AnnProtect, nil)
	w.clock.add(70 * time.Second) // past the report debounce
	w.mustReconcile()
	got := w.app("web-prod")
	if w.isSwitched("web-prod") || got.Annotations[agent.AnnSwitched] != "" || len(got.Sources) != 0 {
		t.Fatalf("not restored: %v %s %v", got.Annotations, got.Source, got.Sources)
	}
	sameRaw(t, string(got.Source), newHelm)
}

// A write the parent check refuses is not made: the follow goes through the same check as a switch.
func TestParentSourceFollowNeedsTheParentCheck(t *testing.T) {
	w := switchedChild(t)
	w.kube.appsets["tenants"] = agent.AppSet{Name: "tenants"} // the entry is gone: a write would be put back
	w.setAnn("web-prod", agent.AnnParentSource, str(arr(newHelm)))
	before := w.writes()
	w.mustReconcile()
	w.noNewWrites(before, "a follow under a parent that would put the original back", "put") // the status ConfigMap
	if st := optStatus(w, "argocd-apps/web-prod"); !strings.Contains(st, "does not ignore /spec/source") {
		t.Errorf("status: %q", st)
	}
}

// The annotation's name derives from the product domain: the legacy prefix, and the domain's when one is set (read
// first from step 2).
func TestParentSourceUnderTheProductDomain(t *testing.T) {
	if want := (product.Names{}).Key("parent-source"); agent.AnnParentSource != want {
		t.Fatalf("the legacy name: %q", agent.AnnParentSource)
	}
	for _, step := range []product.Step{product.Step1, product.Step2, product.Step3} {
		w := newOptWorld(t)
		w.a = mustAgent(t, w, func(c *agent.Config) {
			c.Product = product.Migration{Names: product.Names{Domain: "clearance.example"}, Step: step}
		})
		c := w.addApp("web-prod", "app-web-prod", protect())
		c.Owners = ownedBySet(w)
		w.mustReconcile()
		w.setAnn("web-prod", "clearance.example/parent-source", str(arr(newHelm)))
		w.mustReconcile()
		_, p := w.plugin("web-prod")
		sameRaw(t, p["sources"], arr(newHelm))
	}
}

// Numbers are compared as written: an integer past 2^53 that changes is a change (float64 would call them equal).
func TestParentSourceComparesLargeNumbersExactly(t *testing.T) {
	src := func(id string) string {
		return `{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"main","helm":{"valuesObject":{"id":` + id + `}}}`
	}
	w := switchedChild(t, src("9007199254740992"))
	w.setAnn("web-prod", agent.AnnParentSource, str(arr(src("9007199254740993"))))
	before := w.writes()["app"]
	w.mustReconcile()
	if w.writes()["app"] != before+1 {
		t.Fatalf("the changed number was not followed: %v", w.kube.log)
	}
	_, p := w.plugin("web-prod")
	if !strings.Contains(p["sources"], "9007199254740993") {
		t.Errorf("the sources parameter: %s", p["sources"])
	}
}
