package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
)

// SEP-18 (D-1): the namespace labels, the Application annotations and the wait Job's label at each step. Reads accept
// both prefixes at every step (the primary's first, "true" under either for protection); writes set the legacy key at
// step 1, both at step 2 and the domain's alone at step 3; a legacy read at step 3 counts as deprecated.

const (
	oldP = "clearance.hangar.io/"
	newP = "clearance.example/"
)

func migrationAt(t *testing.T, step string) product.Migration {
	t.Helper()
	d := "clearance.example"
	if step == "" {
		d = product.LegacyDomain
	}
	m, err := product.NewMigration(d, step)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// keysCluster is a fake API server holding namespaces and one Application, recording each write's body.
type keysCluster struct {
	mu      sync.Mutex
	ns      map[string]map[string]string
	app     map[string]string // the Application's annotations
	patches []string
	srv     *httptest.Server
}

func newKeysCluster(t *testing.T) *keysCluster {
	c := &keysCluster{ns: map[string]map[string]string{}}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		meta := func(name string, labels map[string]string) map[string]any {
			return map[string]any{"metadata": map[string]any{"name": name, "labels": labels, "resourceVersion": "1"}}
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces":
			sel := r.URL.Query().Get("labelSelector")
			k, v, _ := strings.Cut(sel, "=")
			var items []any
			for n, l := range c.ns {
				if l[k] == v {
					items = append(items, meta(n, l))
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/"):
			l, ok := c.ns[strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(meta("x", l))
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/applications"):
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"resourceVersion": "9"}, "items": []any{
				map[string]any{"metadata": map[string]any{"name": "a", "namespace": "argocd", "annotations": c.app, "resourceVersion": "9"}}}})
		case r.Method == "PATCH":
			c.patches = append(c.patches, string(b))
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *keysCluster) api(t *testing.T, m product.Migration) *API {
	tok := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tok, []byte("t"), 0o600)
	return &API{Base: c.srv.URL, TokenFile: tok, Client: c.srv.Client(), Grants: DefaultGrantAPI, ArgoNS: "argocd", Domain: m}
}

func (c *keysCluster) lastPatch(t *testing.T) map[string]any {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.patches) == 0 {
		t.Fatal("no patch was sent")
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(c.patches[len(c.patches)-1]), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNamespaceLabelsAreReadUnderBothPrefixes(t *testing.T) {
	for _, step := range []string{"", "1", "2", "3"} {
		m := migrationAt(t, step)
		c := newKeysCluster(t)
		c.ns["by-old"] = map[string]string{oldP + "protected": "true", oldP + "environment": "stage"}
		c.ns["by-new"] = map[string]string{newP + "protected": "true", newP + "environment": "dev"}
		c.ns["both"] = map[string]string{oldP + "protected": "true", newP + "protected": "true", oldP + "environment": "a", newP + "environment": "b"}
		// Fail closed: "false" under the primary does not take away the other's "true".
		c.ns["split"] = map[string]string{oldP + "protected": "true", newP + "protected": "false"}
		before := deprecation.Default.Count(deprecation.LegacyGateKeys)
		got, err := c.api(t, m).ProtectedNamespaces(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for n, l := range got {
			names = append(names, n)
			if l[LabelProtected] != "true" {
				t.Errorf("step %q: %s reads as unprotected: %v", step, n, l)
			}
			for k := range l {
				if step != "" && strings.HasPrefix(k, newP) {
					t.Errorf("step %q: %s keeps the domain's key %s: the agent's code reads the legacy names", step, n, k)
				}
			}
		}
		sort.Strings(names)
		want := []string{"both", "by-new", "by-old", "split"}
		if step == "" {
			want = []string{"both", "by-old", "split"} // no migration: the legacy label alone
		}
		if !reflect.DeepEqual(names, want) {
			t.Errorf("step %q: protected %v, want %v", step, names, want)
		}
		if step != "" {
			if e := got["by-new"][LabelEnvironment]; e != "dev" {
				t.Errorf("step %q: the domain's environment label reads %q", step, e)
			}
			wantBoth := map[string]string{"1": "a", "2": "b", "3": "b"}[step]
			if e := got["both"][LabelEnvironment]; e != wantBoth {
				t.Errorf("step %q: both environment labels read %q, want the primary's %q", step, e, wantBoth)
			}
		}
		reads := deprecation.Default.Count(deprecation.LegacyGateKeys) - before
		if (reads > 0) != (step == "3") {
			t.Errorf("step %q: %d deprecated reads", step, reads)
		}
	}
}

func TestTheAgentLabelsNamespacesAsTheStepSays(t *testing.T) {
	want := map[string][]string{"": {oldP}, "1": {oldP}, "2": {newP, oldP}, "3": {newP}}
	for step, prefixes := range want {
		c := newKeysCluster(t)
		c.ns["app"] = map[string]string{}
		k := c.api(t, migrationAt(t, step))
		if err := k.SetNamespaceProtected(context.Background(), "app", true); err != nil {
			t.Fatal(err)
		}
		labels, _ := c.lastPatch(t)["metadata"].(map[string]any)["labels"].(map[string]any)
		wantLabels := map[string]any{}
		for _, p := range prefixes {
			wantLabels[p+"protected"], wantLabels[p+"protected-by"] = "true", ProtectedByOptIn
		}
		if !reflect.DeepEqual(labels, wantLabels) {
			t.Errorf("step %q: labels %v, want %v", step, labels, wantLabels)
		}
		// Taking the label off takes it off under every prefix the agent put it under.
		c.ns["app"] = map[string]string{oldP + "protected": "true", oldP + "protected-by": "optin", newP + "protected": "true", newP + "protected-by": "optin"}
		if err := k.SetNamespaceProtected(context.Background(), "app", false); err != nil {
			t.Fatal(err)
		}
		labels, _ = c.lastPatch(t)["metadata"].(map[string]any)["labels"].(map[string]any)
		n := 4
		if step == "" {
			n = 2 // no migration: the domain's keys mean nothing
		}
		if len(labels) != n {
			t.Errorf("step %q: unlabel %v", step, labels)
		}
		// An operator's label under either prefix is never the agent's to remove.
		c.ns["app"] = map[string]string{oldP + "protected": "true", oldP + "protected-by": "optin", newP + "protected": "true"}
		if err := k.SetNamespaceProtected(context.Background(), "app", false); step != "" && err != ErrNotOurs {
			t.Errorf("step %q: removing next to an operator's label: %v", step, err)
		}
	}
}

// At step 2 and 3 a namespace the agent labelled at step 1 lacks the domain's key: it is marked behind, and labelling
// it again adds only what is missing.
func TestTheAgentsOwnLabelCatchesUpWithTheStep(t *testing.T) {
	c := newKeysCluster(t)
	c.ns["app"] = map[string]string{oldP + "protected": "true", oldP + "protected-by": "optin"}
	for step, behind := range map[string]bool{"1": false, "2": true, "3": true} {
		k := c.api(t, migrationAt(t, step))
		l, err := k.GetNamespaceLabels(context.Background(), "app")
		if err != nil {
			t.Fatal(err)
		}
		if (l[labelKeysBehind] != "") != behind {
			t.Errorf("step %s: behind %v", step, l[labelKeysBehind] != "")
		}
		if !behind {
			continue
		}
		if err := k.SetNamespaceProtected(context.Background(), "app", true); err != nil {
			t.Fatal(err)
		}
		labels, _ := c.lastPatch(t)["metadata"].(map[string]any)["labels"].(map[string]any)
		if !reflect.DeepEqual(labels, map[string]any{newP + "protected": "true", newP + "protected-by": "optin"}) {
			t.Errorf("step %s: catch-up labels %v", step, labels)
		}
	}
	// An operator's namespace is never marked behind, and never labelled by the agent.
	c.ns["ops"] = map[string]string{oldP + "protected": "true"}
	k := c.api(t, migrationAt(t, "3"))
	if l, _ := k.GetNamespaceLabels(context.Background(), "ops"); l[labelKeysBehind] != "" {
		t.Error("an operator's namespace is marked behind")
	}
	n := len(c.patches)
	if err := k.SetNamespaceProtected(context.Background(), "ops", true); err != nil || len(c.patches) != n {
		t.Errorf("the agent labelled an operator's namespace: %v", err)
	}
}

func TestApplicationAnnotationsFollowTheStep(t *testing.T) {
	for _, step := range []string{"", "1", "2", "3"} {
		m := migrationAt(t, step)
		for _, p := range []string{oldP, newP} {
			if step == "" && p == newP {
				continue
			}
			c := newKeysCluster(t)
			c.app = map[string]string{p + "protect": "true", p + "switched": "source"}
			k := c.api(t, m)
			apps, _, err := k.ListApplications(context.Background())
			if err != nil || len(apps) != 1 {
				t.Fatal(err)
			}
			a := apps[0]
			if a.Annotations[AnnProtect] != "true" || a.Annotations[AnnSwitched] != "source" {
				t.Errorf("step %q, %s: the opt-in reads %v", step, p, a.Annotations)
			}
			// Restoring takes the marker off wherever it is; switching writes it as the step says.
			if err := k.UpdateApplicationSource(context.Background(), a, SourceEdit{Source: json.RawMessage(`{"repoURL":"x"}`)}); err != nil {
				t.Fatal(err)
			}
			var ops []map[string]any
			_ = json.Unmarshal([]byte(c.patches[len(c.patches)-1]), &ops)
			if !hasOp(ops, "remove", p+"switched") || len(annOps(ops)) != 1 {
				t.Errorf("step %q, %s: restore ops %v", step, p, ops)
			}
			if err := k.UpdateApplicationSource(context.Background(), a, SourceEdit{Source: json.RawMessage(`{}`), Switched: "sources"}); err != nil {
				t.Fatal(err)
			}
			ops = nil
			_ = json.Unmarshal([]byte(c.patches[len(c.patches)-1]), &ops)
			for _, w := range m.WriteKeys("switched") {
				if !hasOp(ops, "add", w) {
					t.Errorf("step %q, %s: switch does not write %s: %v", step, p, w, ops)
				}
			}
			for _, r := range m.ReadKeys("switched") {
				written := false
				for _, w := range m.WriteKeys("switched") {
					written = written || w == r
				}
				if !written && strings.HasPrefix(r, p) && !hasOp(ops, "remove", r) {
					t.Errorf("step %q: the marker under %s, which the step no longer writes, stays: %v", step, r, ops)
				}
			}
		}
	}
}

func annOps(ops []map[string]any) []map[string]any {
	var out []map[string]any
	for _, o := range ops {
		if p, _ := o["path"].(string); strings.HasPrefix(p, "/metadata/annotations/") {
			out = append(out, o)
		}
	}
	return out
}

func hasOp(ops []map[string]any, op, key string) bool {
	path := "/metadata/annotations/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
	for _, o := range ops {
		if o["op"] == op && o["path"] == path {
			return true
		}
	}
	return false
}

func TestTheWaitJobLabelIsReadUnderBothPrefixes(t *testing.T) {
	for _, step := range []string{"", "1", "2", "3"} {
		pin := testPin
		pin.Product = migrationAt(t, step)
		for _, p := range []string{oldP, newP} {
			o := waitObject(t, func(_ map[string]any, o *ObjectDetail) { o.Labels = map[string]string{p + "injected": "wait"} })
			before := deprecation.Default.Count(deprecation.LegacyGateKeys)
			got := isWaitJob(o, pin)
			if want := step != "" || p == oldP; got != want {
				t.Errorf("step %q, %s: wait Job %v, want %v", step, p, got, want)
			}
			if dep := deprecation.Default.Count(deprecation.LegacyGateKeys) > before; dep != (step == "3" && p == oldP) {
				t.Errorf("step %q, %s: deprecated read %v", step, p, dep)
			}
		}
	}
}

func TestAnApplicationSetMustPreserveAKeyTheStepWrites(t *testing.T) {
	for step, ok := range map[string][2]bool{"": {true, false}, "1": {true, false}, "2": {true, true}, "3": {false, true}} {
		m := migrationAt(t, step)
		if got := [2]bool{preservesSwitched([]string{oldP + "switched"}, m), preservesSwitched([]string{newP + "switched"}, m)}; got != ok {
			t.Errorf("step %q: preserving the legacy, the domain's key: %v, want %v", step, got, ok)
		}
	}
}
