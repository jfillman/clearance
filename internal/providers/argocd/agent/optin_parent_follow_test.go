package agent_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// parentKube is the world's fake cluster, except that the owning ApplicationSet is read through the real REST
// implementation from a stand-in API server whose JSON the test edits: the parent's template is whatever that JSON
// says, however the agent comes to read it.
type parentKube struct {
	*fakeKube
	api *agent.API
}

func (p parentKube) GetApplicationSet(ctx context.Context, name string) (agent.AppSet, error) {
	return p.api.GetApplicationSet(ctx, name)
}

// TestSwitchedAppFollowsParentSourceChanges: once an Application is on the plugin, the parent ApplicationSet (which
// ignores /spec/source and /spec/sources, as the docs say it must) no longer rewrites the Application, so a change to
// the parent's template source (a chart's targetRevision, a Helm value) reaches the Application only if the agent
// carries it into the plugin's `sources` parameter. It must.
func TestSwitchedAppFollowsParentSourceChanges(t *testing.T) {
	const (
		before = `{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"1.0.0","helm":{"parameters":[{"name":"image.tag","value":"1.2.3"}]}}`
		after  = `{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"2.0.0","helm":{"parameters":[{"name":"image.tag","value":"9.9.9"}]}}`
	)
	var mu sync.Mutex
	templateSource := before
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasSuffix(r.URL.Path, "/applicationsets/tenants") {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"metadata":{"name":"tenants"},"spec":{` +
			`"ignoreApplicationDifferences":[{"jsonPointers":["/spec/source","/spec/sources"]}],` +
			`"preservedFields":{"annotations":["clearance.hangar.io/switched"]},` +
			`"template":{"spec":{"source":` + templateSource + `}}}}`))
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tok, []byte("sa-token\n"), 0o600)

	w := newOptWorld(t)
	k := parentKube{w.kube, &agent.API{Base: srv.URL, TokenFile: tok, Client: srv.Client(), Grants: agent.DefaultGrantAPI, ArgoNS: "argocd-apps"}}
	a, err := agent.New(agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		OptIn: agent.OptIn{Enabled: true, DenyApps: agent.DefaultDenyApps, Namespaces: []string{"*"}}},
		k, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(bg); err != nil {
		t.Fatal(err)
	}
	w.a = a

	// The generated Application: owned by the ApplicationSet, carrying the template's source.
	c := w.addApp("web-prod", "app-web-prod", protect(), before)
	c.Owners = []agent.OwnerRef{{Kind: "ApplicationSet", Name: "tenants"}}

	w.mustReconcile() // the switch
	if !w.isSwitched("web-prod") {
		t.Fatalf("the Application was not switched: %v", w.kube.log)
	}
	_, p := w.plugin("web-prod")
	sameRaw(t, p["sources"], "["+before+"]")

	// The parent's template changes: a new chart revision and a new Helm value. The ApplicationSet ignores
	// /spec/source, so it leaves the generated Application's own source as it is.
	mu.Lock()
	templateSource = after
	mu.Unlock()
	w.clock.add(11 * time.Minute) // past the write throttle, so only a missing rewrite can fail this test
	w.mustReconcile()
	w.mustReconcile()

	_, p = w.plugin("web-prod")
	var got []json.RawMessage
	if err := json.Unmarshal([]byte(p["sources"]), &got); err != nil || len(got) != 1 {
		t.Fatalf("the sources parameter: %q (%v)", p["sources"], err)
	}
	sameRaw(t, string(got[0]), after) // fails: the parameter still holds what the Application had at the switch
}
