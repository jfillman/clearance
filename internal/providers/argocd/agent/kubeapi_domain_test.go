package agent_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// ForGroup reads and writes the product domain's group, with the grant labels under its prefix; the agent's code still
// names them under the legacy prefix. Namespace labels are not translated.
func TestKubeAPIForGroup(t *testing.T) {
	var mu sync.Mutex
	var calls, bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		bodies = append(bodies, string(b))
		switch {
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/validatingadmissionpolicies"):
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"old"},"spec":{"paramKind":{"apiVersion":"clearance.hangar.io/v1","kind":"ClearanceGrant"}}},` +
				`{"metadata":{"name":"new"},"spec":{"paramKind":{"apiVersion":"clearance.example/v1","kind":"ClearanceGrant"}}},{"metadata":{"name":"none"},"spec":{}}]}`))
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/customresourcedefinitions/clearancegrants.clearance.example"):
			w.WriteHeader(404)
		case r.Method == "GET":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"g","namespace":"app-a","labels":{"clearance.example/active":"true","app.kubernetes.io/managed-by":"clearance-argocd-agent"}}}]}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tok, []byte("t"), 0o600)
	legacy := &agent.API{Base: srv.URL, TokenFile: tok, Client: srv.Client(), Grants: agent.DefaultGrantAPI, ArgoNS: "argocd-apps"}
	n, _ := product.New("clearance.example")
	k := legacy.ForGroup(n)
	if k.Grants.Group != "clearance.example" || k.Grants.Version != "v1" || legacy.Grants.Group != "clearance.hangar.io" {
		t.Fatalf("groups: %+v %+v", k.Grants, legacy.Grants)
	}
	gs, err := k.ListGrants(bg)
	if err != nil || len(gs) != 1 || !gs[0].Active() {
		t.Fatalf("read back under the legacy names: %+v %v", gs, err)
	}
	g := agent.Grant{Namespace: "app-a", Name: "g", Labels: map[string]string{agent.LabelActive: "true", agent.LabelChange: "c", agent.LabelManagedBy: agent.ManagedBy}}
	if err := k.CreateGrant(bg, g); err != nil {
		t.Fatal(err)
	}
	if err := k.UpdateGrant(bg, agent.Grant{Namespace: "app-a", Name: "g", Labels: map[string]string{agent.LabelManagedBy: agent.ManagedBy}}, g); err != nil {
		t.Fatal(err)
	}
	create, update := bodies[len(bodies)-2], bodies[len(bodies)-1]
	if !strings.Contains(calls[len(calls)-2], "/apis/clearance.example/v1/namespaces/app-a/clearancegrants") ||
		!strings.Contains(create, `"clearance.example/active":"true"`) || !strings.Contains(create, `"clearance.example/change":"c"`) ||
		strings.Contains(create, "clearance.hangar.io") || !strings.Contains(create, `"apiVersion":"clearance.example/v1"`) {
		t.Fatalf("create: %s %s", calls[len(calls)-2], create)
	}
	if !strings.Contains(update, `"clearance.example/active":null`) || strings.Contains(update, "clearance.hangar.io") {
		t.Fatalf("update clears the active label under the domain's prefix: %s", update)
	}
	if _, _, err := k.ListActiveGrants(bg); err != nil || !strings.Contains(calls[len(calls)-1], "labelSelector=clearance.example%2Factive%3Dtrue") {
		t.Fatalf("active selector: %v %s", err, calls[len(calls)-1])
	}
	if present, err := k.GrantCRDPresent(bg); err != nil || present {
		t.Fatalf("crd: %v %v", present, err)
	}
	pols, err := legacy.PoliciesReadingGrants(bg)
	if err != nil || len(pols) != 1 || pols[0] != "old" {
		t.Fatalf("policies reading the legacy grants: %v %v", pols, err)
	}
}
