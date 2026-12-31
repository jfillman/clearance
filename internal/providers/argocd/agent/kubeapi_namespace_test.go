package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The chart gives the agent list on Namespaces and not get, so one Namespace is read with a list of its name.
func TestOneNamespaceIsReadWithAList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Query().Get("fieldSelector") {
		case "metadata.name=app":
			fmt.Fprint(w, `{"items": [{"metadata": {"name": "app", "annotations": {"a": "b"}}}]}`)
		case "metadata.name=broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			fmt.Fprint(w, `{"items": []}`)
		}
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := &API{Base: srv.URL, TokenFile: tok, Client: srv.Client(), Grants: DefaultGrantAPI, ArgoNS: "argocd"}
	o, err := k.GetNamespace(context.Background(), "app")
	if err != nil || o.Kind != "Namespace" || o.Name != "app" || o.Annotations["a"] != "b" {
		t.Errorf("app: %+v %v", o, err)
	}
	if _, err := k.GetNamespace(context.Background(), "gone"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a Namespace that is not there: %v", err)
	}
	if _, err := k.GetNamespace(context.Background(), "broken"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a failed read must not look like a missing Namespace: %v", err)
	}
}
