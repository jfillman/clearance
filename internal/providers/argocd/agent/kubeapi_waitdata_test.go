package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The scan reads the content of the wait's ConfigMap from the list, so an exact one is recognised and an immutable one is not. Of any
// other ConfigMap it keeps no content.
func TestListObjectsReadsTheContentOfTheWaitsConfigMap(t *testing.T) {
	item := func(name, more string) string {
		return `{"metadata":{"name":"` + name + `","labels":{"clearance.hangar.io/injected":"wait"},"annotations":{"argocd.argoproj.io/sync-wave":"-1000000001"}},` +
			`"data":{"change":"ch-1","tree":"` + strings.Repeat("c", 64) + `"}` + more + `}`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"kind":"ConfigMapList","items":[` + item("clearance-awaiting-approval-sync-0123456789", "") + "," +
			item("clearance-awaiting-approval-sync-0123456780", `,"immutable":true`) + "," +
			item("clearance-awaiting-approval-sync-0123456781", `,"binaryData":{"x":"eA=="}`) + "," + item("app-config", "") + `]}`))
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &API{Base: srv.URL, TokenFile: tok, Client: srv.Client()}
	objs, err := a.ListObjects(context.Background(), Resource{Version: "v1", Plural: "configmaps"}, "app-a")
	if err != nil || len(objs) != 4 {
		t.Fatal(len(objs), err)
	}
	for i, want := range []bool{true, false, false, false} {
		if got := isWaitObject(objs[i], testPin); got != want {
			t.Errorf("%s: recognised %v, want %v", objs[i].Name, got, want)
		}
	}
	if objs[3].Content.Data != nil {
		t.Error("the content of another ConfigMap is kept")
	}
}
