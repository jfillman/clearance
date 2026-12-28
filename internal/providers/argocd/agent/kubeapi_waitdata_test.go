package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listed is ListObjects of an API server that answers body.
func listed(t *testing.T, res Resource, body string) []ObjectDetail {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	objs, err := (&API{Base: srv.URL, TokenFile: tok, Client: srv.Client()}).ListObjects(context.Background(), res, "app-a")
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

// In another kind the three fields can be of any type, as the data of a ControllerRevision is an object: the list is read all the same.
func TestListObjectsReadsAKindWithOtherContent(t *testing.T) {
	objs := listed(t, Resource{Group: "example.com", Version: "v1", Plural: "things"}, `{"kind":"ThingList","items":[
		{"metadata":{"name":"clearance-awaiting-approval-sync-0123456789"},"data":{"spec":{"a":[1]}},"binaryData":7,"immutable":"yes"},
		{"metadata":{"name":"b"},"data":["x"]}]}`)
	if len(objs) != 2 || objs[0].Kind != "Thing" || objs[1].Name != "b" {
		t.Fatalf("%+v", objs)
	}
	if c := objs[0].Content; c.Data != nil || c.BinaryData != nil || c.Immutable != nil {
		t.Errorf("content of another kind is kept: %+v", c)
	}
}

// The scan reads the content of the wait's ConfigMap from the list, so an exact one is recognised and an immutable one is not. Of any
// other ConfigMap it keeps no content.
func TestListObjectsReadsTheContentOfTheWaitsConfigMap(t *testing.T) {
	item := func(name, more string) string {
		return `{"metadata":{"name":"` + name + `","labels":{"clearance.hangar.io/injected":"wait"},"annotations":{"argocd.argoproj.io/sync-wave":"-1000000001"}},` +
			`"data":{"change":"ch-1","tree":"` + strings.Repeat("c", 64) + `"}` + more + `}`
	}
	objs := listed(t, Resource{Version: "v1", Plural: "configmaps"}, `{"kind":"ConfigMapList","items":[`+item("clearance-awaiting-approval-sync-0123456789", "")+","+
		item("clearance-awaiting-approval-sync-0123456780", `,"immutable":true`)+","+
		item("clearance-awaiting-approval-sync-0123456781", `,"binaryData":{"x":"eA=="}`)+","+item("app-config", "")+","+
		item("clearance-awaiting-approval-sync-0123456782", `,"immutable":"no"`)+`]}`)
	if len(objs) != 5 {
		t.Fatal(len(objs))
	}
	for i, want := range []bool{true, false, false, false, false} {
		if got := isWaitObject(objs[i], testPin); got != want {
			t.Errorf("%s: recognised %v, want %v", objs[i].Name, got, want)
		}
	}
	if objs[3].Content.Data != nil {
		t.Error("the content of another ConfigMap is kept")
	}
}

// A list with large ConfigMaps leaves no copy of their data in memory. One with the wait's name and a field over the bound is not the wait's,
// even when the rest is exact.
func TestTheContentOfALargeConfigMapIsNotKept(t *testing.T) {
	var raw RawContent
	if err := json.Unmarshal([]byte(`{"data":{"dashboard":"`+strings.Repeat("x", 1<<20)+`"},"binaryData":{"x":"`+strings.Repeat("A", 1<<20)+`"},"immutable":false}`), &raw); err != nil {
		t.Fatal(err)
	}
	if !raw.Data.tooLong || raw.Data.raw != nil || !raw.BinaryData.tooLong || raw.BinaryData.raw != nil || string(raw.Immutable.raw) != "false" {
		t.Errorf("kept %d and %d bytes, immutable %s", len(raw.Data.raw), len(raw.BinaryData.raw), raw.Immutable.raw)
	}

	const pre = `{"metadata":{"name":"clearance-awaiting-approval-sync-0123456789","labels":{"clearance.hangar.io/injected":"wait"},"annotations":{"argocd.argoproj.io/sync-wave":"-1000000001"}},`
	exact := `"data":{"change":"ch-1","tree":"` + strings.Repeat("c", 64) + `"}`
	spaces := strings.Repeat(" ", maxShortJSON)
	objs := listed(t, Resource{Version: "v1", Plural: "configmaps"}, `{"kind":"ConfigMapList","items":[`+pre+exact+`},`+
		pre+strings.Replace(exact, `,"tree"`, `,`+spaces+`"tree"`, 1)+`},`+ // only its length is wrong
		pre+exact+`,"binaryData":{"x":"`+strings.Repeat("A", 1<<20)+`"}},`+
		`{"metadata":{"name":"dashboards"},"data":{"d":"`+strings.Repeat("x", 1<<20)+`"}}]}`)
	if len(objs) != 4 {
		t.Fatal(len(objs))
	}
	for i, want := range []bool{true, false, false, false} {
		if got := IsWaitObject(objs[i], testPin); got != want {
			t.Errorf("object %d: recognised %v, want %v", i, got, want)
		}
		if !want && objs[i].Content.Data != nil {
			t.Errorf("object %d: its data is kept", i)
		}
	}
}
