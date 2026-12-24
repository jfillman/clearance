package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/decide"
)

// GW-8: the foreign request is its own model, a mirror of the core's decide.ForeignRequest (the same walk as
// TestWireTypesMirrorTheCore, which is unchanged), and the native EvaluationRequest is not a union with it.
func TestTheForeignRequestMirrorsTheCore(t *testing.T) {
	ct, st := reflect.TypeOf(client.ForeignRequest{}), reflect.TypeOf(decide.ForeignRequest{})
	var diffs []string
	compare(ct, st, ct.Name(), &diffs, map[[2]reflect.Type]bool{})
	for _, d := range diffs {
		t.Errorf("%s vs %s: %s", ct, st, d)
	}
	for _, f := range jsonFields(reflect.TypeOf(client.EvaluationRequest{})) {
		if f.name == "gateway" || f.name == "args" {
			t.Errorf("the native request model grew %s", f.name)
		}
	}
}

// EvaluateForeign posts the foreign shape to the evaluation route and reads the answer as Evaluate does.
func TestEvaluateForeignSendsTheForeignShape(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/access/v1/evaluation" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"decision":false,"decision_id":"41","context":{"reason":"unknown-agent","message":"m","tier":null,"spend":{}}}`)
	}))
	t.Cleanup(srv.Close)
	c := newClient(t, srv.URL, gw, func(o *client.Options) { o.StrictResponses = false })
	truncated := false
	res, err := c.EvaluateForeign(context.Background(), &client.ForeignRequest{
		Subject:  client.ForeignSubject{Type: "identity", ID: "spiffe://example.org/ns/agents/sa/bot"},
		Action:   client.ForeignAction{Name: "tools/call", Properties: client.ForeignArgs{Args: json.RawMessage(`{"q":"up"}`), ArgsTruncated: &truncated}},
		Resource: client.ForeignEntity{Type: "tool", ID: "catalog.read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision || res.Context.Reason != "unknown-agent" {
		t.Fatalf("answer %+v", res)
	}
	want := map[string]any{
		"subject":  map[string]any{"type": "identity", "id": "spiffe://example.org/ns/agents/sa/bot"},
		"action":   map[string]any{"name": "tools/call", "properties": map[string]any{"args": map[string]any{"q": "up"}, "args_truncated": false, "gateway": nil}},
		"resource": map[string]any{"type": "tool", "id": "catalog.read"},
		"context":  map[string]any{"args": nil, "args_truncated": nil, "gateway": nil},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	// What it sends is a request the core's parser takes.
	raw, _ := json.Marshal(got)
	if _, err := decide.DecodeForeign(bytes.NewReader(raw)); err != nil {
		t.Fatalf("DecodeForeign refused the client's request: %v", err)
	}
}
