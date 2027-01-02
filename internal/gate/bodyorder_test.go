package gate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
)

// unread is a body that fails the test when the route reads it.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("the body was read")
	return 0, io.EOF
}

func as(who, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest("POST", path, body)
	return r.WithContext(authn.WithPrincipal(r.Context(), principals[who]))
}

// A caller that may not register changes is refused before its body is read, with the answer it had.
func TestRegisteringAsksForTheVerifierBeforeTheBody(t *testing.T) {
	mux := serve(newGate(t))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, as("dana", "/v1/clearances", unread{t}))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "is not a verifier") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// A caller that did not register the change is refused before its body is read, and so is anyone for a change that does not exist.
func TestAnOutcomeAsksForTheCallerBeforeTheBody(t *testing.T) {
	f := newGate(t)
	mux := serve(f)
	code, out := call(mux, "POST", "/v1/clearances", "ci", change(nil), nil)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("registering: %d %v", code, out)
	}
	for id, want := range map[string]struct {
		code int
		rule string
	}{out["id"].(string): {http.StatusForbidden, "DG-FORBIDDEN"}, "ch-0000000000000000": {http.StatusNotFound, "DG-UNKNOWN"}} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, as("dana", "/v1/clearances/"+id+"/outcome", unread{t}))
		if w.Code != want.code || !strings.Contains(w.Body.String(), want.rule) {
			t.Errorf("%s: %d %s", id, w.Code, w.Body)
		}
	}
}

// One description over 64 KiB is explained at a time. Another one waits for it, and is a 503 that says when to come back once it has
// waited its time. A small one is answered meanwhile, and one whose body is still arriving keeps nobody waiting.
func TestOneLargeDescriptionIsExplainedAtATime(t *testing.T) {
	const path = "/v1/clearance-policy/explain"
	defer gate.SetExplainWait(50 * time.Millisecond)()
	h := &gate.Handler{Svc: newGate(t).svc}
	mux := http.NewServeMux()
	h.Routes(mux)
	cm := map[string]any{"type": "v1/ConfigMap", "id": "web/c", "op": "update", "fields": []any{"/data/a"}}
	small, err := json.Marshal(treeDesc(cm))
	if err != nil {
		t.Fatal(err)
	}
	large := append(bytes.Repeat([]byte(" "), 100<<10), small...)
	do := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	post := func(body []byte) *http.Request { return as("dana", path, bytes.NewReader(body)) }

	release := h.HoldExplain()
	if w := do(post(large)); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("a large one that waited its time: %d %s", w.Code, w.Body)
	}
	if w := do(post(small)); w.Code != http.StatusOK {
		t.Fatalf("a small one: %d %s", w.Code, w.Body)
	}
	if w := do(post(bytes.Repeat([]byte(" "), 4<<20+1))); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over the route's limit: %d", w.Code)
	}
	gate.SetExplainWait(time.Minute)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if w := do(post(large).WithContext(authn.WithPrincipal(gone, principals["dana"]))); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("one whose caller is gone: %d %s", w.Code, w.Body)
	}
	waiting := make(chan int, 1)
	go func() { waiting <- do(post(large)).Code }()
	select {
	case code := <-waiting:
		t.Fatalf("a large one did not wait: %d", code)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	if code := <-waiting; code != http.StatusOK {
		t.Fatalf("the one that waited: %d", code)
	}

	pr, pw := io.Pipe()
	slow := make(chan int, 1)
	go func() { slow <- do(as("dana", path, pr)).Code }()
	if _, err := pw.Write(large[:90<<10]); err != nil { // returns when the route has read past the limit of a small one
		t.Fatal(err)
	}
	if w := do(post(large)); w.Code != http.StatusOK {
		t.Fatalf("beside a body that is still arriving: %d %s", w.Code, w.Body)
	}
	if _, err := pw.Write(large[90<<10:]); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	if code := <-slow; code != http.StatusOK {
		t.Fatalf("the slow one: %d", code)
	}
}

// The two places that a large description needs share one wait: what the first takes of it, the second does not have.
func TestTheWaitsOfALargeDescriptionShareTheirTime(t *testing.T) {
	r, places, left := as("dana", "/v1/clearance-policy/explain", nil), make(chan struct{}, 1), time.Minute
	places <- struct{}{}
	time.AfterFunc(500*time.Millisecond, func() { <-places })
	if w := httptest.NewRecorder(); !gate.ExplainTurnForTest(w, r, places, &left) || left >= time.Minute-100*time.Millisecond {
		t.Fatalf("%d, left %s", w.Code, left)
	}
	<-places
	left = 0
	if w := httptest.NewRecorder(); !gate.ExplainTurnForTest(w, r, places, &left) {
		t.Fatalf("a free place is not taken: %d", w.Code)
	}
	left = 10 * time.Millisecond
	if w := httptest.NewRecorder(); gate.ExplainTurnForTest(w, r, places, &left) || w.Code != http.StatusServiceUnavailable || left > 0 {
		t.Fatalf("%d, left %s", w.Code, left)
	}
}
