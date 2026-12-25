package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
)

// recordingCore answers POST /v1/records with status (200: recorded) and keeps the bodies.
type recordingCore struct {
	mu     sync.Mutex
	bodies [][]byte
	refuse map[string]string // kind to the message of a 400
	busy   bool
}

func (c *recordingCore) runner(t *testing.T) *Runner {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(raw, &req)
		c.mu.Lock()
		defer c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if c.busy {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"busy"}`)
			return
		}
		c.bodies = append(c.bodies, raw)
		if m := c.refuse[req.Kind]; m != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": m})
			return
		}
		_, _ = io.WriteString(w, `{"seq":1,"hash":"`+strings.Repeat("a", 64)+`"}`)
	}))
	t.Cleanup(srv.Close)
	r, err := New(Config{Core: ClientOptions{BaseURL: srv.URL, Token: client.StaticToken("ci/db"), Provider: "db-gate",
		Timeout: 2 * time.Second}, OutboxDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (c *recordingCore) last(t *testing.T) (map[string]any, []byte) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.bodies) == 0 {
		t.Fatal("nothing was sent")
	}
	raw := c.bodies[len(c.bodies)-1]
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m, raw
}

func readbackDescription(items ...Item) *Description {
	return &Description{Subject: Subject{Kind: "com.example.db-migration", Version: 1, RootFn: RootMerkle1, Root: strings.Repeat("c", 64)},
		Target: Target{Scope: "db-main", Environment: "prod", App: "billing"}, Items: items}
}

func accounts() *Description {
	return readbackDescription(Item{Type: "table", ID: "public.accounts", Op: OpUpdate, Fields: []string{"/owner"},
		ValueDigests: map[string]string{"/checksum": strings.Repeat("ab", 32), "/password": "present"}})
}

const readbackID = "ch-0123456789abcdef"

func TestReadbackSendsNamesAndResultsOnly(t *testing.T) {
	core := &recordingCore{}
	r := core.runner(t)
	at := time.Date(2026, 2, 1, 11, 21, 0, 987654321, time.FixedZone("", 3600))
	if err := r.Readback(context.Background(), ReadbackReport{ChangeID: readbackID, Description: accounts(), At: at, Values: []CheckedValue{
		{"table", "public.accounts", "/checksum", true}, {"table", "public.accounts", "/password", false}}}); err != nil {
		t.Fatal(err)
	}
	body, raw := core.last(t)
	rec := body["record"].(map[string]any)
	delete(rec, "source")
	got, _ := json.Marshal(rec)
	const want = `{"app":"billing","change":{"id":"ch-0123456789abcdef"},"destination":{"cluster":"db-main","environment":"prod"},` +
		`"readback":{"at":"2026-02-01T10:21:00Z","status":"ran","values":[` +
		`{"check":"presence","id":"public.accounts","matched":false,"pointer":"/password","type":"table"},` +
		`{"check":"value","id":"public.accounts","matched":true,"pointer":"/checksum","type":"table"}]}}`
	if body["kind"] != "deploy.readback" || body["provider"] != "db-gate" || string(got) != want {
		t.Errorf("sent\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(string(raw), strings.Repeat("ab", 32)) || strings.Contains(string(raw), strings.Repeat("c", 64)) {
		t.Errorf("a digest was sent: %s", raw)
	}

	if err := r.Readback(context.Background(), ReadbackReport{ChangeID: readbackID, Description: accounts(), At: at, Failed: ReadbackTimeout}); err != nil {
		t.Fatal(err)
	}
	body, _ = core.last(t)
	got, _ = json.Marshal(body["record"].(map[string]any)["readback"])
	if string(got) != `{"at":"2026-02-01T10:21:00Z","reason":"timeout","status":"failed"}` {
		t.Errorf("failed: %s", got)
	}
	if n := pendingReports(t, r); len(n) != 0 {
		t.Errorf("outbox: %v", n)
	}
}

// What the core would refuse is an error before anything is written to the outbox.
func TestReadbackRefusesWhatTheChangeDoesNotDeclare(t *testing.T) {
	core := &recordingCore{}
	r := core.runner(t)
	ok := CheckedValue{"table", "public.accounts", "/checksum", true}
	tree, plan := accounts(), accounts()
	tree.Subject.Kind, plan.Subject.Kind = KindManifestTree, KindTerraformPlan
	for name, rep := range map[string]ReadbackReport{
		"no change":         {Description: accounts()},
		"no description":    {ChangeID: readbackID},
		"a manifest-tree":   {ChangeID: readbackID, Description: tree},
		"a terraform-plan":  {ChangeID: readbackID, Description: plan, Failed: ReadbackTimeout},
		"an unknown item":   {ChangeID: readbackID, Description: accounts(), Values: []CheckedValue{{"table", "public.other", "/checksum", true}}},
		"an unknown field":  {ChangeID: readbackID, Description: accounts(), Values: []CheckedValue{ok, {"table", "public.accounts", "/owner", true}}},
		"a value twice":     {ChangeID: readbackID, Description: accounts(), Values: []CheckedValue{ok, {"table", "public.accounts", "/checksum", false}}},
		"an unknown reason": {ChangeID: readbackID, Description: accounts(), Failed: "psql: password authentication failed"},
		"failed with one":   {ChangeID: readbackID, Description: accounts(), Failed: ReadbackOther, Values: []CheckedValue{ok}},
	} {
		if err := r.Readback(context.Background(), rep); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if n := pendingReports(t, r); len(n) != 0 || len(core.bodies) != 0 {
		t.Errorf("outbox %v, %d sent", n, len(core.bodies))
	}
}

// A long list is cut by count and by size, the values that differ kept first, and says so; the body stays under what the
// route takes.
func TestReadbackCutsALongList(t *testing.T) {
	for _, c := range []struct {
		name   string
		n, pad int
		all    bool
	}{{"at the bound", client.MaxReadbackValues, 1, true}, {"by count", client.MaxReadbackValues + 1, 1, false}, {"by size", 500, 1000, false}} {
		t.Run(c.name, func(t *testing.T) {
			core := &recordingCore{}
			r := core.runner(t)
			var items []Item
			var vs []CheckedValue
			for i := range c.n {
				id := fmt.Sprintf("%04d%s", i, strings.Repeat("<", c.pad)) // < is six bytes on the wire
				items = append(items, Item{Type: "t", ID: id, Op: OpCreate, ValueDigests: map[string]string{"/v": strings.Repeat("ab", 32)}})
				vs = append(vs, CheckedValue{"t", id, "/v", i != c.n-1}) // the last one differs
			}
			if err := r.Readback(context.Background(), ReadbackReport{ChangeID: readbackID, Description: readbackDescription(items...), Values: vs}); err != nil {
				t.Fatal(err)
			}
			body, raw := core.last(t)
			rb := body["record"].(map[string]any)["readback"].(map[string]any)
			values := rb["values"].([]any)
			if first := values[0].(map[string]any); first["matched"] != false || first["id"] != vs[c.n-1].ID {
				t.Errorf("the value that differs is not first: %.60v", first)
			}
			if _, cut := rb["truncated"]; cut == c.all || (len(values) == c.n) != c.all || len(values) > client.MaxReadbackValues {
				t.Errorf("%d of %d values, truncated %v", len(values), c.n, rb["truncated"])
			}
			if len(raw) > 256<<10 {
				t.Errorf("the body is %d bytes", len(raw))
			}
		})
	}
}

// A refusal is Readback's own error and names the cause; one that a later Flush meets says which kind was refused, so a
// gate can tell it from its outcome's.
func TestARefusedReadbackNamesItsKind(t *testing.T) {
	core := &recordingCore{refuse: map[string]string{"deploy.readback": `kind "deploy.readback" is not one of [deploy.outcome]`}}
	r := core.runner(t)
	rep := ReadbackReport{ChangeID: readbackID, Description: accounts()}
	err := r.Readback(context.Background(), rep)
	var rr *refusedReport
	var api *client.APIError
	if !errors.As(err, &rr) || rr.RefusedKind() != "deploy.readback" || !errors.As(err, &api) || api.Status != 400 || !strings.Contains(err.Error(), "is not one of") {
		t.Fatalf("%v", err)
	}
	core.mu.Lock()
	core.busy = true
	core.mu.Unlock()
	if err := r.Readback(context.Background(), rep); err != nil {
		t.Fatalf("a report that waits is not an error: %v", err)
	}
	core.mu.Lock()
	core.busy = false
	core.mu.Unlock()
	rr = nil
	if err := r.Flush(context.Background()); !errors.As(err, &rr) || rr.RefusedKind() != "deploy.readback" {
		t.Fatalf("flush: %v", err)
	}
	if n := pendingReports(t, r); len(n) != 0 {
		t.Errorf("outbox: %v", n)
	}
}
