package server_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

// CF-38: the agent reports the changes its active grants list; the change's answer says granted.
func TestGrantReportMarksAClearedChangeGranted(t *testing.T) {
	f := protectionFixture(t, "")
	held := f.do("POST", "/v1/clearances", ci, registration(headSHA)).want(t, 200, "")
	id := held.body["id"].(string)
	// Held for people: the report answers nothing pending and one held, and the change is not granted.
	r := f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{}}).want(t, 200, "")
	if r.body["granted"] != float64(0) || r.body["holding"] != float64(1) || len(r.body["pending"].([]any)) != 0 {
		t.Fatalf("while held: %v", r.body)
	}
	if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["granted"] != false {
		t.Fatalf("a held change is not granted: %v", a.body["granted"])
	}
	// A clear: cleared but not granted yet is pending, and the answer says granted: false.
	f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["state"] != "cleared" || a.body["granted"] != false {
		t.Fatalf("cleared, not granted: %v", a.body)
	}
	r = f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{}}).want(t, 200, "")
	if p := r.body["pending"].([]any); len(p) != 1 || p[0] != id || r.body["holding"] != float64(0) {
		t.Fatalf("cleared and unreported: %v", r.body)
	}
	// The report lists it, along with an id the cluster has no live token for (ignored).
	r = f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{id, "ch-nope"}}).want(t, 200, "")
	if r.body["granted"] != float64(1) || len(r.body["pending"].([]any)) != 0 {
		t.Fatalf("reported: %v", r.body)
	}
	if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["granted"] != true {
		t.Fatalf("granted after the report: %v", a.body["granted"])
	}
	if a := f.do("GET", "/v1/clearances/"+id+"/wait?timeout=1", ci, nil).want(t, 200, ""); a.body["granted"] != true {
		t.Fatalf("the wait answers granted too: %v", a.body["granted"])
	}
	// The report is the whole set: a later one without the change takes it back.
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{}}).want(t, 200, "")
	if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["granted"] != false {
		t.Fatalf("a replaced report: %v", a.body["granted"])
	}
	// A report writes no record.
	for _, rec := range f.records() {
		if rec["target"] == "grant-reports:hangar-prod" {
			t.Fatalf("a grant report wrote a record: %v", rec)
		}
	}
}

func TestGrantReportTrust(t *testing.T) {
	f := protectionFixture(t, "")
	ok := map[string]any{"changes": []any{}}
	f.do("PUT", "/v1/grant-reports/hangar-prod", "", ok).want(t, 401, "")
	f.do("PUT", "/v1/grant-reports/hangar-prod", "someone/else", ok).want(t, 403, "not a registered provider")
	f.do("PUT", "/v1/grant-reports/hangar-prod", noBinding, ok).want(t, 403, "may not report grants")
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentDev, ok).want(t, 403, "may not report grants")
	f.do("PUT", "/v1/grant-reports/Hangar_Prod", agentProd, ok).want(t, 400, "cluster is a name")
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, `{}`).want(t, 400, "changes is required")
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, `{"changes": [], "extra": 1}`).want(t, 400, "unknown field")
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{""}}).want(t, 400, "1 to 200 bytes")
	// An agent cannot mark a change of another cluster granted: dev's agent reports for dev only, and a change of prod
	// is not dev's.
	id := f.do("POST", "/v1/clearances", ci, registration(headSHA)).want(t, 200, "").body["id"].(string)
	f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	r := f.do("PUT", "/v1/grant-reports/hangar-dev", agentDev, map[string]any{"changes": []any{id}}).want(t, 200, "")
	if r.body["granted"] != float64(0) {
		t.Fatalf("a change of another cluster was taken: %v", r.body)
	}
	if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["granted"] != false {
		t.Fatal("a foreign report granted a change")
	}
}

// A report's cost does not grow with the backlog: past maxPendingReads unreported live tokens, the change records it
// reads to list pending are capped (pending is a hint), and the held count is one scoped count.
func TestGrantReportPendingIsCapped(t *testing.T) {
	f := protectionFixture(t, "")
	const n = 70 // above the cap of 64
	for i := 0; i < n; i++ {
		reg := registration(fmt.Sprintf("%040x", i+1))
		reg["app"] = fmt.Sprintf("gate-api-%d", i)
		reg["pr"] = 100 + i // a new head of one PR would supersede the last
		reg["paths"] = []any{fmt.Sprintf("hangar-prod/prod/release-%d.yaml", i)}
		reg["objects"] = []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": fmt.Sprintf("app-gate-api-%d", i),
			"name": fmt.Sprintf("gate-api-%d", i), "op": "changed", "fields": []any{"/spec/replicas"}}}
		id := f.do("POST", "/v1/clearances", ci, reg).want(t, 200, "").body["id"].(string)
		f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	}
	r := f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{}}).want(t, 200, "")
	if p := r.body["pending"].([]any); len(p) != 64 {
		t.Fatalf("pending lists %d changes, want the cap of 64", len(p))
	}
}

// changeFailingStore fails every Change read, as a store that is down would.
type changeFailingStore struct{ store.Store }

func (changeFailingStore) Change(context.Context, string) (store.Change, error) {
	return store.Change{}, errors.New("store down")
}

// A pending change that cannot be read is a 503, not a silent omission: an empty pending would tell the agent there is
// nothing to hurry for.
func TestGrantReportFailsWhenAPendingChangeCannotBeRead(t *testing.T) {
	f := protectionFixture(t, "")
	id := f.do("POST", "/v1/clearances", ci, registration(headSHA)).want(t, 200, "").body["id"].(string)
	f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	ps, err := server.ParseProviders(protectionProviders)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(context.Background(), server.Options{Store: changeFailingStore{f.core.Store}, Engine: f.core.Engine,
		Auth: core.DevAuthenticator(), Providers: ps, Version: "test", MaxClockSkew: -1, Gate: f.core.Gate, PacketReadsPerHour: -1})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	g := &fixture{t: t, core: f.core, srv: ts}
	g.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{}}).want(t, 503, "could not be taken")
}

// A new head replaces a cleared change before the core knows that the change was applied: the answer asks for it (`asked`), and
// the next report says (`in_use`). Only an agent that sends in_use, empty or not, is asked.
func TestGrantReportAsksWhetherASupersededChangeIsInUse(t *testing.T) {
	report := func(f *fixture, body string) []any {
		t.Helper()
		asked, _ := f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, body).want(t, 200, "").body["asked"].([]any)
		return asked
	}
	// superseded clears a change and registers a new head after it. It returns the first change's id.
	superseded := func(f *fixture) string {
		t.Helper()
		id := f.do("POST", "/v1/clearances", ci, registration(headSHA)).want(t, 200, "").body["id"].(string)
		f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
		f.do("POST", "/v1/clearances", ci, registration(fmt.Sprintf("%040x", 7))).want(t, 200, "")
		if a := f.do("GET", "/v1/clearances/"+id, ci, nil).want(t, 200, ""); a.body["state"] != "superseded" || a.body["token"] != nil {
			t.Fatalf("the superseded change: %v", a.body)
		}
		return id
	}
	revokes := func(f *fixture, id string) (n int) {
		for _, rec := range f.records() {
			if ch, _ := rec["change"].(map[string]any); rec["tool"] == "deploy.revoke" && ch["id"] == id {
				n++
			}
		}
		return n
	}
	for name, c := range map[string]struct {
		before  string // the report before the new head
		asked   bool
		answer  string // %s is the change id
		revoked int
	}{
		"in use":                      {`{"changes": [], "in_use": {}}`, true, `{"changes": [], "in_use": {%q: true}}`, 0},
		"not in use":                  {`{"changes": [], "in_use": {}}`, true, `{"changes": [], "in_use": {%q: false}}`, 1},
		"the agent no longer answers": {`{"changes": [], "in_use": {}}`, true, `{"changes": [%q]}`, 1},
		"null is not an answer":       {`{"changes": [], "in_use": {}}`, true, `{"changes": [%q], "in_use": null}`, 1},
		"an agent that never answers": {`{"changes": []}`, false, `{"changes": [%q], "in_use": {}}`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := protectionFixture(t, "")
			if got := report(f, c.before); got != nil {
				t.Fatalf("asked with nothing superseded: %v", got)
			}
			id := superseded(f)
			if c.asked {
				if got := report(f, `{"changes": [], "in_use": {}}`); len(got) != 1 || got[0] != id {
					t.Fatalf("asked %v, want %s", got, id)
				}
			}
			r := f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, fmt.Sprintf(c.answer, id)).want(t, 200, "")
			if r.body["asked"] != nil {
				t.Errorf("asked after the answer: %v", r.body)
			}
			if r.body["granted"] != float64(0) {
				t.Errorf("a revoked change was taken as granted: %v", r.body)
			}
			if n := revokes(f, id); n != c.revoked {
				t.Errorf("%d revoke records, want %d", n, c.revoked)
			}
		})
	}
}

func TestGrantReportChecksInUse(t *testing.T) {
	f := protectionFixture(t, "")
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, `{"changes": [], "in_use": {"ch-1": "yes"}}`).want(t, 400, "bad request")
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, `{"changes": [], "in_use": []}`).want(t, 400, "bad request")
	// A null for a change is no answer, and must not be taken for "not in use".
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, `{"changes": [], "in_use": {"ch-1": true, "ch-2": null}}`).want(t, 400, `in_use says null for "ch-2"`)
	many := map[string]bool{}
	for i := 0; i <= server.MaxGrantReportChanges; i++ {
		many[fmt.Sprint(i)] = true
	}
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentProd, map[string]any{"changes": []any{}, "in_use": many}).want(t, 400, "answers for at most")
	// The caller's cluster is checked before anything is taken from the answer.
	f.do("PUT", "/v1/grant-reports/hangar-prod", agentDev, `{"changes": [], "in_use": {}}`).want(t, 403, "may not report grants")
}
