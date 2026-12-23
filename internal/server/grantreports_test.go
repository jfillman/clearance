package server_test

import (
	"testing"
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
