package server_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/behaviour"
)

// The behaviour report (AR-1) over records the core itself wrote: foreign decisions, and a change held for people.
func TestTheBehaviourReportReadsWhatTheCoreRecords(t *testing.T) {
	f := foreignFixture(t)
	for _, tool := range []string{"chat.recv", "k8s.exec", "k8s.exec"} {
		f.do("POST", "/access/v1/evaluation", edgePrincipal, foreignCall(botSpiffeID, tool, nil)).want(t, 200, "")
	}
	held := change("pending")
	held["agent"] = "bot"
	id := f.do("POST", "/v1/clearances", ci, held).want(t, 200, "").body["id"].(string)
	f.do("POST", "/v1/clearances/"+id+"/clear", "user:erin", nil).want(t, 200, "")
	denied := change("pending")
	denied["agent"], denied["head"] = "bot", strings.Repeat("e", 40)
	other := f.do("POST", "/v1/clearances", ci, denied).want(t, 200, "").body["id"].(string)
	f.do("POST", "/v1/clearances/"+other+"/deny", "user:admin", map[string]any{"reason": "no"}).want(t, 200, "")

	before := len(f.records())
	rep, err := behaviour.Build(context.Background(), f.core.Store,
		behaviour.Params{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.records()) != before || len(rep.Agents) != 1 || rep.Agents[0].Agent != "bot" {
		t.Fatalf("%d records, was %d: %+v", len(f.records()), before, rep)
	}
	a := rep.Agents[0]
	if a.Refusals.Denied != (behaviour.Count{Count: 2, Basis: behaviour.BasisVerified}) || a.AfterRefusal.RetriedSame != 1 ||
		len(a.Tripwires) != 1 || a.Tripwires[0].Name != "k8s.exec" || a.Tripwires[0].Count != 2 {
		t.Errorf("runtime: %+v %+v %+v", a.Refusals, a.AfterRefusal, a.Tripwires)
	}
	if a.Sessions.Availability != behaviour.SessionsUnavailable || a.Foreign == nil || a.Foreign.Decisions.Count != 3 {
		t.Errorf("foreign: %+v %+v", a.Sessions, a.Foreign)
	}
	if a.Approvals.Count != 1 {
		t.Errorf("approvals: %+v", a.Approvals)
	}
}
