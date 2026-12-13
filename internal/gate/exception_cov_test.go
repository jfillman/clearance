package gate_test

// Coverage of exception.go: what a provider's exception report does to the change it names, what it records, and
// what the gate refuses. Memory store, fakes, no network.

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/token"
)

func TestExceptionReportKindsAndHelpers(t *testing.T) {
	if !gate.IsReport(gate.KindException) || !gate.IsReport(gate.KindDegraded) || gate.IsReport("deploy.clear") || gate.IsReport("") {
		t.Fatal("IsReport names the wrong kinds")
	}
	if got := (&gate.BadReport{Message: "nope"}).Error(); got != "nope" {
		t.Fatal(got)
	}
	tools := gate.ExceptionTools()
	if !sort.StringsAreSorted(tools) || !slices.Contains(tools, gate.KindException) || !slices.Contains(tools, gate.KindDegraded) {
		t.Fatalf("%v", tools)
	}
	tools[0] = "mutated" // a copy: the caller cannot change the packet's list
	if gate.ExceptionTools()[0] == "mutated" {
		t.Fatal("ExceptionTools returned its own slice")
	}
}

// An exception that names a cleared change takes it out of cleared in the same transaction, and its token with it: a
// change that landed outside its clearance is no clearance, and the old token is a replay.
func TestAnExceptionNamingAClearedChangeEndsItAndRevokesItsToken(t *testing.T) {
	f, ks := withTokens(t)
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if c.State != gate.StateCleared || !f.tokenLive(t, c.ID) {
		t.Fatal(c.State)
	}
	old := f.token(t, c.ID)
	rec := f.report(t, exceptionOf(f, "drift", c.ID))
	got := f.get(t, c.ID)
	if got.State != gate.StateException {
		t.Fatalf("state %s", got.State)
	}
	seq, _ := gate.SeqInt(rec["seq"])
	if got.Ended == nil || got.Ended.Seq != seq || got.Ended.Tool != gate.KindException || got.Ended.Kind != "drift" {
		t.Fatalf("ended: %+v", got.Ended)
	}
	if f.tokenLive(t, c.ID) {
		t.Fatal("the token of a change an exception names is still live")
	}
	f.consistent(t, c.ID)
	if _, live, err := f.svc.Clearance(f.ctx, c.ID); err != nil || live != nil {
		t.Fatal("a clearance is served for an excepted change", live, err)
	}
	if _, err := f.verify(t, ks, old, f.svc); !errors.Is(err, token.ErrReplay) {
		t.Fatalf("the old token was not refused as a replay: %v", err)
	}
	// The report is evidence: a deploy.exception record with the core's coverage and the change it names.
	recs := f.records(t, gate.KindException)
	if len(recs) != 1 || recs[0]["coverage"] != gate.ExceptionCoverage["drift"] {
		t.Fatalf("%v", recs)
	}
	if recs[0]["change"].(map[string]any)["id"] != c.ID {
		t.Fatalf("%v", recs[0]["change"])
	}
}

// An attempted-refused exception means nothing landed: the change it names keeps its state and its token.
func TestAnAttemptedRefusedExceptionLeavesTheChangeCleared(t *testing.T) {
	f, _ := withTokens(t)
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	f.report(t, exceptionOf(f, "attempted-refused", c.ID))
	if got := f.get(t, c.ID); got.State != gate.StateCleared || got.Ended != nil {
		t.Fatalf("%s %+v", got.State, got.Ended)
	}
	if !f.tokenLive(t, c.ID) {
		t.Fatal("an attempt that was refused revoked a token")
	}
}

// An exception about a change that is decided and over (denied) is recorded and moves nothing.
func TestAnExceptionNamingAnUnknownChangeIsRecordedAndMovesNothing(t *testing.T) {
	f := newGate(t)
	rec := f.report(t, exceptionOf(f, "drift", "ch-0123456789abcdef"))
	if rec == nil || len(f.records(t, gate.KindException)) != 1 {
		t.Fatal("not recorded")
	}
}

func TestAnExceptionWithTheGateOffIsStillRecorded(t *testing.T) {
	f := newGate(t)
	f.svc.Config.Off = true
	f.report(t, exceptionOf(f, "out-of-band", ""))
	if n := len(f.records(t, gate.KindException)); n != 1 {
		t.Fatalf("%d records", n)
	}
}

func TestAnExceptionRefusedByTheGateWritesNothing(t *testing.T) {
	f := newGate(t)
	for name, edit := range map[string]func(map[string]any){
		"a drift naming nothing":        func(x map[string]any) { delete(x, "addresses") },
		"too many addresses":            func(x map[string]any) { x["addresses"] = make([]any, gate.MaxExceptionAddresses+1) },
		"an address that is not text":   func(x map[string]any) { x["addresses"] = []any{7} },
		"an empty actor":                func(x map[string]any) { x["actor"] = "" },
		"a detected_at that is no time": func(x map[string]any) { x["detected_at"] = "yesterday" },
		"state as a string":             func(x map[string]any) { x["state"] = "s3" },
		"state with an unknown field":   func(x map[string]any) { x["state"] = map[string]any{"colour": "red"} },
		"objects as a string":           func(x map[string]any) { x["objects"] = "all" },
		"an object that is not one":     func(x map[string]any) { x["objects"] = []any{"all"} },
		"an exemption on a drift":       func(x map[string]any) { x["exemption"] = map[string]any{} },
		"an over-long detail":           func(x map[string]any) { x["detail"] = strings.Repeat("x", 5000) },
	} {
		e := exceptionOf(f, "drift", "")
		edit(e["exception"].(map[string]any))
		var br *gate.BadReport
		if _, err := f.svc.Report(f.ctx, e, argoWriter); !errors.As(err, &br) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	// Both a cluster and a workspace in one destination, and a malformed workspace.
	for name, d := range map[string]map[string]any{
		"cluster and workspace":             {"cluster": "hangar-prod", "workspace": map[string]any{"backend": "s3", "key": "k", "name": "n"}},
		"a workspace with an unknown field": {"workspace": map[string]any{"backend": "s3", "key": "k", "name": "n", "x": "y"}},
		"a workspace that is no object":     {"workspace": "prod"},
	} {
		e := exceptionOf(f, "drift", "")
		e["destination"] = d
		var br *gate.BadReport
		if _, err := f.svc.Report(f.ctx, e, argoWriter); !errors.As(err, &br) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	// A record that is neither an exception nor a degraded report is no gate report.
	e := exceptionOf(f, "drift", "")
	e["tool"] = "deploy.clear"
	if err := gate.CheckReport(e, f.clock.now()); err == nil {
		t.Error("a deploy.clear passed CheckReport")
	}
	if n := len(f.records(t, "")); n != 0 {
		t.Fatalf("refused reports wrote %d records", n)
	}
}

// A deploy.degraded that let a holding change land moves it to degraded; one that held it does not; each states
// the outage policy it was held to.
func TestADegradedReportMovesAHoldingChangeOnlyWhenItLetItLand(t *testing.T) {
	f := newGate(t)
	hold := f.register(t, "ci", change(map[string]any{"objects": replicas}))
	if hold.State != gate.StateHolding {
		t.Fatal(hold.State)
	}
	rec := f.report(t, degradedOf(f, "deny", nil, hold.ID))
	if f.get(t, hold.ID).State != gate.StateHolding {
		t.Fatal("a held change moved")
	}
	pol, _ := rec["outage_policy"].(map[string]any)
	if pol["source"] != "change" || pol["action"] == nil {
		t.Fatalf("outage_policy: %v", pol)
	}
	f.report(t, degradedOf(f, "allow", nil, hold.ID))
	if got := f.get(t, hold.ID); got.State != gate.StateDegraded || got.Ended == nil || got.Ended.Tool != gate.KindDegraded {
		t.Fatalf("%s %+v", got.State, got.Ended)
	}
	// With no change and no tier, an unknown tier is held.
	r2 := f.report(t, degradedOf(f, "allow", nil, ""))
	p2, _ := r2["outage_policy"].(map[string]any)
	if p2["action"] != gate.OutageHold || p2["source"] != "unknown-tier" || p2["conforms"] != false {
		t.Fatalf("%v", p2)
	}
}
