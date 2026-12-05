package gate_test

// OS-3: record-only registration (docs/gate.md, Record-only mode). The change is classified as it would be and one
// record says what would have been decided; nothing is opened, held, cleared or tokened.

import (
	"errors"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

func TestARecordOnlyRegistrationRecordsTheDecisionItWouldHaveTakenAndOpensNothing(t *testing.T) {
	f := newGate(t)
	body := change(map[string]any{"objects": replicas, "enforcement": "record-only"})
	c := f.register(t, "ci", body)
	if c.Enforcement != "record-only" || c.State != gate.StateHolding || c.Tier < 2 {
		t.Fatalf("enforcement %q state %s tier %d", c.Enforcement, c.State, c.Tier)
	}
	// nothing was opened: no change row, no token, no clearance record
	if _, err := f.st.Change(f.ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a record-only registration opened a change: %v", err)
	}
	if f.tokenLive(t, c.ID) {
		t.Fatal("a record-only registration issued a token")
	}
	if n := len(f.records(t, "deploy.clear")) + len(f.records(t, "deploy.request")); n != 0 {
		t.Fatalf("%d change records were written", n)
	}
	recs := f.records(t, "deploy.recorded")
	if len(recs) != 1 {
		t.Fatalf("%d deploy.recorded records", len(recs))
	}
	r := recs[0]
	if r["coverage"] != evidence.CoverageRecordedNotGated || r["schema"] != evidence.SchemaV1_1 || r["enforcement"] != "record-only" {
		t.Fatalf("%v", r)
	}
	would, _ := r["would_have"].(map[string]any)
	if would["decision"] != "hold" || !strings.HasPrefix(would["text"].(string), "record-only: would hold at tier ") || would["rule"] == "" {
		t.Fatalf("%v", would)
	}
	if !strings.Contains(r["result"].(string), "would hold at tier") {
		t.Fatalf("result %q", r["result"])
	}
	// the same commit then registered to enforce is a new change, held: it is not answered by the record-only one
	d := f.register(t, "ci", change(map[string]any{"objects": replicas}))
	if d.ID != c.ID || d.State != gate.StateHolding || d.Enforcement != "" {
		t.Fatalf("%s %s %q", d.ID, d.State, d.Enforcement)
	}
	if _, err := f.st.Change(f.ctx, d.ID); err != nil {
		t.Fatal(err)
	}
}

// A tier-0 or tier-1 change a policy would clear is recorded as would-clear and never cleared: no token, no clearance.
func TestARecordOnlyChangeThatWouldClearIsNeverCleared(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump, "enforcement": "record-only"}))
	if c.State != gate.StateCleared || c.Enforcement != "record-only" {
		t.Fatalf("%s %q", c.State, c.Enforcement)
	}
	if f.tokenLive(t, c.ID) || len(f.records(t, "deploy.clear")) != 0 {
		t.Fatal("a record-only change was cleared")
	}
	r := f.records(t, "deploy.recorded")[0]
	if r["coverage"] == evidence.CoverageAuthorizedAndVerified || r["coverage"] != evidence.CoverageRecordedNotGated {
		t.Fatalf("%v", r["coverage"])
	}
	if would := r["would_have"].(map[string]any); would["decision"] != "clear" {
		t.Fatalf("%v", would)
	}
}

func TestEnforcementIsEnforceOrRecordOnly(t *testing.T) {
	for _, v := range []any{"warn", "", true, "Record-Only"} {
		if _, err := gate.ParseRequest(change(map[string]any{"enforcement": v})); err == nil {
			t.Errorf("enforcement %v was accepted", v)
		}
	}
	for _, v := range []any{"enforce", "record-only", nil} {
		if _, err := gate.ParseRequest(change(map[string]any{"enforcement": v})); err != nil {
			t.Errorf("enforcement %v: %v", v, err)
		}
	}
}
