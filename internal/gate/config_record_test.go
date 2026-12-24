package gate_test

// OS-3 follow-up: the core writes a deploy.config record on the first registration whose enforcement differs from the
// last enforcement recorded for that principal, and (CF-42) on the first registration it ever sees from a principal,
// whatever the mode, with no previous_enforcement.

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

func TestAFirstRegistrationInEnforceWritesAConfigRecord(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	recs := f.records(t, "deploy.config")
	if len(recs) != 1 {
		t.Fatalf("%d config records for a first registration in enforce", len(recs))
	}
	r := recs[0]
	if r["enforcement"] != "enforce" || r["principal"] != principals["ci"].ID ||
		r["result"] != "enforcement is enforce (first registration from this principal)" {
		t.Fatalf("%v", r)
	}
	if _, ok := r["previous_enforcement"]; ok {
		t.Fatalf("a first registration names a previous mode: %v", r["previous_enforcement"])
	}
	v, _ := r["verified"].([]any)
	if !containsAll(v, "enforcement") || containsAll(v, "previous_enforcement") {
		t.Fatalf("verified %v", r["verified"])
	}
	f.register(t, "ci", change(map[string]any{"objects": replicas}))
	if n := len(f.records(t, "deploy.config")); n != 1 {
		t.Fatalf("a second registration in the same mode wrote %d config records", n)
	}
}

func TestAFirstRegistrationInRecordOnlyWritesOneConfigRecord(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", change(map[string]any{"objects": replicas, "enforcement": "record-only"}))
	f.register(t, "ci", change(map[string]any{"objects": imageBump, "enforcement": "record-only"}))
	recs := f.records(t, "deploy.config")
	if len(recs) != 1 {
		t.Fatalf("%d config records", len(recs))
	}
	r := recs[0]
	if r["enforcement"] != "record-only" || r["result"] != "enforcement is record-only (first registration from this principal)" {
		t.Fatalf("%v", r)
	}
	if _, ok := r["previous_enforcement"]; ok {
		t.Fatalf("a first registration names a previous mode: %v", r["previous_enforcement"])
	}
}

func TestSwitchFromRecordOnlyToEnforceWritesExactlyOneConfigRecord(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", change(map[string]any{"objects": replicas, "enforcement": "record-only"}))
	// the first registration records the principal's mode, with no previous mode (CF-42): one record
	recs := f.records(t, "deploy.config")
	if len(recs) != 1 || recs[0]["enforcement"] != "record-only" || recs[0]["previous_enforcement"] != nil {
		t.Fatalf("%v", recs)
	}
	f.register(t, "ci", change(map[string]any{"objects": replicas, "enforcement": "record-only"}))
	if n := len(f.records(t, "deploy.config")); n != 1 {
		t.Fatalf("the same mode twice wrote %d config records", n)
	}
	f.register(t, "ci", change(map[string]any{"objects": replicas}))
	recs = f.records(t, "deploy.config")
	if len(recs) != 2 {
		t.Fatalf("%d config records after the switch", len(recs))
	}
	last := recs[1]
	if last["enforcement"] != "enforce" || last["previous_enforcement"] != "record-only" || last["principal"] != principals["ci"].ID {
		t.Fatalf("%v", last)
	}
	// verified by the core
	if v, _ := last["verified"].([]any); !containsAll(v, "enforcement", "previous_enforcement") {
		t.Fatalf("verified %v", last["verified"])
	}
	f.register(t, "ci", change(map[string]any{"objects": replicas, "enforcement": "enforce"}))
	if n := len(f.records(t, "deploy.config")); n != 2 {
		t.Fatalf("the same mode twice wrote %d config records", n)
	}
}

func TestEachPrincipalKeepsItsOwnMode(t *testing.T) {
	f := newGate(t)
	second := authn.Principal{ID: "app-other-cicd/pipeline-runner", Kind: authn.KindServiceAccount}
	f.register(t, "ci", change(map[string]any{"objects": replicas, "enforcement": "record-only"}))
	if n := len(f.records(t, "deploy.config")); n != 1 {
		t.Fatalf("%d", n)
	}
	// another principal's first registration is its own first record: ci's record-only mode is not its previous mode
	f.registerAs(t, second, change(map[string]any{"objects": imageBump, "app": "other"}))
	recs := f.records(t, "deploy.config")
	if len(recs) != 2 {
		t.Fatalf("a second principal's first registration wrote %d config records in all", len(recs))
	}
	if r := recs[1]; r["principal"] != second.ID || r["enforcement"] != "enforce" || r["previous_enforcement"] != nil {
		t.Fatalf("%v", r)
	}
	f.registerAs(t, second, change(map[string]any{"objects": replicas, "app": "other", "enforcement": "record-only"}))
	recs = f.records(t, "deploy.config")
	if len(recs) != 3 {
		t.Fatalf("%d config records", len(recs))
	}
	if r := recs[2]; r["principal"] != second.ID || r["previous_enforcement"] != "enforce" || r["enforcement"] != "record-only" {
		t.Fatalf("%v", r)
	}
	if recs[0]["principal"] != principals["ci"].ID {
		t.Fatalf("%v", recs[0])
	}
}

func containsAll(v []any, want ...string) bool {
	for _, w := range want {
		found := false
		for _, x := range v {
			if x == w {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (f *fixture) registerAs(t *testing.T, p authn.Principal, body any) {
	t.Helper()
	if _, err := f.svc.Register(f.ctx, p, body); err != nil {
		t.Fatal(err)
	}
}

// A stored deploy.config with no enforcement string counts as no record: the next registration writes a first record
// (no previous_enforcement), in enforce too, and not a switch from an invented enforce.
func TestAStoredConfigRecordWithNoEnforcementCountsAsNoRecord(t *testing.T) {
	f := newGate(t)
	ev := store.Event{"ts": evidence.ISO(f.clock.now()), "tool": gate.KindConfig, "boundary": "deployment",
		"principal": principals["ci"].ID, "target": principals["ci"].ID, "agent": nil, "decision": "allow",
		"args_sha256": strings.Repeat("0", 64), "result": "malformed"}
	err := f.st.Atomic(f.ctx, func(tx store.Tx) error {
		_, err := tx.Append(f.ctx, ev, evidence.Core("test"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	f.register(t, "ci", change(map[string]any{"objects": replicas}))
	recs := f.records(t, "deploy.config")
	if len(recs) != 2 {
		t.Fatalf("%d config records, want the seeded one and a first record", len(recs))
	}
	r := recs[1]
	if r["enforcement"] != "enforce" || r["result"] != "enforcement is enforce (first registration from this principal)" {
		t.Fatalf("%v", r)
	}
	if _, ok := r["previous_enforcement"]; ok {
		t.Fatalf("a record with no mode named a previous mode: %v", r["previous_enforcement"])
	}
	f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if n := len(f.records(t, "deploy.config")); n != 2 {
		t.Fatalf("a second registration wrote %d config records", n)
	}
}
