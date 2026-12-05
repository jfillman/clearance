package gate_test

// OS-3 follow-up: the core writes a deploy.config record on the first registration whose enforcement differs from the
// last enforcement recorded for that principal. The baseline when nothing was recorded is enforce.

import (
	"testing"

	"github.com/jfillman/clearance/internal/authn"
)

func TestFirstEnforceRegistrationWritesNoConfigRecord(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if n := len(f.records(t, "deploy.config")); n != 0 {
		t.Fatalf("%d config records for a first registration in enforce", n)
	}
}

func TestSwitchFromRecordOnlyToEnforceWritesExactlyOneConfigRecord(t *testing.T) {
	f := newGate(t)
	f.register(t, "ci", change(map[string]any{"objects": replicas, "enforcement": "record-only"}))
	// the first record-only registration moved the principal off the enforce baseline: one record
	recs := f.records(t, "deploy.config")
	if len(recs) != 1 || recs[0]["enforcement"] != "record-only" || recs[0]["previous_enforcement"] != "enforce" {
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
	// another principal's first registration in enforce is its own baseline: ci's record-only mode is not its previous mode
	f.registerAs(t, second, change(map[string]any{"objects": imageBump, "app": "other"}))
	if n := len(f.records(t, "deploy.config")); n != 1 {
		t.Fatalf("a second principal's first enforce registration wrote a config record: %d", n)
	}
	f.registerAs(t, second, change(map[string]any{"objects": replicas, "app": "other", "enforcement": "record-only"}))
	recs := f.records(t, "deploy.config")
	if len(recs) != 2 {
		t.Fatalf("%d config records", len(recs))
	}
	if r := recs[1]; r["principal"] != second.ID || r["previous_enforcement"] != "enforce" || r["enforcement"] != "record-only" {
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
