package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
	"github.com/jfillman/clearance/schemas"
)

// TestAChainVerifiesAcrossTheAuditEventKind extends the lab-shaped chain (the v0-draft fixture, then v1 records) with
// audit.event records a registered provider wrote (C-23): the kind is additive, still says clearance.evidence/v1, and
// the chain verifies whole, with every record valid under the published evidence schema.
func TestAChainVerifiesAcrossTheAuditEventKind(t *testing.T) {
	v0 := storetest.ReadJSONL(t, storetest.EvidenceTestdata("python-chain.jsonl"))
	s, err := Load(v0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	core := evidence.Writer{Provider: evidence.Provider{Name: "clearance", Version: "0.0.0-test"}}
	prov := evidence.Writer{Provider: evidence.Provider{Name: "control-plane", Version: "0.1.0"}, Verified: evidence.ProviderVerified}
	seal := func(w evidence.Writer, e store.Event) {
		t.Helper()
		if err := s.Atomic(ctx, func(tx store.Tx) error { _, err := tx.Append(ctx, e, w); return err }); err != nil {
			t.Fatal(err)
		}
	}
	audit := func(key, action string) store.Event {
		return store.Event{"ts": "2026-11-29T10:00:00Z", "tool": evidence.KindAuditEvent, "boundary": "deployment",
			"source": map[string]any{"name": "control-plane", "event_id": key},
			evidence.AuditField: map[string]any{"action": action, "actor": map[string]any{"type": "workload", "id": "drain"},
				"target": map[string]any{"type": "key", "id": "k-1"}, "result": "ok", "detail": map[string]any{"reason": "scheduled"}}}
	}
	seal(core, store.Event{"ts": "2026-11-29T09:59:00Z", "tool": "deploy.clear", "boundary": "deployment", "decision": "allow"})
	seal(prov, audit("e-1", "key.rotated"))
	seal(prov, audit("e-2", "policy.drifted"))
	seal(core, store.Event{"ts": "2026-11-29T10:00:05Z", "tool": "deploy.clear", "boundary": "deployment", "decision": "allow"})
	n := len(v0) + 4
	recs, err := s.Records(ctx, 0, n)
	if err != nil {
		t.Fatal(err)
	}
	if ok, bad := evidence.Verify(recs); !ok || len(recs) != n {
		t.Fatalf("extended chain: ok=%v bad=%d n=%d", ok, bad, len(recs))
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.EvidenceV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	const url = "https://clearance.hangarplatform.dev/schemas/evidence/v1.json"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(url)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs[len(v0):] {
		raw, _ := json.Marshal(r)
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := sch.Validate(inst); err != nil {
			t.Errorf("seq %v (%v) does not validate: %v", r["seq"], r["tool"], err)
		}
	}
	for _, r := range recs[len(v0)+1 : len(v0)+3] {
		if r["tool"] != evidence.KindAuditEvent || r["schema"] != evidence.Schema {
			t.Errorf("an audit.event is %v / %v, want %s / %s", r["tool"], r["schema"], evidence.KindAuditEvent, evidence.Schema)
		}
		claimed, _ := r["claimed"].([]any)
		var hasAudit bool
		for _, f := range claimed {
			hasAudit = hasAudit || f == evidence.AuditField
		}
		if !hasAudit {
			t.Errorf("the audit field is claimed, claimed is %v", claimed)
		}
	}
}
