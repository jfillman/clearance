package gate_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// holdAlways is a ledger that cannot checkpoint: every tier 3 change whose approvals are in waits.
type holdAlways struct{}

func (holdAlways) Hold(context.Context) (bool, string) { return true, "witness-unavailable: test" }

// clearance_gate_holding counts a held change waiting for the ledger (evidence_wait) apart from one waiting for approvals,
// and serves the cached counts: before the first refresh both are 0, and a scrape alone reads nothing.
func TestGateHoldingMetric(t *testing.T) {
	f := newGate(t)
	ctx := f.ctx
	f.svc.Evidence = holdAlways{}
	waiting := f.register(t, "ci", change(map[string]any{"objects": secret})).ID // tier 3
	approvals := f.register(t, "ci", change(map[string]any{"objects": secret, "pr": json.Number("9")})).ID
	for _, id := range []string{waiting, approvals} {
		if out, err := f.svc.Clear(ctx, principals["erin"], id, ""); err != nil || out.State != "holding" {
			t.Fatal(out, err)
		}
	}
	out, err := f.svc.Clear(ctx, principals["root"], waiting, "")
	if err != nil || out.State != "holding" || out.EvidenceWait == nil {
		t.Fatalf("the change should wait for the ledger: %+v %v", out, err)
	}

	scrape := func() string {
		var b strings.Builder
		if err := f.svc.WriteMetrics(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if m := scrape(); !strings.Contains(m, `clearance_gate_holding{reason="evidence-wait"} 0`+"\n") ||
		!strings.Contains(m, `clearance_gate_holding{reason="approvals"} 0`+"\n") || !strings.Contains(m, "# TYPE clearance_gate_holding gauge\n") {
		t.Fatalf("before a refresh:\n%s", m)
	}
	if err := f.svc.RefreshHolding(ctx); err != nil {
		t.Fatal(err)
	}
	if m := scrape(); !strings.Contains(m, `clearance_gate_holding{reason="evidence-wait"} 1`+"\n") ||
		!strings.Contains(m, `clearance_gate_holding{reason="approvals"} 1`+"\n") {
		t.Fatalf("one change waits for the ledger and one for approvals:\n%s", m)
	}
}
