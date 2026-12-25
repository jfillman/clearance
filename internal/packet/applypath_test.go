package packet_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/packet"
)

// SDK-10: the packet prints each change's apply path as its records carry it (claimed or failed for now, A-129 b) with the path,
// "no apply path" for a gate that declared none (Done when 2), nothing for a change that declared none at all.
func TestPacketPrintsEachChangesApplyPath(t *testing.T) {
	st := miniChain(t, health("2026-10-09T00:00:00Z", "aws-111", "healthy", 5184000))
	l := &labber{t: t, st: st}
	l.add(coreW, gate("2026-10-20T00:00:00Z", "deploy.request", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 2, "holding"),
		"apply_path": map[string]any{"declared": "github-environment", "status": "claimed", "environment": "prod"}}))
	l.add(coreW, gate("2026-10-20T00:01:00Z", "deploy.request", "docs", "prod", map[string]any{"change": change(chB, "docs", "prod", "hangar-prod", 2, "holding"),
		"apply_path": map[string]any{"declared": "none", "status": "none"}}))
	l.add(coreW, gate("2026-10-20T00:02:00Z", "deploy.request", "old", "prod", map[string]any{"change": change(chC, "old", "prod", "hangar-prod", 0, "holding")}))
	res, err := packet.Build(bg, st, packet.Params{From: mustTime(t, winFrom), To: mustTime(t, winTo), Now: mustTime(t, nowAt), Version: "test", Scopes: []string{"aws-111"}})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]packet.Change{}
	for _, c := range res.Packet.Changes {
		by[c.ID] = c
	}
	if a := by[chA].ApplyPath; a == nil || a.Declared != "github-environment" || a.Status != "claimed" {
		t.Errorf("A: %+v", a)
	}
	if b := by[chB].ApplyPath; b == nil || b.Status != "none" {
		t.Errorf("B: %+v", b)
	}
	if by[chC].ApplyPath != nil {
		t.Errorf("C declared none: %+v", by[chC].ApplyPath)
	}
	text := pdfText(packet.PDF(res.Packet))
	if !strings.Contains(text, chA+": apply path github-environment (claimed)") || !strings.Contains(text, chB+": no apply path") ||
		strings.Contains(text, chC+": apply path") || strings.Contains(text, chC+": no apply path") {
		t.Errorf("the PDF:\n%s", text)
	}
}
