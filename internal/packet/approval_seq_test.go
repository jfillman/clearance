package packet_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/packet"
)

// The approval record is in the CSV and the PDF beside the person and who signed them in, and an approval without one says nothing.
func TestTheApprovalRecordIsInTheCSVAndThePDF(t *testing.T) {
	st := miniChain(t, health("2026-10-09T00:00:00Z", "aws-111", "healthy", 5184000))
	l := &labber{t: t, st: st}
	alice, bob := person("alice", "person"), person("bob", "person")
	alice["at"], bob["at"] = "2026-10-20T00:01:00Z", "2026-10-20T00:02:00Z"
	l.add(coreW, gate("2026-10-20T00:00:00Z", "deploy.request", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 3, "holding")}))
	seq := seqI(l.add(coreW, gate("2026-10-20T00:02:00Z", "deploy.clear", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 3, "cleared"),
		"principal": "bob", "cleared_by": "people", "approvals": []any{alice, bob}})))
	res, err := packet.Build(bg, st, packet.Params{From: mustTime(t, winFrom), To: mustTime(t, winTo), Now: mustTime(t, nowAt), Version: "test", Scopes: []string{"aws-111"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(written(t, res), "csv", "human-cleared.csv"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 || !strings.HasSuffix(strings.TrimSpace(lines[0]), ",approval_seq") || !strings.HasSuffix(strings.TrimSpace(lines[1]), `so none is named: alice",`) ||
		!strings.HasSuffix(strings.TrimSpace(lines[2]), fmt.Sprintf(",%d", seq)) {
		t.Errorf("human-cleared.csv:\n%s", raw)
	}
	text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ")
	if want := fmt.Sprintf("%s, bob: approval record %d, sign-in issuer https://idp.example", chA, seq); !strings.Contains(text, want) || strings.Count(text, "approval record") != 1 {
		t.Errorf("the PDF does not say %q once:\n%s", want, text)
	}
}

// What the packet says of an apply after the end of its clearance, and of an approval without a record, is in the PDF too.
func TestTheNotesOnAnApplyAndAnApprovalAreInThePDF(t *testing.T) {
	st := miniChain(t, health("2026-10-09T00:00:00Z", "aws-111", "healthy", 5184000))
	l := &labber{t: t, st: st}
	alice, bob := person("alice", "person"), person("bob", "person")
	alice["at"], bob["at"] = "2026-09-01T00:00:00Z", "2026-10-20T00:01:30Z"
	l.add(coreW, gate("2026-10-20T00:02:00Z", "deploy.clear", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 3, "cleared"),
		"principal": "policy", "cleared_by": "people", "token": "n-1", "approvals": []any{alice, bob}}))
	l.add(coreW, gate("2026-10-20T00:05:00Z", "deploy.revoke", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 3, "exception")}))
	l.add(coreW, gate("2026-10-20T00:06:00Z", "deploy.outcome", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 3, "exception"),
		"outcome": map[string]any{"applied": true, "started_at": "2026-10-20T00:04:00Z"}}))
	res, err := packet.Build(bg, st, packet.Params{From: mustTime(t, winFrom), To: mustTime(t, winTo), Now: mustTime(t, nowAt), Version: "test", Scopes: []string{"aws-111"}})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ")
	for _, want := range []string{"the start time is the provider's claim: 1. Claimed only.",
		"approval recorded before this packet's window, so its record is not named: alice; no single record of this packet fits the approval, so none is named: bob"} {
		if !strings.Contains(text, want) {
			t.Errorf("the PDF does not say %q:\n%s", want, text)
		}
	}
}
