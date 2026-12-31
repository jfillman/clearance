package packet_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/packet"
)

// The packet carries each approval's own_change_check as its record has it, and the PDF has a line for an approval whose
// name was not compared: none for compared, none for a record of an older core.
func TestPacketSaysWhichApprovalsNamesWereNotCompared(t *testing.T) {
	st := miniChain(t, health("2026-10-09T00:00:00Z", "aws-111", "healthy", 5184000))
	l := &labber{t: t, st: st}
	checks := map[string]string{"alice": "compared", "bob": "not-comparable", "carol": "no-person", "dave": ""}
	approvals := []any{}
	for _, who := range []string{"alice", "bob", "carol", "dave"} {
		a := person(who, "person")
		if c := checks[who]; c != "" {
			a["own_change_check"] = c
		}
		approvals = append(approvals, a)
	}
	l.add(coreW, gate("2026-10-20T00:01:00Z", "deploy.clear", "gate-api", "prod", map[string]any{"change": change(chA, "gate-api", "prod", "hangar-prod", 3, "cleared"),
		"cleared_by": "people", "approvals": approvals}))
	res, err := packet.Build(bg, st, packet.Params{From: mustTime(t, winFrom), To: mustTime(t, winTo), Now: mustTime(t, nowAt), Version: "test", Scopes: []string{"aws-111"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Packet.HumanCleared) != 1 || len(res.Packet.HumanCleared[0].Approvers) != 4 {
		t.Fatalf("%+v", res.Packet.HumanCleared)
	}
	for _, a := range res.Packet.HumanCleared[0].Approvers {
		if a.OwnChangeCheck != checks[a.Person] {
			t.Errorf("%s: %q, want %q", a.Person, a.OwnChangeCheck, checks[a.Person])
		}
	}
	text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ") // a long line is wrapped
	const line = ": not established whether they cleared their own change: "
	for who, want := range map[string]string{"bob": "the names could not be compared", "carol": "no person is named behind the change"} {
		if !strings.Contains(text, chA+", "+who+line+want) {
			t.Errorf("no line for %s:\n%s", who, text)
		}
	}
	if strings.Contains(text, "approval record") { // the clear was written by policy: none of these people's own
		t.Errorf("an approval record is named:\n%s", text)
	}
	if n := strings.Count(text, "not established whether"); n != 2 {
		t.Errorf("%d lines, want 2:\n%s", n, text)
	}
}
