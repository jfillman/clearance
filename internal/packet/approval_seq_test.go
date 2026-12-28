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
	if len(lines) != 3 || !strings.HasSuffix(strings.TrimSpace(lines[0]), ",approval_seq") || !strings.HasSuffix(strings.TrimSpace(lines[1]), "none automation,") && !strings.HasSuffix(strings.TrimSpace(lines[1]), `none automation",`) ||
		!strings.HasSuffix(strings.TrimSpace(lines[2]), fmt.Sprintf(",%d", seq)) {
		t.Errorf("human-cleared.csv:\n%s", raw)
	}
	text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ")
	if want := fmt.Sprintf("%s, bob: approval record %d, sign-in issuer https://idp.example", chA, seq); !strings.Contains(text, want) || strings.Count(text, "approval record") != 1 {
		t.Errorf("the PDF does not say %q once:\n%s", want, text)
	}
}
