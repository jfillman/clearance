package packet_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/packet"
)

// An outcome and then a clear. The PDF prints the note on it. Records without a change id share a row by app, environment and tree and
// can be of two changes, so nothing is said of their order.
func TestAnApplyBeforeAClearInThePDF(t *testing.T) {
	const says = "Applied before the clearance, which does not undo that: 1. Not cleared before apply."
	for _, tc := range []struct {
		name, id string
		says     bool
	}{{"one change", chA, true}, {"no change id", "", false}} {
		t.Run(tc.name, func(t *testing.T) {
			st := miniChain(t, health("2026-10-09T00:00:00Z", "aws-111", "healthy", 5184000))
			l := &labber{t: t, st: st}
			of := func(state string) map[string]any {
				ch := map[string]any{"env": "prod", "cluster": "hangar-prod", "tree": strings.Repeat("a", 64), "tier": 3, "state": state}
				if tc.id != "" {
					ch["id"] = tc.id
				}
				return ch
			}
			applied := map[string]any{"applied": true}
			l.add(coreW, gate("2026-10-20T00:01:00Z", "deploy.outcome", "gate-api", "prod", map[string]any{"change": of("holding"), "outcome": applied}))
			l.add(coreW, gate("2026-10-20T00:02:00Z", "deploy.clear", "gate-api", "prod", map[string]any{"change": of("cleared"), "principal": "policy", "cleared_by": "policy", "token": "n-1"}))
			l.add(coreW, gate("2026-10-20T00:03:00Z", "deploy.outcome", "gate-api", "prod", map[string]any{"change": of("cleared"), "outcome": applied}))
			res, err := packet.Build(bg, st, packet.Params{From: mustTime(t, winFrom), To: mustTime(t, winTo), Now: mustTime(t, nowAt), Version: "test", Scopes: []string{"aws-111"}})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Packet.Changes) != 1 {
				t.Fatalf("rows: %+v", res.Packet.Changes)
			}
			text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ")
			if strings.Contains(text, says) != tc.says {
				t.Errorf("the PDF says %q: %v, want %v\n%s", says, !tc.says, tc.says, text)
			}
		})
	}
}
