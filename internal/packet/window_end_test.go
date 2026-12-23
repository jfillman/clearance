package packet_test

import (
	"testing"

	"github.com/jfillman/clearance/internal/packet"
)

// The window's end is exclusive, in whole seconds, and never after Now (a later To is clamped to Now). A record stamped
// in Now's own second is therefore in the next packet, not this one. tools/selfgate/gate.sh waits for the clock to pass
// the registration's second because of this (AN-4).
func TestARecordInNowsSecondIsLeftOutAndTheSecondBeforeIsIn(t *testing.T) {
	st := miniChain(t,
		gate("2026-11-02T10:00:39Z", "deploy.request", "gate-api", "prod", nil),
		gate("2026-11-02T10:00:40Z", "deploy.request", "gate-api", "prod", nil),
	)
	now := mustTime(t, "2026-11-02T10:00:40Z").Add(600_000_000) // 10:00:40.6
	for name, to := range map[string]string{"default to": "", "a later to is clamped": "2026-11-02T10:05:00Z"} {
		t.Run(name, func(t *testing.T) {
			p := packet.Params{From: mustTime(t, "2026-11-01T00:00:00Z"), Now: now, Version: "test"}
			if to != "" {
				p.To = mustTime(t, to)
			}
			res, err := packet.Build(bg, st, p)
			if err != nil {
				t.Fatal(err)
			}
			c := res.Packet.Header.Chain
			if c.Window != 1 || c.FirstSeq != 0 || c.LastSeq != 0 {
				t.Fatalf("the second before Now is in and Now's own second is out: %+v", c)
			}
			if got := res.Packet.Header.To; got != "2026-11-02T10:00:40Z" {
				t.Fatalf("to = %s", got)
			}
		})
	}
}
