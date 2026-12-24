package packet_test

import (
	"slices"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/verify"
)

// A flip the core wrote holds until the collector reports healthy, so a packet whose window starts while one is in
// force carries it beside the last health record before the window: without it the verifier rebuilds another state.
func TestAPacketCarriesTheFlipsInForceAtItsWindowsStart(t *testing.T) {
	const sc = "aws-flip"
	type rec struct {
		w  evidence.Writer
		ev store.Event
	}
	at := func(ts, source, state string, w evidence.Writer) rec {
		ev := health(ts, sc, state, 3600)
		ev["source"] = map[string]any{"name": source}
		return rec{w, ev}
	}
	flip := func(ts, state string) rec { return at(ts, "cloudtrail", state, coreW) }
	report := func(ts, state string) rec { return at(ts, "cloudtrail", state, obsW) }

	for _, c := range []struct {
		name  string
		recs  []rec
		state string
		want  []int64 // the seqs the packet carries
	}{
		{"a flip before a degraded record",
			[]rec{flip("2026-10-31T23:45:00Z", "blind"), report("2026-10-31T23:50:00Z", "degraded")},
			"blind", []int64{0, 1}},
		{"the collector reported healthy in between",
			[]rec{flip("2026-10-31T23:45:00Z", "blind"), report("2026-10-31T23:47:00Z", "healthy"), report("2026-10-31T23:50:00Z", "degraded")},
			"degraded", []int64{2}},
		{"two flips of different states, and another source whose flip is over",
			[]rec{
				flip("2026-10-31T23:40:00Z", "degraded"),
				at("2026-10-31T23:41:00Z", "config", "blind", coreW),
				flip("2026-10-31T23:42:00Z", "blind"),
				at("2026-10-31T23:43:00Z", "config", "healthy", obsW),
				flip("2026-10-31T23:44:00Z", "degraded"),
				at("2026-10-31T23:49:00Z", "config", "degraded", obsW),
				report("2026-10-31T23:50:00Z", "degraded"),
			},
			"blind", []int64{0, 2, 4, 5, 6}},
		{"a flip that ends inside the window",
			[]rec{flip("2026-10-31T23:45:00Z", "blind"), report("2026-10-31T23:50:00Z", "degraded"), report("2026-11-01T00:20:00Z", "healthy")},
			"blind", []int64{0, 1, 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := miniChain(t)
			l := &labber{t: t, st: st}
			for _, r := range c.recs {
				l.add(r.w, r.ev)
			}
			vkey, policy := witnessedLab(t, st)
			p := packet.Params{From: mustTime(t, "2026-11-01T00:00:00Z"), To: mustTime(t, "2026-11-01T00:40:00Z"),
				Now: mustTime(t, "2026-11-01T01:00:00Z"), Version: "test", Scopes: []string{sc}, LogKeys: []string{vkey}, WitnessPolicy: policy}
			opts := verify.Options{LogKeys: []byte(vkey + "\n"), LogKeysSrc: "k", WitnessPolicy: policy, WitnessPolicySrc: "p"}
			check := func(res *packet.Result) *verify.Report {
				t.Helper()
				var got []int64
				for _, r := range res.Records {
					got = append(got, seqI(r))
				}
				if !slices.Equal(got, c.want) {
					t.Errorf("carried %v, want %v", got, c.want)
				}
				if res.Packet.Header.Chain.Carried != len(c.want) {
					t.Errorf("the header says %d carried", res.Packet.Header.Chain.Carried)
				}
				if s := scopeOf(t, res.Packet, sc).Statement.State; s != c.state {
					t.Errorf("state %s, want %s", s, c.state)
				}
				return verify.Verify(written(t, res), opts)
			}

			res, err := packet.Build(bg, st, p)
			if err != nil {
				t.Fatal(err)
			}
			if rep := check(res); rep.ExitCode() != 0 {
				t.Fatalf("exit %d:\n%s", rep.ExitCode(), render(rep))
			}
			// The same chain held as a mirrored stream.
			snd := newSender(t, st)
			n := int64(len(snd.recs))
			p.LogKeys = nil
			opts.LogKeys = []byte(snd.vkey + "\n")
			opts.WitnessPolicy, opts.WitnessPolicySrc, p.WitnessPolicy = nil, "", nil
			rep := check(buildStream(t, snd.receiver(n, n), p))
			if s := checkOf(rep, "coverage statement recomputes"); rep.ExitCode() == 1 || s == nil || s.Status != verify.Pass {
				t.Fatalf("the stream's packet, exit %d:\n%s", rep.ExitCode(), render(rep))
			}
		})
	}
}
