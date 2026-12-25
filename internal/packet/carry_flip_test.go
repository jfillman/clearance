package packet_test

import (
	"slices"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/verify"
)

const carrySc = "aws-flip"

// carryRec is one health record of a carry case, and who writes it.
type carryRec struct {
	w  evidence.Writer
	ev store.Event
}

func healthOf(ts, source, state string, w evidence.Writer) carryRec {
	ev := health(ts, carrySc, state, 3600)
	ev["source"] = map[string]any{"name": source}
	return carryRec{w, ev}
}

func flipAt(ts, state string) carryRec   { return healthOf(ts, "cloudtrail", state, coreW) }
func reportAt(ts, state string) carryRec { return healthOf(ts, "cloudtrail", state, obsW) }

type carryCase struct {
	name  string
	recs  []carryRec // in seq order
	state string
	want  []int64 // the seqs the packet carries
}

// checkCarried makes the packet of 00:00 to 00:40 over c's records, of the install's own chain and of the same chain
// held as a mirrored stream, checks what each carries and says, and verifies both.
func checkCarried(t *testing.T, c carryCase) {
	t.Helper()
	st := miniChain(t)
	l := &labber{t: t, st: st}
	for _, r := range c.recs {
		l.add(r.w, r.ev)
	}
	vkey, policy := witnessedLab(t, st)
	p := packet.Params{From: mustTime(t, "2026-11-01T00:00:00Z"), To: mustTime(t, "2026-11-01T00:40:00Z"),
		Now: mustTime(t, "2026-11-01T01:00:00Z"), Version: "test", Scopes: []string{carrySc}, LogKeys: []string{vkey}, WitnessPolicy: policy}
	opts := verify.Options{LogKeys: []byte(vkey + "\n"), LogKeysSrc: "k", WitnessPolicy: policy, WitnessPolicySrc: "p"}
	check := func(res *packet.Result) *verify.Report {
		t.Helper()
		var got []int64
		for _, r := range recordsOf(t, res) {
			got = append(got, seqI(r))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("carried %v, want %v", got, c.want)
		}
		if res.Packet.Header.Chain.Carried != len(c.want) {
			t.Errorf("the header says %d carried", res.Packet.Header.Chain.Carried)
		}
		if s := scopeOf(t, res.Packet, carrySc).Statement.State; s != c.state {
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
}

// A flip the core wrote holds until the collector reports healthy, so a packet whose window starts while one is in
// force carries it beside the last health record before the window: without it the verifier rebuilds another state.
func TestAPacketCarriesTheFlipsInForceAtItsWindowsStart(t *testing.T) {
	for _, c := range []carryCase{
		{"a flip before a degraded record",
			[]carryRec{flipAt("2026-10-31T23:45:00Z", "blind"), reportAt("2026-10-31T23:50:00Z", "degraded")},
			"blind", []int64{0, 1}},
		{"the collector reported healthy in between",
			[]carryRec{flipAt("2026-10-31T23:45:00Z", "blind"), reportAt("2026-10-31T23:47:00Z", "healthy"), reportAt("2026-10-31T23:50:00Z", "degraded")},
			"degraded", []int64{2}},
		{"two flips of different states, and another source whose flip is over",
			[]carryRec{
				flipAt("2026-10-31T23:40:00Z", "degraded"),
				healthOf("2026-10-31T23:41:00Z", "config", "blind", coreW),
				flipAt("2026-10-31T23:42:00Z", "blind"),
				healthOf("2026-10-31T23:43:00Z", "config", "healthy", obsW),
				flipAt("2026-10-31T23:44:00Z", "degraded"),
				healthOf("2026-10-31T23:49:00Z", "config", "degraded", obsW),
				reportAt("2026-10-31T23:50:00Z", "degraded"),
			},
			"blind", []int64{0, 2, 4, 5, 6}},
		{"a flip that ends inside the window",
			[]carryRec{flipAt("2026-10-31T23:45:00Z", "blind"), reportAt("2026-10-31T23:50:00Z", "degraded"), reportAt("2026-11-01T00:20:00Z", "healthy")},
			"blind", []int64{0, 1, 2}},
	} {
		t.Run(c.name, func(t *testing.T) { checkCarried(t, c) })
	}
}
