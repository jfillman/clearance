package observe

import (
	"math/rand/v2"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// hrecs is each source's health records in seq order, each read with the state the rules give it.
func hrecs(rs []Record) map[string][]hrec {
	out := bySource(rs)
	for _, l := range out {
		holdCoreFlip(l)
	}
	return out
}

// holdCoreFlip applies flipHold to recs, which are one source's in seq order.
func holdCoreFlip(recs []hrec) {
	var h flipHold
	for i := range recs {
		recs[i].state = h.next(recs[i])
	}
}

// taken gives the accumulator a copy of r and then empties the copy, so a statement that read a record it was given
// would show it.
func taken(t *testing.T, a *Accumulator, r Record) {
	t.Helper()
	c := deepCopy(r).(map[string]any)
	if err := a.Add(c); err != nil {
		t.Fatal(err)
	}
	wipe(c)
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = deepCopy(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = deepCopy(e)
		}
		return out
	}
	return v
}

func wipe(v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			wipe(e)
		}
		clear(x)
	case []any:
		for _, e := range x {
			wipe(e)
		}
		clear(x)
	}
}

// One pass over a chain gives every scope the statement the reference builds from the records selected for it, at the
// end and at a point on the way.
func TestAccumulatorAgainstTheReference(t *testing.T) {
	saw := map[string]bool{}
	for seed, n := range chainSizes() {
		rng := rand.New(rand.NewPCG(uint64(seed), 2))
		chain := randomChain(rng, n)
		w, now := randomWindow(rng)
		acc := NewAccumulator(w, now)
		compare := func(at int) {
			for _, scope := range chainScopes {
				in := inputOf(chain[:at], scope, w)
				want := refBuild(ownLists(in), now)
				sameStatement(t, "seed "+strconv.Itoa(seed)+", scope "+strconv.Quote(scope)+", after "+strconv.Itoa(at)+" records", acc.Statement(scope), want)
				note(saw, in, want, now)
			}
		}
		half := rng.IntN(n)
		for i, r := range chain {
			if i == half {
				compare(i)
			}
			taken(t, acc, r)
		}
		compare(n)
	}
	for _, k := range []string{"seen truncated", "cleared truncated", "stale", "never-seen", "reported degraded", "reported blind", "a healthy source",
		"verified later", "resolution", "monitoring", "gap", "flip held", "about a later record"} {
		if !saw[k] {
			t.Errorf("no random chain had: %s", k)
		}
	}
}

// note marks what a statement exercised, so that the comparison cannot pass by comparing nothing.
func note(saw map[string]bool, in Input, st Statement, now time.Time) {
	mark := func(k string, yes bool) {
		if yes {
			saw[k] = true
		}
	}
	mark("seen truncated", st.Seen.Truncated)
	mark("cleared truncated", st.Cleared.Truncated)
	mark("verified later", st.Integrity.Later > 0)
	mark("gap", len(st.Blind.Gaps) > 0)
	for _, g := range st.Blind.Segments {
		mark(g.Reason, g.Reason != "reported")
		mark("reported "+g.State, g.Reason == "reported")
	}
	for _, h := range st.Health.Sources {
		mark("a healthy source", h.Now == Healthy)
	}
	for _, it := range append(append([]Item(nil), st.Seen.Items...), st.Cleared.Items...) {
		mark("resolution", it.Resolution != nil)
		mark("monitoring", it.Monitoring)
		mark("about a later record", it.Assessment != nil && *it.Assessment < it.Seq)
	}
	if !saw["flip held"] { // the same health with no record from the core reads otherwise
		plain := ownLists(in)
		for i, r := range plain.Health {
			c := deepCopy(r).(map[string]any)
			delete(c, "provider")
			plain.Health[i] = c
		}
		mark("flip held", !reflect.DeepEqual(refBuild(plain, now).Blind.Segments, st.Blind.Segments))
	}
}

// What the accumulator holds follows the statement, not the records it was given.
func TestAccumulatorHoldsNoRecords(t *testing.T) {
	const n = 2000
	acc := NewAccumulator(window(0, 2*time.Hour), t0.Add(3*time.Hour))
	seq := 0
	add := func(r Record) int {
		r["seq"], r["scope"] = num(seq), "account-a"
		taken(t, acc, r)
		seq++
		return seq - 1
	}
	about := func(tool string, seq int) Record {
		return Record{"tool": tool, "ts": t0.Format(time.RFC3339), "about": map[string]any{"seq": num(seq)}, "coverage": "authorized-and-verified",
			"resolution": map[string]any{"state": "ratified", "by": "alice"}}
	}
	obs := func(at time.Time) Record {
		return Record{"tool": "observation", "ts": at.Format(time.RFC3339), "source": map[string]any{"name": "cloudtrail"}}
	}
	for range n { // before the window, and what was made of it
		o := add(obs(t0.Add(-time.Hour)))
		for _, tool := range []string{"assessment", "resolution", "observation.verification"} {
			add(about(tool, o))
		}
	}
	for i := range n { // healthy from before the window into it
		add(health(0, t0.Add(time.Duration(i-n/2)*time.Second), Healthy, 300))
	}
	f := acc.scopes["account-a"]
	if len(f.seen)+len(f.assessed)+len(f.resolved)+len(f.verified) != 0 || len(f.feeds["cloudtrail"].line.out) != 1 {
		t.Fatalf("it holds something of the time before the window: %+v", f)
	}
	for i := range n { // a flip repeated, never ended
		add(coreFlip(0, t0.Add(time.Duration(i+n/2)*time.Second), Blind))
	}
	o := add(obs(t0.Add(time.Minute)))
	for range n {
		for _, tool := range []string{"assessment", "resolution", "observation.verification"} {
			add(about(tool, o))
		}
	}
	if len(f.seen) != 1 || len(f.assessed) != 1 || len(f.resolved) != 1 || len(f.verified) != 1 {
		t.Errorf("one observation: %d seen, %d assessed, %d resolved, %d verified", len(f.seen), len(f.assessed), len(f.resolved), len(f.verified))
	}
	if d := f.feeds["cloudtrail"]; len(d.line.out) != 1 || cap(d.hold.flips) > 8 {
		t.Errorf("one stretch that is not healthy: %d held, and room for %d flips", len(d.line.out), cap(d.hold.flips))
	}
	st := acc.Statement("account-a")
	if st.Cleared.Count != 1 || st.State != Blind || len(st.Blind.Segments) != 2 { // the flip, then nothing reported
		t.Errorf("%+v", st)
	}
}

// Seq order is what the fold rests on: a record out of it is refused and changes nothing.
func TestAccumulatorRefusesARecordOutOfSeqOrder(t *testing.T) {
	acc := NewAccumulator(window(0, time.Hour), t0.Add(time.Hour))
	if err := acc.Add(health(5, t0, Healthy, 3600)); err != nil {
		t.Fatal(err)
	}
	want := acc.Statement("")
	if !want.Clean {
		t.Fatalf("%+v", want)
	}
	noSeq := health(0, t0, Blind, 300, "x")
	delete(noSeq, "seq")
	for _, r := range []Record{health(5, t0, Blind, 300, "x"), health(4, t0, Blind, 300, "x"), noSeq} {
		if acc.Add(r) == nil {
			t.Errorf("record %v was taken after record 5", r["seq"])
		}
	}
	sameStatement(t, "after refused records", acc.Statement(""), want)
	if err := acc.Add(health(9, t0.Add(time.Minute), Degraded, 3600, "x")); err != nil {
		t.Fatalf("a gap in the seqs is not an error: %v", err)
	}
}
