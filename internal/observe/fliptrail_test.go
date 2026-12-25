package observe

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// FlipRecords is the trail for a reader that has all of one scope's health records and knows which it keeps: the seqs to
// keep beside those read says yes to.
func FlipRecords(health []Record, read func(seq int64) bool) []int64 {
	var out []int64
	for _, l := range bySource(health) {
		var trail FlipTrail[int64]
		var kept []FlipMark[int64]
		for _, x := range l {
			if m := trail.next(x, x.seq); read(x.seq) {
				kept = append(kept, m)
			}
		}
		out = append(out, FlipsKept(kept)...)
	}
	return out
}

// The trail gives the set of records the rule gave when it read a whole list, for any chain and any choice of records.
func TestFlipTrailAgainstTheReference(t *testing.T) {
	added, ended := 0, 0
	for seed := range uint64(400) {
		rng := rand.New(rand.NewPCG(seed, 3))
		var chain []Record
		for i := range int64(5 + rng.IntN(120)) {
			at := t0.Add(time.Duration(rng.IntN(7200)) * time.Second)
			var r Record
			switch state := HealthStates[rng.IntN(3)]; {
			case rng.IntN(4) == 0:
				r = coreFlip(i, at, state)
			case rng.IntN(3) == 0:
				r = health(i, at, Healthy, 300)
			default:
				r = health(i, at, state, 300)
			}
			switch rng.IntN(20) {
			case 0:
				delete(r, "health")
			case 1:
				r["health"].(map[string]any)["state"] = ""
			case 2, 3, 4, 5, 6:
				r["source"] = map[string]any{"name": "config"}
			}
			chain = append(chain, r)
		}
		pct := []int{2, 10, 50, 100}[rng.IntN(4)]
		keep := map[int64]bool{}
		for _, r := range chain {
			if rng.IntN(100) < pct {
				keep[seqOf(r)] = true
			}
		}
		read := func(seq int64) bool { return keep[seq] }
		set := func(l []int64) []int64 {
			slices.Sort(l)
			return slices.Compact(l)
		}
		got, want := set(FlipRecords(chain, read)), set(refFlipRecords(chain, read))
		if !slices.Equal(got, want) {
			t.Fatalf("seed %d: keeping %v gives %v, want %v", seed, keep, got, want)
		}
		for _, s := range want {
			if keep[s] {
				continue
			}
			added++
			if s2 := chain[s]; s2["provider"] == nil {
				ended++
			}
		}
	}
	if added == 0 || ended == 0 {
		t.Fatalf("the chains add %d records, %d of them the end of a flip: nothing was compared", added, ended)
	}
}
