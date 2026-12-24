package observe

import (
	"slices"
	"testing"
	"time"
)

// The records FlipRecords adds to those a reader keeps make the flip rule read each kept record as it reads it among
// all of them, whatever their times say about their order.
func TestFlipRecordsKeepWhatTheRuleReads(t *testing.T) {
	m := time.Minute
	for _, c := range []struct {
		name string
		all  []Record
		keep []int64
		want []int64 // added to keep
	}{
		{"nothing held", []Record{coreFlip(1, t0, Blind), health(2, t0.Add(m), Healthy, 300), health(3, t0.Add(2*m), Degraded, 300)},
			[]int64{3}, nil},
		{"every flip in force", []Record{coreFlip(1, t0, Degraded), coreFlip(2, t0.Add(m), Blind), health(3, t0.Add(2*m), Degraded, 300)},
			[]int64{3}, []int64{1, 2}},
		{"a flip that ends between two kept records", []Record{coreFlip(1, t0, Blind), health(2, t0.Add(m), Degraded, 300),
			health(3, t0.Add(2*m), Healthy, 300), health(4, t0.Add(3*m), Degraded, 300)},
			[]int64{2, 4}, []int64{1, 3}},
	} {
		t.Run(c.name, func(t *testing.T) {
			added := FlipRecords(c.all, func(seq int64) bool { return slices.Contains(c.keep, seq) })
			slices.Sort(added)
			added = slices.DeleteFunc(slices.Compact(added), func(s int64) bool { return slices.Contains(c.keep, s) })
			if !slices.Equal(added, c.want) {
				t.Fatalf("added %v, want %v", added, c.want)
			}
			var part []Record
			for _, r := range c.all {
				if s := seqOf(r); slices.Contains(c.keep, s) || slices.Contains(added, s) {
					part = append(part, r)
				}
			}
			full := map[int64]string{}
			for _, r := range hrecs(c.all)["cloudtrail"] {
				full[r.seq] = r.state
			}
			for _, r := range hrecs(part)["cloudtrail"] {
				if slices.Contains(c.keep, r.seq) && r.state != full[r.seq] {
					t.Errorf("seq %d reads %s, among all of them %s", r.seq, r.state, full[r.seq])
				}
			}
		})
	}
}
