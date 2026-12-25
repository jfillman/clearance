package observe

// FlipTrail follows one feed's health records in seq order, for a reader that keeps only some of them and learns which
// only later: an evidence packet. Such a reader must also keep the records that make the rule of a core flip (flipHold)
// read each kept record as it reads it among all of them: every flip in force at a kept record and, should one of those
// end before a later kept record, the collector's healthy record that ended it.
//
// Next gives a mark of each record; FlipsKept turns the marks of the kept ones into the records to keep with them. T is
// what the reader holds of a record to find it again. The trail itself holds the flips in force. A mark holds the flips
// of its own run, and nothing once it is dropped, so a reader that holds a few marks holds a few runs of flips.
type FlipTrail[T any] struct {
	hold flipHold
	run  *flipRun[T] // the flips in force, nil for none
	at   int64       // how many records were read
}

// flipRun is the flips the core wrote between two times the collector reported healthy.
type flipRun[T any] struct {
	flips []T
	end   T     // the healthy record that ended the run
	endAt int64 // its place in the trail, 0 while the run is in force
}

// FlipMark is a record's place in its feed's trail, and the flips in force at it.
type FlipMark[T any] struct {
	run   *flipRun[T]
	flips int // run.flips[:flips] are in force at the record
	at    int64
}

// Next takes the feed's next health record, which the reader knows as as. ok is false for a record the rule does not
// read (one with no health object or no source name).
func (t *FlipTrail[T]) Next(r Record, as T) (m FlipMark[T], ok bool) {
	_, x, ok := healthOf(r)
	if !ok {
		return m, false
	}
	return t.next(x, as), true
}

func (t *FlipTrail[T]) next(x hrec, as T) FlipMark[T] {
	t.at++
	t.hold.next(x)
	switch {
	case len(t.hold.flips) == 0:
		if t.run != nil {
			t.run.end, t.run.endAt = as, t.at
			t.run = nil
		}
	case x.core:
		if t.run == nil {
			t.run = &flipRun[T]{}
		}
		t.run.flips = append(t.run.flips, as)
	}
	m := FlipMark[T]{at: t.at}
	if t.run != nil {
		m.run, m.flips = t.run, len(t.run.flips)
	}
	return m
}

// FlipsKept gives the records to keep beside those marked in kept, which are of one trail and in any order. A record
// may be one of the marked ones; the order is not defined.
func FlipsKept[T any](kept []FlipMark[T]) []T {
	var last int64
	runs := map[*flipRun[T]]int{} // -> how many of its flips a kept record reads
	for _, m := range kept {
		last = max(last, m.at)
		if m.run != nil {
			runs[m.run] = max(runs[m.run], m.flips)
		}
	}
	var out []T
	for run, n := range runs {
		out = append(out, run.flips[:n]...)
		if run.endAt > 0 && run.endAt <= last {
			out = append(out, run.end)
		}
	}
	return out
}
