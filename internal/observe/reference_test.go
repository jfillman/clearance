package observe

import (
	"sort"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
)

// This file is Build as it was before the accumulator (SC-14): it holds every record and reads them at the end. It is
// the reference TestBuildAgainstTheReference and TestAccumulatorAgainstTheReference compare whole statements with, so
// it is a copy on purpose: do not change it with the code it checks. Helpers the change left alone (seqOf, tsOf, rank,
// worse, words, isMonitoring) are shared.

// refHrecs is each source's health records in seq order, each read with the state the rules give it.
func refHrecs(rs []Record) map[string][]hrec {
	out := refBySource(rs)
	for _, l := range out {
		refHoldCoreFlip(l)
	}
	return out
}

// refBySource groups health records by source, each in seq order and with the state the record states.
func refBySource(rs []Record) map[string][]hrec {
	out := map[string][]hrec{}
	for _, r := range rs {
		h := sub(r, "health")
		src := s(sub(r, "source"), "name")
		if h == nil || src == "" {
			continue
		}
		iv := DefaultCadence
		if n, ok := intOf(h["interval_seconds"]); ok && n > 0 {
			iv = time.Duration(n) * time.Second
		}
		x := hrec{seq: seqOf(r), ts: tsOf(r), state: s(h, "state"), interval: iv, core: s(sub(r, "provider"), "name") == evidence.CoreProviderName}
		if cs, ok := h["checks"].([]any); ok {
			for _, c := range cs {
				if m, ok := c.(map[string]any); ok && m["ok"] == false {
					x.failed = append(x.failed, s(m, "name"))
				}
			}
		}
		out[src] = append(out[src], x)
	}
	for _, l := range out {
		sort.Slice(l, func(i, j int) bool { return l[i].seq < l[j].seq })
	}
	return out
}

// refFlipHold is the rule that a flip the core wrote (an operation on monitoring: blind when it succeeded, degraded when
// it did not) is ended only by a record from the collector itself with state healthy. A degraded or blind collector
// record in between does not end it: while the flip holds, each record's state is the worse of its own and the flip's.
// It takes one source's records in seq order.
type refFlipHold struct {
	state string  // the worst state of the flips in force; "" when none is
	flips []int64 // the seqs of the core records in force
}

// next applies the rule to r and gives the state r is read as.
func (h *refFlipHold) next(r hrec) string {
	switch {
	case r.core:
		if h.state == "" {
			h.state = r.state
		} else {
			h.state = worse(h.state, r.state)
		}
		h.flips = append(h.flips, r.seq)
	case h.state != "" && r.state == Healthy:
		h.state, h.flips = "", nil // the collector's own checks say healthy: the flip is over
	case h.state != "":
		return worse(r.state, h.state)
	}
	return r.state
}

// refHoldCoreFlip applies refFlipHold to recs, which are one source's in seq order.
func refHoldCoreFlip(recs []hrec) {
	var h refFlipHold
	for i := range recs {
		recs[i].state = h.next(recs[i])
	}
}

// refTimeline is one source's states over w: each health record holds from its time until the next record or until
// twice its reporting interval passes with no new one, and the time between is blind (stale). Before the first record
// the source is blind (never seen). A source the window knows of but with no health record is blind throughout.
func refTimeline(source string, recs []hrec, w Window, now time.Time) []Segment {
	var out []Segment
	add := func(state, reason string, from, to time.Time, seq *int64) {
		if from.Before(w.From) {
			from = w.From
		}
		if to.After(w.To) {
			to = w.To
		}
		if !to.After(from) {
			return
		}
		if n := len(out); n > 0 && out[n-1].State == state && out[n-1].Reason == reason && out[n-1].To == iso(from) {
			out[n-1].To, out[n-1].Seconds = iso(to), out[n-1].Seconds+int64(to.Sub(from).Seconds())
			return
		}
		out = append(out, Segment{Source: source, State: state, Reason: reason, From: iso(from), To: iso(to),
			Seconds: int64(to.Sub(from).Seconds()), Seq: seq})
	}
	if len(recs) == 0 {
		add(Blind, "never-seen", w.From, w.To, nil)
		return out
	}
	add(Blind, "never-seen", w.From, recs[0].ts, nil)
	for i, r := range recs {
		r := r
		end := w.To
		if i+1 < len(recs) {
			end = recs[i+1].ts
		}
		hold := r.ts.Add(2 * r.interval)
		if hold.After(end) {
			hold = end
		}
		seq := r.seq
		add(r.state, "reported", r.ts, hold, &seq)
		add(Blind, "stale", hold, end, &seq)
	}
	return out
}

// refBuild assembles the statement for in.Scope over in.Window at now.
func refBuild(in Input, now time.Time) Statement {
	w := in.Window
	if w.To.After(now) { // a window cannot speak for the future
		w.To = now
	}
	st := Statement{Scope: in.Scope, From: iso(w.From), To: iso(w.To), Truncated: in.Truncated}
	empty := func() Part { return Part{ByCoverage: map[string]int{}, Items: []Item{}} }
	st.Cleared, st.Seen = empty(), empty()

	latest := func(rs []Record) map[int64]Record { // about.seq -> its latest record
		m := map[int64]Record{}
		for _, r := range rs {
			a, ok := About(r)
			if !ok {
				continue
			}
			if p, have := m[a]; !have || seqOf(p) < seqOf(r) {
				m[a] = r
			}
		}
		return m
	}
	assessed, resolved := latest(in.Assessments), latest(in.Resolutions)
	verified := map[int64]int64{} // observation seq -> its earliest verification's seq
	for _, v := range in.Verifications {
		if a, ok := About(v); ok {
			if p, have := verified[a]; !have || seqOf(v) < p {
				verified[a] = seqOf(v)
			}
		}
	}

	sources := map[string]bool{}
	sort.Slice(in.Observations, func(i, j int) bool { return seqOf(in.Observations[i]) < seqOf(in.Observations[j]) })
	for _, o := range in.Observations {
		seq := seqOf(o)
		it := Item{Seq: seq, TS: s(o, "ts"), Source: s(sub(o, "source"), "name"), Coverage: "unassessed"}
		sources[it.Source] = true
		ac, rs := sub(o, "action"), sub(o, "resource")
		it.API = s(ac, "api")
		if b, ok := ac["succeeded"].(bool); ok {
			it.Succeeded = &b
		}
		if rs != nil {
			it.Resource = s(rs, "kind")
			if n := s(rs, "name"); n != "" {
				it.Resource += "/" + n
			} else if id := s(rs, "id"); id != "" {
				it.Resource += "/" + id
			}
		}
		if t, ok := intOf(o["tier"]); ok {
			it.Tier = &t
		}
		it.Monitoring = it.Tier != nil && *it.Tier == 3 && o["tier"] != nil && isMonitoring(o)
		if b, ok := o["completeness_supported"].(bool); ok {
			it.CompletenessSupported = &b
		}
		if a, ok := assessed[seq]; ok {
			it.Coverage = s(a, "coverage")
			aseq := seqOf(a)
			it.Assessment = &aseq
			if t, ok := intOf(a["tier"]); ok && !it.Monitoring {
				it.Tier = &t
			}
		}
		if r, ok := resolved[seq]; ok {
			rr := sub(r, "resolution")
			state := s(rr, "state")
			it.Resolution = &state
			if c := s(rr, "cause"); c != "" {
				it.Cause = &c
			}
			rseq, rts := seqOf(r), s(r, "ts")
			it.ResolutionSeq, it.ResolvedAt = &rseq, &rts
			by := s(rr, "by")
			if by == "" {
				by = s(sub(r, "provider"), "name")
			}
			if by != "" {
				it.ResolvedBy = &by
			}
		}
		st.Integrity.Observations++
		switch vs, later := verified[seq]; {
		case sub(o, "integrity")["sourceVerified"] == true:
			it.SourceVerified, it.VerifiedBy = true, "self"
			st.Integrity.Own++
		case later:
			it.SourceVerified, it.VerifiedBy, it.VerifiedSeq = true, "later", &vs
			st.Integrity.Later++
		default:
			st.Integrity.Unverified++
		}
		part := &st.Seen
		if it.Coverage == evidence.CoverageAuthorizedAndVerified && !it.Monitoring {
			part = &st.Cleared
		}
		part.Count++
		part.ByCoverage[it.Coverage]++
		if len(part.Items) < MaxItems {
			part.Items = append(part.Items, it)
		} else {
			part.Truncated = true
		}
	}

	hr := refHrecs(in.Health)
	for src := range hr {
		sources[src] = true
	}
	srcNames := make([]string, 0, len(sources))
	for k := range sources {
		srcNames = append(srcNames, k)
	}
	sort.Strings(srcNames)
	st.Blind.Segments, st.Blind.Gaps, st.Health.Sources = []Segment{}, []Gap{}, []SourceHealth{}
	st.State = Healthy
	if len(srcNames) == 0 {
		// Nothing is known of this scope's feeds: a window with no health record is blind, never clean.
		st.Blind.Segments = append(st.Blind.Segments, Segment{Source: "", State: Blind, Reason: "never-seen",
			From: st.From, To: st.To, Seconds: int64(w.To.Sub(w.From).Seconds())})
		st.State = Blind
	}
	for _, src := range srcNames {
		segs := refTimeline(src, hr[src], w, now)
		sh := SourceHealth{Source: src, State: Healthy, Now: Blind, Failed: []string{}}
		for _, g := range segs {
			sh.State = worse(sh.State, g.State)
			switch g.State {
			case Blind:
				sh.Blind += g.Seconds
			case Degraded:
				sh.Degraded += g.Seconds
			}
			if g.State != Healthy {
				st.Blind.Segments = append(st.Blind.Segments, g)
			}
		}
		if sh.State == Healthy && len(segs) == 0 {
			sh.State = Blind // a window of no length says nothing
		}
		if l := hr[src]; len(l) > 0 {
			last := l[len(l)-1]
			seq, ts := last.seq, iso(last.ts)
			sh.LastSeq, sh.LastTS = &seq, &ts
			sh.Stale = !w.To.Before(last.ts.Add(2 * last.interval))
			sh.Now = last.state
			if sh.Stale {
				sh.Now = Blind
			}
			if sh.Now != Healthy && len(last.failed) > 0 {
				sh.Failed = last.failed
			}
		}
		st.State = worse(st.State, sh.State)
		st.Health.Sources = append(st.Health.Sources, sh)
	}
	for _, g := range st.Blind.Segments {
		st.Blind.Seconds += g.Seconds
	}
	for _, g := range in.Gaps {
		gp := sub(g, "gap")
		st.Blind.Gaps = append(st.Blind.Gaps, Gap{Seq: seqOf(g), TS: s(g, "ts"), Source: s(sub(g, "source"), "name"),
			State: s(gp, "state"), Reason: s(gp, "reason")})
	}
	st.Integrity.Verified = st.Integrity.Own + st.Integrity.Later
	st.Clean = st.State == Healthy && st.Seen.Count == 0 && !st.Truncated
	st.Text = words(st)
	return st
}

// refFlipRecords is for a reader that keeps only some of health (one scope's health records), those read says yes to by
// seq: an evidence packet. It gives the seqs of the other records that must be kept too, so that the rule of a core
// flip reads each kept record as it reads it among all of health: every flip in force at a kept record and, should one
// of those end before a later kept record, the collector's healthy record that ended it. A seq may be given more than
// once, or be one read already says yes to; the order is not defined.
func refFlipRecords(health []Record, read func(seq int64) bool) []int64 {
	var out []int64
	for _, l := range refBySource(health) {
		var h refFlipHold
		var ends []int64 // the records that ended a flip in out, since the last kept record
		taken := 0       // h.flips[:taken] are in out
		for _, r := range l {
			h.next(r)
			if len(h.flips) == 0 && taken > 0 {
				ends, taken = append(ends, r.seq), 0
			}
			if read(r.seq) {
				out = append(append(out, ends...), h.flips[taken:]...)
				ends, taken = nil, len(h.flips)
			}
		}
	}
	return out
}
