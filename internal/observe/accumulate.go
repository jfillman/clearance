package observe

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
)

// Accumulator makes the coverage statements of a window from one pass over a chain, for a reader that does not hold the
// records: it takes each record once, in seq order, and keeps none of them. It learns the scopes from the records, so
// the reader need not know them before the pass. Statement gives what Build gives for the same records.
//
// What it holds:
//   - per record: nothing. A record of another kind, an observation or a gap outside the window, a health record at or
//     after the window's end, and an assessment, resolution or verification about a record that was not a counted
//     observation of its scope leave no trace.
//   - per observation in the window: its line in the statement (about 100 bytes and its strings) and a few fields of the
//     newest assessment, the newest resolution and the earliest verification about it, however many there are.
//   - per scope and source: the newest health record's fields, the state of a core flip in force, and the stretches of
//     the window that were not healthy, adjoining ones merged. Health from before the window adds nothing to this.
//   - per audit gap in the window: its line in the statement.
//   - one copy of each distinct name it keeps (scopes, sources, APIs, coverage states, resolvers).
//
// So it still grows with the window's observations, its audit gaps and its unhealthy stretches. The last two are printed
// whole. The observations are not: a part lists its first MaxItems. But an assessment written at the very end can move
// any observation from one part to the other, so which are listed is known only then, and each one's line is kept. An
// assessment, resolution or verification about a seq that has not come yet is kept too; the core never writes one.
//
// Seq order is needed, time order is not. The rule of a core flip and the timeline read health in seq order, whatever the
// records' times say, and a record already folded in cannot be put after one that comes later. Add therefore refuses a
// record that is out of seq order; records in another order need Build, which holds and sorts them. An Accumulator is
// not safe for concurrent use.
type Accumulator struct {
	w        Window
	now      time.Time
	from, to string // the window as records write their times
	last     int64  // the newest seq taken
	scopes   map[string]*scopeFold
	names    interned
}

// NewAccumulator starts the statements over w at now. The records' times are held against w as given, and the statements
// end at now when w does not, as Build's do.
func NewAccumulator(w Window, now time.Time) *Accumulator {
	return &Accumulator{w: w, now: now, from: iso(w.From), to: iso(w.To), last: -1, scopes: map[string]*scopeFold{}, names: interned{}}
}

// Add takes the next record of the chain, of any kind and scope: a reader may give it every record, or leave out those
// of scopes it does not want. It selects by kind and time as the packet does (observations and gaps in the window,
// health before its end, assessments, resolutions and verifications of any time) and keeps no reference to r. A record
// with no seq, or one not above the last, is an error and is not taken.
func (a *Accumulator) Add(r Record) error {
	seq := seqOf(r)
	if seq < 0 {
		return fmt.Errorf("observe: a record with no seq")
	}
	if seq <= a.last {
		return fmt.Errorf("observe: record %d does not come after record %d", seq, a.last)
	}
	a.last = seq
	ts := s(r, "ts")
	ended := ts >= a.to
	inWindow := ts >= a.from && !ended
	switch s(r, "tool") {
	case evidence.KindObservation:
		if inWindow {
			a.scope(r).observation(r)
		}
	case evidence.KindAssessment:
		if f := a.scope(r); f.mayCount(r, seq) {
			f.assessment(r)
		}
	case evidence.KindResolution:
		if f := a.scope(r); f.mayCount(r, seq) {
			f.resolution(r)
		}
	case evidence.KindVerification:
		if f := a.scope(r); f.mayCount(r, seq) {
			f.verification(r)
		}
	case evidence.KindHealth:
		if !ended {
			if src, x, ok := healthOf(r); ok {
				a.scope(r).health(src, x)
			}
		}
	case evidence.KindAuditGap:
		if inWindow {
			a.scope(r).gap(r)
		}
	}
	return nil
}

// Statement is the statement of scope over the records taken so far. A scope no record named gets the statement of one
// with no feed: blind. It changes nothing: more records may follow, and it may be asked again.
func (a *Accumulator) Statement(scope string) Statement {
	f := a.scopes[scope]
	if f == nil {
		f = newScopeFold(scope, a.w, a.now, a.names)
	}
	return f.statement(false)
}

func (a *Accumulator) scope(r Record) *scopeFold {
	name := s(r, "scope")
	f := a.scopes[name]
	if f == nil {
		name = a.names.of(name)
		f = newScopeFold(name, a.w, a.now, a.names)
		a.scopes[name] = f
	}
	return f
}

// interned holds one copy of each string that many records repeat (a source, an API, a coverage state).
type interned map[string]string

func (m interned) of(v string) string {
	if v == "" {
		return ""
	}
	if have, ok := m[v]; ok {
		return have
	}
	v = strings.Clone(v)
	m[v] = v
	return v
}

// scopeFold is one scope's statement in the making: what Build and Accumulator share. Observations and each source's
// health records come in seq order; the rest in any.
type scopeFold struct {
	scope string
	w     Window // To is never after now
	names interned

	seen     []seenObs            // the observations, in seq order
	assessed map[int64]assessment // about.seq -> its newest assessment
	resolved map[int64]resolution // about.seq -> its newest resolution
	verified map[int64]int64      // about.seq -> its earliest verification's seq
	feeds    map[string]*feedFold // by source
	gaps     []Gap                // as they came
}

// seenObs is what the statement needs of one observation.
type seenObs struct {
	seq                       int64
	ts, source, api, resource string
	tier                      int64
	hasTier, monitoring, own  bool // own: verified by its own integrity record
	succeeded, complete       tri
}

type assessment struct {
	seq      int64
	coverage string
	tier     int64
	hasTier  bool
}

type resolution struct {
	seq                  int64
	ts, state, cause, by string
}

// tri is a boolean that may be absent (the zero value).
type tri int8

func triOf(v any) tri {
	b, ok := v.(bool)
	switch {
	case !ok:
		return 0
	case b:
		return 1
	}
	return -1
}

func (t tri) ptr() *bool {
	if t == 0 {
		return nil
	}
	b := t > 0
	return &b
}

func newScopeFold(scope string, w Window, now time.Time, names interned) *scopeFold {
	if w.To.After(now) { // a window cannot speak for the future
		w.To = now
	}
	return &scopeFold{scope: scope, w: w, names: names, assessed: map[int64]assessment{}, resolved: map[int64]resolution{},
		verified: map[int64]int64{}, feeds: map[string]*feedFold{}}
}

// mayCount says whether r, record seq of a chain read in order, is about an observation taken or one that may still come.
func (f *scopeFold) mayCount(r Record, seq int64) bool {
	about, ok := About(r)
	if !ok {
		return false
	}
	if about > seq {
		return true
	}
	_, have := slices.BinarySearchFunc(f.seen, about, func(o seenObs, seq int64) int {
		switch {
		case o.seq < seq:
			return -1
		case o.seq > seq:
			return 1
		}
		return 0
	})
	return have
}

func (f *scopeFold) observation(o Record) {
	x := seenObs{seq: seqOf(o), ts: strings.Clone(s(o, "ts")), source: f.names.of(s(sub(o, "source"), "name"))}
	ac, rs := sub(o, "action"), sub(o, "resource")
	x.api = f.names.of(s(ac, "api"))
	x.succeeded = triOf(ac["succeeded"])
	if rs != nil {
		kind := s(rs, "kind")
		if n := s(rs, "name"); n != "" {
			x.resource = kind + "/" + n
		} else if id := s(rs, "id"); id != "" {
			x.resource = kind + "/" + id
		} else {
			x.resource = f.names.of(kind)
		}
	}
	x.tier, x.hasTier = intOf(o["tier"])
	x.monitoring = x.hasTier && x.tier == 3 && isMonitoring(o)
	x.complete = triOf(o["completeness_supported"])
	x.own = sub(o, "integrity")["sourceVerified"] == true
	f.seen = append(f.seen, x)
}

func (f *scopeFold) assessment(r Record) {
	about, ok := About(r)
	if !ok {
		return
	}
	x := assessment{seq: seqOf(r), coverage: f.names.of(s(r, "coverage"))}
	x.tier, x.hasTier = intOf(r["tier"])
	if p, have := f.assessed[about]; !have || p.seq < x.seq {
		f.assessed[about] = x
	}
}

func (f *scopeFold) resolution(r Record) {
	about, ok := About(r)
	if !ok {
		return
	}
	rr := sub(r, "resolution")
	by := s(rr, "by")
	if by == "" {
		by = s(sub(r, "provider"), "name")
	}
	seq := seqOf(r)
	if p, have := f.resolved[about]; !have || p.seq < seq {
		f.resolved[about] = resolution{seq: seq, ts: strings.Clone(s(r, "ts")), state: f.names.of(s(rr, "state")),
			cause: f.names.of(s(rr, "cause")), by: f.names.of(by)}
	}
}

func (f *scopeFold) verification(r Record) {
	about, ok := About(r)
	if !ok {
		return
	}
	seq := seqOf(r)
	if p, have := f.verified[about]; !have || seq < p {
		f.verified[about] = seq
	}
}

func (f *scopeFold) health(source string, x hrec) {
	fd := f.feeds[source]
	if fd == nil {
		source = f.names.of(source)
		fd = &feedFold{line: timeline{source: source, w: f.w, unhealthyOnly: true}}
		f.feeds[source] = fd
	}
	fd.add(x)
}

func (f *scopeFold) gap(r Record) {
	gp := sub(r, "gap")
	f.gaps = append(f.gaps, Gap{Seq: seqOf(r), TS: strings.Clone(s(r, "ts")), Source: f.names.of(s(sub(r, "source"), "name")),
		State: f.names.of(s(gp, "state")), Reason: strings.Clone(s(gp, "reason"))})
}

// feedFold is one source's health so far: its timeline up to the newest record, which holds until the next one.
type feedFold struct {
	hold flipHold
	line timeline
	last *hrec // the newest record, with the state it is read as
}

func (d *feedFold) add(x hrec) {
	x.state = d.hold.next(x)
	d.hold.flips = d.hold.flips[:0] // only FlipRecords reads the seqs, and a flip can stay in force for ever
	if d.last == nil {
		d.line.add(Blind, "never-seen", d.line.w.From, x.ts, nil)
	} else {
		d.line.hold(*d.last, x.ts)
	}
	d.last = &x
}

// segments are the feed's stretches to the window's end, those that were healthy left out but for the last of all. None
// means the window has no length. The fold is not changed.
func (d *feedFold) segments() []Segment {
	t := d.line
	t.out = slices.Clone(t.out)
	t.hold(*d.last, t.w.To)
	return t.out
}

// timeline puts one source's stretches together, in the order its records give them.
type timeline struct {
	source string
	w      Window
	// unhealthyOnly drops a healthy stretch as soon as another follows it: the last one stays, to be merged with the next.
	unhealthyOnly bool
	out           []Segment
}

// add appends the part of [from, to) inside the window, merged with the last stretch when it carries straight on.
func (t *timeline) add(state, reason string, from, to time.Time, seq *int64) {
	if from.Before(t.w.From) {
		from = t.w.From
	}
	if to.After(t.w.To) {
		to = t.w.To
	}
	if !to.After(from) {
		return
	}
	secs := int64(to.Sub(from).Seconds())
	n := len(t.out)
	if n > 0 && t.out[n-1].State == state && t.out[n-1].Reason == reason && t.out[n-1].To == iso(from) {
		t.out[n-1].To, t.out[n-1].Seconds = iso(to), t.out[n-1].Seconds+secs
		return
	}
	if t.unhealthyOnly && n > 0 && t.out[n-1].State == Healthy {
		t.out = t.out[:n-1]
	}
	t.out = append(t.out, Segment{Source: t.source, State: state, Reason: reason, From: iso(from), To: iso(to), Seconds: secs, Seq: seq})
}

// hold adds what r says of the time until end, when the next record came: its state, and blind once it is stale.
func (t *timeline) hold(r hrec, end time.Time) {
	stale := r.ts.Add(2 * r.interval)
	if stale.After(end) {
		stale = end
	}
	seq := r.seq
	t.add(r.state, "reported", r.ts, stale, &seq)
	t.add(Blind, "stale", stale, end, &seq)
}

// item is o's line in the statement.
func (f *scopeFold) item(o seenObs, coverage string) Item {
	it := Item{Seq: o.seq, TS: o.ts, Source: o.source, API: o.api, Resource: o.resource, Succeeded: o.succeeded.ptr(),
		Coverage: coverage, Monitoring: o.monitoring, CompletenessSupported: o.complete.ptr()}
	if o.hasTier {
		it.Tier = &o.tier
	}
	if a, ok := f.assessed[o.seq]; ok {
		it.Assessment = &a.seq
		if a.hasTier && !o.monitoring {
			it.Tier = &a.tier
		}
	}
	if r, ok := f.resolved[o.seq]; ok {
		it.Resolution, it.ResolutionSeq, it.ResolvedAt = &r.state, &r.seq, &r.ts
		if r.cause != "" {
			it.Cause = &r.cause
		}
		if r.by != "" {
			it.ResolvedBy = &r.by
		}
	}
	if o.own {
		it.SourceVerified, it.VerifiedBy = true, "self"
	} else if v, ok := f.verified[o.seq]; ok {
		it.SourceVerified, it.VerifiedBy, it.VerifiedSeq = true, "later", &v
	}
	return it
}

// statement reads the fold; it does not change it.
func (f *scopeFold) statement(truncated bool) Statement {
	w := f.w
	st := Statement{Scope: f.scope, From: iso(w.From), To: iso(w.To), Truncated: truncated}
	empty := func() Part { return Part{ByCoverage: map[string]int{}, Items: []Item{}} }
	st.Cleared, st.Seen = empty(), empty()
	sources := map[string]bool{}
	for _, o := range f.seen {
		sources[o.source] = true
		coverage := "unassessed"
		if a, ok := f.assessed[o.seq]; ok {
			coverage = a.coverage
		}
		st.Integrity.Observations++
		if o.own {
			st.Integrity.Own++
		} else if _, later := f.verified[o.seq]; later {
			st.Integrity.Later++
		} else {
			st.Integrity.Unverified++
		}
		part := &st.Seen
		if coverage == evidence.CoverageAuthorizedAndVerified && !o.monitoring {
			part = &st.Cleared
		}
		part.Count++
		part.ByCoverage[coverage]++
		if len(part.Items) < MaxItems {
			part.Items = append(part.Items, f.item(o, coverage))
		} else {
			part.Truncated = true
		}
	}

	for src := range f.feeds {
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
		fd := f.feeds[src]
		var segs []Segment
		if fd != nil {
			segs = fd.segments()
		} else {
			segs = Timeline(src, nil, w, w.To)
		}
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
		if fd != nil {
			last := *fd.last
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
	st.Blind.Gaps = append(st.Blind.Gaps, f.gaps...)
	st.Integrity.Verified = st.Integrity.Own + st.Integrity.Later
	st.Clean = st.State == Healthy && st.Seen.Count == 0 && !st.Truncated
	st.Text = words(st)
	return st
}
