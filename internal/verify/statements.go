package verify

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe"
)

// statementsCheck rebuilds each observed scope's coverage statement from the carried records with the same function the
// packet and GET /v1/coverage use (observe.Build), and compares what the packet prints: the feed's state, whether the
// window was clean, how many observations were cleared and verified, seen and not cleared, how many seconds could not
// be seen (a collector that stopped is a blind window here, recomputed from the health records and the clock the
// packet was made at) and how many observations had their source verified. A packet whose scope says healthy and clean
// over a window the records show blind does not pass.
//
// The statements were made while the records were read (facts.health) unless the records or the header do not allow it;
// then the records are read again (scopeInputs).
func (c *ctx) statementsCheck() {
	chk := Check{Name: "packet.json: each scope's coverage statement recomputes from the records"}
	p := c.pk
	if p == nil {
		return // loadPacket reported it
	}
	if len(c.recs) == 0 {
		chk.Status, chk.Detail = NotChecked, "no records to rebuild the statements from"
		c.rep.add(chk)
		return
	}
	w, now, ok := p.window()
	if !ok {
		chk.Status, chk.Detail = Fail, "the header's from, to and generated_at are not RFC 3339 times: the statements cannot be rebuilt"
		c.rep.add(chk)
		return
	}
	build := func(scope string) observe.Statement { return c.facts.health.Statement(scope) }
	if c.facts.health == nil {
		in, err := c.scopeInputs()
		if err != nil {
			chk.Status, chk.Detail = Fail, fileRecords+" cannot be read: "+err.Error()
			c.rep.add(chk)
			return
		}
		build = func(scope string) observe.Statement {
			i := observe.Input{Scope: scope, Window: w}
			if have := in[scope]; have != nil {
				i = *have
				i.Window, i.Observations = w, slices.Clone(have.Observations) // Build sorts them
			}
			return observe.Build(i, now)
		}
	}
	var bad []string
	eq := func(scope, what string, stated, got any) {
		if stated != got {
			bad = append(bad, fmt.Sprintf("scope %s, %s: the packet says %v, the records give %v", scope, what, stated, got))
		}
	}
	checked := 0
	for _, s := range p.Coverage.Scopes {
		st := build(s.Scope)
		eq(s.Scope, "feed state", s.Statement.State, st.State)
		eq(s.Scope, "clean", s.Statement.Clean, st.Clean)
		eq(s.Scope, "collector reported", s.Collector, len(st.Health.Sources) > 0)
		eq(s.Scope, "cleared and verified", s.Statement.Cleared.Count, st.Cleared.Count)
		eq(s.Scope, "seen, not cleared", s.Statement.Seen.Count, st.Seen.Count)
		eq(s.Scope, "seconds that could not be seen", s.Statement.Blind.Seconds, st.Blind.Seconds)
		eq(s.Scope, "observations counted for source integrity", s.Statement.Integrity.Observations, st.Integrity.Observations)
		eq(s.Scope, "observations with a verified source", s.Statement.Integrity.Verified, st.Integrity.Verified)
		eq(s.Scope, "observations verified by a later record", s.Statement.Integrity.Later, st.Integrity.Later)
		checked++
	}
	bad = append(bad, c.scopesLeftOut()...)
	if got := c.windowVerified(build); p.Coverage.WindowVerified != got {
		bad = append(bad, fmt.Sprintf("window_verified: the packet says %v, the records give %v", p.Coverage.WindowVerified, got))
	}
	sort.Strings(bad)
	chk.Findings = bad
	switch {
	case len(bad) > 0:
		chk.Status, chk.Detail = Fail, fmt.Sprintf("%d statement figure(s) no longer recompute", len(bad))
	case checked == 0:
		chk.Status, chk.Detail = NotChecked, "the packet states no observation scope: there is no statement to rebuild"
	default:
		chk.Status, chk.Detail = Pass, fmt.Sprintf("%d scope statement(s) (state, clean, cleared, seen, could-not-see seconds, source integrity) rebuild from the carried records", checked)
	}
	c.rep.add(chk)
}

// scopesLeftOut compares three lists of scopes: those with a statement, the header's, and those of the carried records. The
// builder writes one statement for each scope of the header, in the header's order, and the header names every scope the
// records do unless the packet was asked for named scopes. Then the records can hold others, and the report says which.
func (c *ctx) scopesLeftOut() (bad []string) {
	p := c.pk
	listed, stated := map[string]int{}, map[string]int{} // a scope asked for twice is in both lists twice
	for _, s := range p.Header.Scopes {
		listed[s]++
	}
	for _, s := range p.Coverage.Scopes {
		stated[s.Scope]++
	}
	for s, n := range stated {
		if listed[s] < n {
			bad = append(bad, fmt.Sprintf("scope %s: the packet has %d statement(s) for it and the header lists it %d time(s)", s, n, listed[s]))
		}
	}
	for s, n := range listed {
		if stated[s] < n {
			bad = append(bad, fmt.Sprintf("scope %s: the header lists it %d time(s) and the packet has %d statement(s) for it: one was taken out", s, n, stated[s]))
		}
	}
	var others []string
	for s := range c.facts.seenScopes {
		switch {
		case listed[s] > 0:
		case p.Header.Named:
			others = append(others, s)
		default:
			bad = append(bad, fmt.Sprintf("scope %s: the carried records observe it, and neither the header nor a statement names it", s))
		}
	}
	if p.Header.Named {
		note := "This packet was asked for named scopes: it speaks for those alone."
		if sort.Strings(others); len(others) > 0 {
			note += " Its records also observe " + strings.Join(others, ", ") + ", and it says nothing about what was or was not seen there."
		}
		c.rep.note("%s", note)
	}
	return bad
}

// windowVerified is the packet's one-word answer for its coverage: at least one scope, and each with a collector and a
// healthy feed for the whole window.
func (c *ctx) windowVerified(build func(string) observe.Statement) bool {
	for s := range c.pk.statedScopes() {
		st := build(s)
		if len(st.Health.Sources) == 0 || st.State != observe.Healthy || st.Truncated {
			return false
		}
	}
	return len(c.pk.Coverage.Scopes) > 0
}

// window is the header's window and the clock the packet was made at. ok is false when one is not an RFC 3339 time.
func (p *packetDoc) window() (w observe.Window, now time.Time, ok bool) {
	from, e1 := time.Parse(time.RFC3339, p.Header.From)
	to, e2 := time.Parse(time.RFC3339, p.Header.To)
	now, e3 := time.Parse(time.RFC3339, p.Header.Generated)
	return observe.Window{From: from.UTC(), To: to.UTC()}, now.UTC(), e1 == nil && e2 == nil && e3 == nil
}

// scopeInputs reads the records again and holds what observe.Build reads of those the stated scopes' statements are
// made of. It is for a packet no accumulator can take, because its records are not in seq order (which has failed the
// records check) or its header writes the window's times in another form than records do (which are compared as text).
// So such a packet takes memory for its observation records.
func (c *ctx) scopeInputs() (map[string]*observe.Input, error) {
	from, to := c.pk.Header.From, c.pk.Header.To
	scopes := c.pk.statedScopes()
	out := map[string]*observe.Input{}
	if len(scopes) == 0 {
		return out, nil
	}
	at, same := 0, true // the records are the ones recordsCheck read
	err := c.eachLine(fileRecords, func(n int, ln []byte) {
		r, _ := parseRecordLine(n, ln)
		if r.line == 0 {
			return
		}
		same = same && at < len(c.recs) && c.recs[at].hex() == r.computed
		at++
		scope := str(r.m, "scope")
		if !scopes[scope] {
			return
		}
		in := out[scope]
		if in == nil {
			in = &observe.Input{Scope: scope}
			out[scope] = in
		}
		ts := str(r.m, "ts")
		var into *[]observe.Record
		switch str(r.m, "tool") {
		case evidence.KindObservation:
			if ts >= from && ts < to {
				into = &in.Observations
			}
		case evidence.KindAssessment:
			into = &in.Assessments
		case evidence.KindResolution:
			into = &in.Resolutions
		case evidence.KindVerification:
			into = &in.Verifications
		case evidence.KindHealth:
			if ts < to {
				into = &in.Health
			}
		case evidence.KindAuditGap:
			if ts >= from && ts < to {
				into = &in.Gaps
			}
		}
		if into != nil {
			*into = append(*into, observe.Project(r.m))
		}
	})
	if err == nil && (!same || at != len(c.recs)) {
		err = errors.New("the file changed while it was verified")
	}
	return out, err
}

// statedScopes are the scopes the packet has a coverage statement for.
func (p *packetDoc) statedScopes() map[string]bool {
	out := map[string]bool{}
	for _, s := range p.Coverage.Scopes {
		out[s.Scope] = true
	}
	return out
}
