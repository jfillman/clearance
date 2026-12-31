package packet

import (
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
)

// What the packet says of an apply after the end of its change's clearance: that it is not cleared, or why it is claimed only.
const (
	appliedAfter  = "Applied after the clearance ended, with no new one"
	appliedBefore = "Applied before the clearance, which does not undo that"
	claimedStart  = "Reported after the clearance ended, with a start time before that; the start time is the provider's claim"
	claimedOrder  = "The window does not show whether the change was already running when a newer one superseded it"
)

// clearance is what the records say of a change since the clear that ended its wait.
type clearance struct {
	seq   int64
	ts    string
	token bool   // the clear names a token, so a deploy.revoke is the record of its end
	word  string // the state the end gave the change: exception, revoked or expired; "" while the clearance stands
	end   string // when
	// Only for a clear without a token, which can end with a deploy.expire alone: a version that runs keeps its clearance then.
	superseded bool
	applied    bool // applied while the clearance stood, or synced again since
	may        bool // an outcome that may be such an apply
	replaced   bool // another change was applied on the target since
	mayReplace bool // an outcome of another change that may be such an apply
}

// applies says of each apply whether its change's clearance stood. A row without a ClearSeq needs no more said.
type applies struct {
	b      *builder
	clears map[*Change]*clearance
	last   map[string]*Change // by target: the change applied there last
}

// cleared takes the clear that ended c's wait. The gate writes one only for a change that is new or was holding, so an apply that the
// window has before it came while the change still waited. That stays (c.early): no clearance undoes it.
func (s *applies) cleared(c *Change, r Record) {
	s.clears[c] = &clearance{seq: seqOf(r), ts: s.b.ts(r), token: str(r, "token") != ""}
	c.uncleared, c.claimed = nil, ""
}

// ended takes a deploy.revoke, a deploy.expire or a deploy.exception of c.
func (s *applies) ended(c *Change, r Record) {
	l := s.clears[c]
	if l == nil {
		return
	}
	switch str(r, "tool") {
	case "deploy.revoke":
		if l.word == "" || l.superseded {
			l.word = "revoked"
		}
		l.superseded, l.end = false, s.b.ts(r)
	case gate.KindException: // it ends a clearance that stands; one of a refused attempt, or of a superseded change, ends nothing
		if l.word == "" && str(obj(r, "exception"), "kind") != gate.KindAttemptedRefused {
			l.word, l.end = "exception", s.b.ts(r)
		}
	case "deploy.expire":
		if l.word == "" {
			l.word, l.end, l.superseded = "expired", s.b.ts(r), true
		}
	}
}

// outcome takes a deploy.outcome of c, whose row has it already, and returns the state of a change that was applied without a clearance.
func (s *applies) outcome(c *Change, r Record) string {
	l, o := s.clears[c], c.Outcome
	if o.Applied == nil {
		if l != nil && (l.word == "" || l.superseded) {
			l.may = true
		}
		s.runs(c, o, false)
		return ""
	}
	if !*o.Applied {
		return ""
	}
	s.runs(c, o, true)
	if l == nil {
		if c.early == nil && str(obj(r, "change"), "id") != "" { // a row without an id can be of more than one change
			c.early = ptr(o.Seq)
		}
		return ""
	}
	c.claimed = ""
	stands, order := l.word == "", false
	if l.superseded {
		stands = l.token || l.applied && !l.replaced
		order = !l.token && (s.unseen(c, l.seq, o.Seq) || !l.replaced && (!l.applied && l.may || l.applied && l.mayReplace))
	}
	switch {
	case order:
		c.claimed = claimedOrder
	case stands:
		l.applied, l.replaced, l.mayReplace = true, false, false
	case startedWithin(str(obj(r, "outcome"), "started_at"), l.ts, l.end):
		c.claimed, l.may = claimedStart, true
	default:
		c.uncleared = ptr(o.Seq)
	}
	if c.uncleared != nil {
		return l.word
	}
	return ""
}

// runs notes that c was applied on its target, in the place of the change applied there before. Objects of no registered change with the
// same tree are that change's own. An outcome that does not say whether it applied anything (sure is false) only may have done so.
func (s *applies) runs(c *Change, o *Outcome, sure bool) {
	kind := gate.KindManifestTree
	if c.Subject != nil && c.Subject.Kind != "" {
		kind = c.Subject.Kind
	}
	k := strings.Join([]string{c.Place, c.Env, c.App, kind}, "\x00")
	if prev := s.last[k]; prev != nil && prev != c {
		if c.Request == nil && c.Clear == nil && prev.Subject != nil && o.Digest != "" && bareSHA(o.Digest) == bareSHA(prev.Subject.SHA256) {
			return
		}
		if l := s.clears[prev]; l != nil {
			l.replaced, l.mayReplace = l.replaced || sure, true
		}
	}
	if sure {
		s.last[k] = c
	}
}

// unseen is whether a record between the clear and the outcome is dated outside the window, so that no section reads it, and may be an
// apply of c or of another change on its target. It runs only for a superseded change whose clear names no token, and reads back only
// the records between the two that are outside the window. As in a row, a report that is not about the change it names is about its own
// destination only, and one that does not count says nothing.
func (s *applies) unseen(c *Change, from, to int64) bool {
	for seq := from + 1; seq < to; seq++ {
		if s.b.c.isWindow(seq) {
			continue
		}
		r, err := s.b.c.record(seq)
		if err != nil {
			s.b.err = err
			return false
		}
		standing := evidence.StandingOf(r)
		if str(r, "tool") != "deploy.outcome" || standing == evidence.ReportNotCounted {
			continue
		}
		if a := boolp(obj(r, "outcome")["applied"]); a != nil && !*a {
			continue
		}
		if place, env := place(r); standing == evidence.ReportCounts && changeKey(r) == c.ID || place == c.Place && env == c.Env && str(r, "app") == c.App {
			return true
		}
	}
	return false
}

func bareSHA(s string) string { return strings.TrimPrefix(s, "sha256:") }

// startedWithin is whether started is after the clear and before the end. The records' times are whole seconds, and the same second as
// either is not within.
func startedWithin(started, clear, end string) bool {
	s, err1 := time.Parse(time.RFC3339, started)
	from, err2 := time.Parse(time.RFC3339, clear)
	to, err3 := time.Parse(time.RFC3339, end)
	return err1 == nil && err2 == nil && err3 == nil && s.Truncate(time.Second).After(from) && s.Before(to)
}
