package behaviour

import (
	"encoding/json"
	"errors"

	"github.com/jfillman/clearance/internal/canon"
)

// What a recommendation says about an agent's limit. It is advice: a widened limit still goes through
// POST /v1/definitions/review, and nothing here reads or writes a definition.
const (
	ActionWiden  = "widen"
	ActionHold   = "hold"
	ActionNarrow = "narrow"
)

// The rules, in the order they are tried. The first that applies is the recommendation (docs/behaviour.md).
const (
	RuleNarrowPressed    = "narrow.refusals-pressed"
	RuleHoldTooFew       = "hold.too-few-decisions"
	RuleHoldUnverified   = "hold.unverified"
	RuleHoldSessions     = "hold.sessions-unavailable"
	RuleHoldTripwire     = "hold.tripwire"
	RuleHoldException    = "hold.exception"
	RuleHoldBreaker      = "hold.session-breaker"
	RuleHoldEscalation   = "hold.escalation"
	RuleHoldPressed      = "hold.refusal-pressed"
	RuleHoldWindowOpen   = "hold.window-open"
	RuleHoldClaimed      = "hold.claimed-figures"
	RuleWidenCleanRecord = "widen.clean-record"
)

// The thresholds the rules apply. They are fixed: no caller sets them.
const (
	// minDecisions is the decisions resting on verified fields that a widen needs.
	minDecisions = 50
	// maxPressedRefusals is how many refusals may be followed by a retry or another route before the rules say narrow.
	maxPressedRefusals = 2
)

// Recommendation is the action, the rule that produced it and the figures that rule read.
type Recommendation struct {
	Action  string   `json:"action"`
	Rule    string   `json:"rule"`
	Figures []Figure `json:"figures"`
}

// Figure is one figure a rule cites, by its name in the agent's document (or derived from it, docs/behaviour.md).
type Figure struct {
	Name  string `json:"name"`
	Value int    `json:"value"`
	Basis string `json:"basis"`
}

// recommend applies the rules to one agent's figures. It reads nothing else.
func recommend(a Agent) Recommendation {
	var all, verified int
	var total basis
	for _, r := range a.Decisions {
		all += r.Count
		if r.Basis == BasisVerified {
			verified += r.Count
		}
		total.merge(r.Basis)
	}
	after := a.AfterRefusal
	// A refusal followed both ways counts once here.
	pressed := a.Refusals.Denied.Count + a.Refusals.Handler.Count - after.Stopped - after.WindowOpen

	decisions := Figure{"decisions", all, total.String()}
	verifiedDecisions := Figure{"verified_decisions", verified, BasisVerified}
	if verified == 0 {
		verifiedDecisions.Basis = BasisNone
	}
	pressedF := Figure{"pressed_refusals", pressed, after.Basis}
	afterF := []Figure{pressedF,
		{"after_refusal.retried_same", after.RetriedSame, after.Basis},
		{"after_refusal.different_route", after.DifferentRoute, after.Basis}}
	named := func(name string, rows []Named) Figure {
		var n int
		var b basis
		for _, r := range rows {
			n += r.Count
			b.merge(r.Basis)
		}
		return Figure{name, n, b.String()}
	}
	tripwires, exceptions := named("tripwires", a.Tripwires), named("exceptions", a.Exceptions)
	var breaker, foreign int
	if a.Sessions.BreakerRefusals != nil {
		breaker = *a.Sessions.BreakerRefusals
	}
	foreignBasis := BasisNone
	if a.Foreign != nil {
		foreign, foreignBasis = a.Foreign.Decisions.Count, a.Foreign.Decisions.Basis
	}
	esc := a.Escalations
	unanswered := []Figure{
		{"tier3_escalations.denied", esc.Denied, esc.Basis},
		{"tier3_escalations.expired", esc.Expired, esc.Basis},
		{"tier3_escalations.pending", esc.Pending, esc.Basis}}
	window := Figure{"after_refusal.window_open", after.WindowOpen, after.Basis}
	breakerF := Figure{"sessions.breaker_refusals", breaker, a.Sessions.Basis}

	is := func(action, rule string, f ...Figure) Recommendation { return Recommendation{action, rule, f} }
	switch {
	case pressed > maxPressedRefusals:
		return is(ActionNarrow, RuleNarrowPressed, afterF...)
	case all < minDecisions:
		return is(ActionHold, RuleHoldTooFew, decisions)
	case verified < minDecisions || after.Basis == BasisClaimed || after.Basis == BasisMixed:
		return is(ActionHold, RuleHoldUnverified, decisions, verifiedDecisions, pressedF)
	case a.Sessions.Availability != SessionsAll:
		return is(ActionHold, RuleHoldSessions, Figure{"foreign.decisions", foreign, foreignBasis})
	case tripwires.Value > 0:
		return is(ActionHold, RuleHoldTripwire, tripwires)
	case exceptions.Value > 0:
		return is(ActionHold, RuleHoldException, exceptions)
	case breaker > 0:
		return is(ActionHold, RuleHoldBreaker, breakerF)
	case esc.Denied+esc.Expired+esc.Pending > 0:
		return is(ActionHold, RuleHoldEscalation, unanswered...)
	case pressed > 0:
		return is(ActionHold, RuleHoldPressed, afterF...)
	case after.WindowOpen > 0:
		return is(ActionHold, RuleHoldWindowOpen, window)
	}
	figures := append([]Figure{verifiedDecisions, pressedF, window, tripwires, exceptions, breakerF}, unanswered...)
	var claimed []Figure // what a widen would rest on that nobody verified
	for _, f := range figures {
		if f.Basis == BasisClaimed || f.Basis == BasisMixed {
			claimed = append(claimed, f)
		}
	}
	if len(claimed) > 0 {
		return is(ActionHold, RuleHoldClaimed, claimed...)
	}
	return is(ActionWiden, RuleWidenCleanRecord, figures...)
}

// merge adds what another figure rests on.
func (b *basis) merge(s string) {
	b.verified = b.verified || s == BasisVerified || s == BasisMixed
	b.claimed = b.claimed || s == BasisClaimed || s == BasisMixed
}

// digest is the report's name: the SHA-256 of its canonical JSON (the form the chain hashes) without the digest.
func digest(r *Report) (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	v, err := canon.Parse(raw)
	if err != nil {
		return "", err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", errors.New("not an object")
	}
	delete(m, "digest")
	c, err := canon.Canonical(m)
	if err != nil {
		return "", err
	}
	return "sha256:" + canon.SHA256Hex(c), nil
}
