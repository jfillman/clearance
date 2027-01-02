package gate

import (
	"context"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

// PlanTierForTest is the core's Terraform tier of a plan's description in a protected workspace (planTier), as
// classification gives it: SDK-13's property test compares the rule rows with it.
func PlanTierForTest(d *describe.Description, pol Policy) int {
	targeted, _ := d.Subject.Facts["targeted"].(bool)
	_, t := planTier(d, true, targeted, pol, nil)
	return t
}

// KindTierForTest is the tier the core gives a description of a kind tiered by its rules (kindTier: the rules, the
// policy's item overrides, then an empty change at tier 1).
func KindTierForTest(k *kinds.Compiled, d *describe.Description, pol Policy) (int, error) {
	_, _, t, err := kindTier(&kinds.Loaded{Compiled: k, Pack: &kinds.Pack{}}, d, pol, nil)
	return t, err
}

// PlanItemsForTest are the items of a plan's resource changes (planItems).
var PlanItemsForTest = planItems

// AnswerForTest is the registration's answer for a change as recorded (withToken).
func AnswerForTest(ctx context.Context, s *Service, c *Change) RegisteredChange {
	return s.withToken(ctx, c)
}

// SetExplainWait sets how long a large description waits for its turn, and returns the call that restores it.
func SetExplainWait(d time.Duration) (restore func()) {
	old := explainWait
	explainWait = d
	return func() { explainWait = old }
}

// ExplainTurnForTest is explainTurn.
var ExplainTurnForTest = explainTurn

// HoldExplain takes the turn of a large description, and returns the call that gives it back.
func (h *Handler) HoldExplain() (release func()) {
	_, explaining := h.explainTurns()
	explaining <- struct{}{}
	return func() { <-explaining }
}
