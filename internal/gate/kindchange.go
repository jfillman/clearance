package gate

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

// SDK-2: a change of a kind loaded from a signed pack. The request carries its description; the core binds it to the
// kind (Bind: an item the kind does not list is DG-UNBOUND), runs the kind's item rules (one that errors sets its
// item to tier 3), takes the maximum, runs the change rules (one that errors sets the change to tier 3), applies raise
// and floor (kinds.Compiled.Evaluate), then the repository's tiers.N.items overrides, which only raise, then the core
// invariants (an unknown proposer, an agent's change, the checks a tier-1 change needs). The built-in kinds keep
// their Go tiering.

// KindSource is the kinds in force (internal/kinds/packs.Loader).
type KindSource interface {
	Kind(name string) (*kinds.Loaded, bool)
}

// RuleNoItems is the reason of a described change with no items and no rule that tiers it: tier 1, so it clears
// only with its checks, as a plan that changes nothing does.
const RuleNoItems = "no-items"

// RuleDefaultTier is the reason of an item no item rule fired on: the kind's defaultTier.
const RuleDefaultTier = "default-tier"

// RuleItemOverride is the rule of a reason a clearance.yaml tiers.N.items entry set.
const RuleItemOverride = "clearance.yaml:items"

// loadedKind is the loaded kind of a described change: DG-UNBOUND when no pack in force has it.
func (s *Service) loadedKind(name string) (*kinds.Loaded, error) {
	if s.Kinds != nil {
		if k, ok := s.Kinds.Kind(name); ok {
			return k, nil
		}
	}
	return nil, gerr("DG-UNBOUND", fmt.Sprintf("%s is not a kind this core loads", name),
		"A kind is loaded from a signed pack the deployment configures (CLEARANCE_KIND_PACKS, docs/change-description.md).", 400)
}

// kindRefusal is a description the kind refuses (DG-UNBOUND, DG-CONSISTENCY) as a 400.
func kindRefusal(err error) error {
	var ke *kinds.Error
	if errors.As(err, &ke) {
		return gerr(ke.Code, ke.Msg, "", 400)
	}
	return err
}

// kindTier tiers a description by its loaded kind and the policy's item overrides: the reasons that set the tier,
// the rules that fired (with their classes), and the tier. It reads no checks and no proposer: Classify adds those,
// Explain does not.
func kindTier(k *kinds.Loaded, d *describe.Description, pol Policy, reasons []Reason) ([]Reason, []kinds.Firing, int, error) {
	ev, err := k.Evaluate(d)
	if err != nil {
		return nil, nil, 0, kindRefusal(err)
	}
	var firing []kinds.Firing
	reason := func(f kinds.Firing) Reason {
		r := Reason{f.Subject, f.Rule, f.Tier}
		if f.Error != "" {
			r.Rule = f.Rule + ": the rule could not be evaluated, so it raises to tier 3: " + f.Error
		}
		return r
	}
	for i, it := range ev.Items {
		subject := it.Type + " " + it.ID
		if len(it.Firing) == 0 {
			reasons = append(reasons, Reason{subject, RuleDefaultTier, it.Tier})
		}
		for _, f := range it.Firing {
			reasons = append(reasons, reason(f))
			firing = append(firing, f)
		}
		for _, o := range pol.ItemOverrides {
			if o.Matches(k.Name, it.Type, d.Items[i].Fields) {
				reasons = append(reasons, Reason{subject, fmt.Sprintf("%s:tiers.%d", RuleItemOverride, o.Tier), o.Tier})
			}
		}
	}
	for _, f := range ev.Change {
		reasons = append(reasons, reason(f))
		firing = append(firing, f)
	}
	tier := max(ev.Tier, maxTier(reasons))
	if len(d.Items) == 0 && tier == 0 {
		reasons = append(reasons, Reason{"the change", RuleNoItems, 1})
		tier = 1
	}
	return reasons, firing, tier, nil
}

// classifyKind is Classify for a described change of a loaded kind: kindTier, then the core invariants.
func classifyKind(req ChangeRequest, pol Policy, reasons []Reason) (Classification, error) {
	if req.loaded == nil {
		return Classification{}, gerr("DG-UNBOUND", fmt.Sprintf("%s is not a kind this core loads", req.Kind()), "", 400)
	}
	reasons, _, tier, err := kindTier(req.loaded, req.Description, pol, reasons)
	if err != nil {
		return Classification{}, err
	}
	if req.ProposerKind == "unknown" {
		return unknownProposer(req, pol, tier, reasons, "the PR looks like an agent's but Clearance has no record of opening it"), nil
	}
	if req.ProposerKind == "agent" && tier == 0 {
		reasons = append(reasons, Reason{"the PR", "provenance:agent", 1})
		tier = 1
	}
	if tier == 1 {
		var missing []string
		for _, c := range checksPlanOK {
			if !checkOK(req.Checks, c.name) {
				missing = append(missing, c.name)
			}
		}
		if len(missing) > 0 {
			reasons = append(reasons, Reason{"the checks", "checks:" + strings.Join(missing, ","), 2})
			tier = 2
		}
	}
	if tier <= 1 {
		return Classification{tier, reasons, "clear", nil, fmt.Sprintf("tier %d: cleared by policy", tier), nil, pol}, nil
	}
	return holdFor(req, pol, tier, reasons), nil
}

// kindFiring is the rules that fired on a described change, as the change keeps them: recomputed from the request
// (Classify's reasons carry the rule and tier, the firing adds the classes).
func kindFiring(req ChangeRequest, pol Policy) []kinds.Firing {
	if req.loaded == nil || req.Description == nil {
		return nil
	}
	_, firing, _, err := kindTier(req.loaded, req.Description, pol, nil)
	if err != nil {
		return nil
	}
	return firing
}

// kindClasses are the operational classes the fired rules name, sorted, each once.
func firedClasses(fs []kinds.Firing) []string {
	var out []string
	for _, f := range fs {
		for _, c := range f.Class {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	slices.Sort(out)
	return out
}

// kindRef is the record's kind (D-5): a loaded kind's name, version and pack digest; a built-in kind's name with
// empty pack fields; none for a definition release (not a subject kind on the description).
func kindRef(req ChangeRequest) *kinds.Ref {
	switch {
	case req.loaded != nil:
		r := req.loaded.Ref()
		return &r
	case req.Kind() == KindManifestTree || req.Kind() == KindTerraformPlan:
		return &kinds.Ref{Name: req.Kind()}
	}
	return nil
}
