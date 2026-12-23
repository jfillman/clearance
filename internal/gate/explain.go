package gate

import (
	"context"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

// Explanation is what POST /v1/clearance-policy/explain answers: the tier the core's rules give a change description
// and every rule that set a tier, with the subject each fired on. It decides nothing and registers nothing.
type Explanation struct {
	Kind    string   `json:"kind"`
	Version int      `json:"version"`
	Tier    int      `json:"tier"`
	Reasons []Reason `json:"reasons"`
	// Scope says what the tier covers: the rules over the description, not the checks, provenance or repository
	// policy a registration adds.
	Scope string `json:"scope"`
	// Firing are the rules of a kind loaded from a pack that fired, with the classes they name (SDK-2); absent for a
	// built-in kind.
	Firing []kinds.Firing `json:"firing,omitempty"`
	// Pack names the pack a loaded kind came from (D-5): the kind's name, version and the pack's digest.
	Pack *kinds.Ref `json:"pack,omitempty"`
}

// ExplainScope is Explanation.Scope.
const ExplainScope = "the baseline tier rules over the description's items and facts; not a repository's clearance.yaml, " +
	"the changed paths, the proposer or the checks, which only a registration has"

// Explain tiers a change description under the baseline policy and says every rule that set a tier. It knows the
// built-in kinds (manifest-tree, terraform-plan) and the kinds loaded from packs (SDK-2); any other kind is
// DG-UNBOUND, and a description the kind cannot bind is DG-UNBOUND too, never given a tier. An environment the core
// does not protect for the kind is tier 0, reason unprotected, as a registration would give it: protection is
// ProtectsTarget, the same decision registration makes (the list, for every kind or this one; the pairs the
// cluster's agent reported; and an unreadable store counted as protected).
func (s *Service) Explain(ctx context.Context, d *describe.Description) (*Explanation, error) {
	if _, ok := kinds.BuiltinNames[d.Subject.Kind]; !ok {
		k, err := s.loadedKind(d.Subject.Kind)
		if err != nil {
			return nil, err
		}
		out := &Explanation{Kind: d.Subject.Kind, Version: d.Subject.Version, Reasons: []Reason{}, Scope: ExplainScope}
		if err := k.Bind(d); err != nil {
			return nil, gerr("DG-UNBOUND", err.Error(), "", 400)
		}
		// The consistency rules too, before protection is asked: registration refuses a description that fails one
		// (DG-CONSISTENCY) wherever it goes, so explain does not answer tier 0 for it.
		if _, err := k.Evaluate(d); err != nil {
			return nil, kindRefusal(err)
		}
		if !s.ProtectsTarget(ctx, d.Subject.Kind, d.Target.Scope, d.Target.App, d.Target.Environment) {
			out.Reasons = append(out.Reasons, Reason{d.Target.Scope + "/" + d.Target.Environment, "unprotected", 0})
			return out, nil
		}
		reasons, firing, tier, err := kindTier(k, d, s.Policy, nil)
		if err != nil {
			return nil, err
		}
		out.Tier, out.Reasons, out.Firing = tier, reasons, firing
		ref := k.Ref()
		out.Pack = &ref
		return out, nil
	}
	k, err := kinds.Builtin(d.Subject.Kind)
	if err != nil {
		return nil, err
	}
	if err := k.Bind(d); err != nil {
		return nil, gerr("DG-UNBOUND", err.Error(), "", 400)
	}
	out := &Explanation{Kind: d.Subject.Kind, Version: d.Subject.Version, Reasons: []Reason{}, Scope: ExplainScope}
	if !s.ProtectsTarget(ctx, d.Subject.Kind, d.Target.Scope, d.Target.App, d.Target.Environment) {
		out.Reasons = append(out.Reasons, Reason{d.Target.Scope + "/" + d.Target.Environment, "unprotected", 0})
		return out, nil
	}
	pol := s.Policy
	reasons := out.Reasons
	switch d.Subject.Kind {
	case kinds.ManifestTree:
		for _, it := range d.Items {
			obj := ItemObject(it)
			reasons = append(reasons, objectTier(obj, pol))
			reasons = append(reasons, modelReasons(obj)...)
		}
		out.Tier = maxTier(reasons)
		if len(reasons) == 0 {
			reasons = append(reasons, Reason{"the change", "no-items", 0})
		}
	case kinds.TerraformPlan:
		var ws Workspace
		if m, ok := d.Subject.Facts["workspace"].(map[string]any); ok {
			ws.Backend, _ = m["backend"].(string)
			ws.Key, _ = m["key"].(string)
			ws.Name, _ = m["name"].(string)
		}
		protected := pol.WorkspaceProtected(ws, true)
		targeted, _ := d.Subject.Facts["targeted"].(bool)
		var tier int
		reasons, tier = planTier(d, protected, targeted, pol, reasons)
		out.Tier = tier
	}
	out.Reasons = reasons
	return out, nil
}
