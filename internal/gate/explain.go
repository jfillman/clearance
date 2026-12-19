package gate

import (
	"fmt"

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
}

// ExplainScope is Explanation.Scope.
const ExplainScope = "the baseline tier rules over the description's items and facts; not a repository's clearance.yaml, " +
	"the changed paths, the proposer or the checks, which only a registration has"

// Explain tiers a change description under the baseline policy and says every rule that set a tier. Only a built-in
// kind (manifest-tree, terraform-plan) is known to the core until kind packs load (SDK-2): any other kind is
// DG-UNBOUND, and a description the kind cannot bind is DG-UNBOUND too, never given a tier. An environment the core
// does not protect is tier 0, reason unprotected, as a registration would give it.
func (s *Service) Explain(d *describe.Description) (*Explanation, error) {
	if _, ok := kinds.BuiltinNames[d.Subject.Kind]; !ok {
		return nil, gerr("DG-UNBOUND", fmt.Sprintf("%s is not a kind this core loads", d.Subject.Kind),
			"this core tiers manifest-tree and terraform-plan", 400)
	}
	k, err := kinds.Builtin(d.Subject.Kind)
	if err != nil {
		return nil, err
	}
	if err := k.Bind(d); err != nil {
		return nil, gerr("DG-UNBOUND", err.Error(), "", 400)
	}
	out := &Explanation{Kind: d.Subject.Kind, Version: d.Subject.Version, Reasons: []Reason{}, Scope: ExplainScope}
	if !s.Protects(d.Target.Scope, d.Target.Environment) {
		out.Reasons = append(out.Reasons, Reason{d.Target.Scope + "/" + d.Target.Environment, "unprotected", 0})
		return out, nil
	}
	pol := s.Policy
	reasons := out.Reasons
	switch d.Subject.Kind {
	case kinds.ManifestTree:
		for _, it := range d.Items {
			obj := itemObject(it)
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
		var replaced []string
		for _, it := range d.Items {
			r := itemResource(it)
			reasons = append(reasons, resourceTier(r, protected, pol))
			if r.ActionReason == replaceByRequest {
				replaced = append(replaced, r.Address)
			}
		}
		tier := maxTier(reasons)
		if len(d.Items) == 0 {
			reasons = append(reasons, Reason{"the plan", "tf:no-change", 1})
			tier = max(tier, 1)
		}
		targeted, _ := d.Subject.Facts["targeted"].(bool)
		if targeted || len(replaced) > 0 {
			up := min(3, max(2, tier+1))
			if targeted {
				reasons = append(reasons, Reason{"the plan", "tf:targeted", up})
			}
			for _, a := range replaced {
				reasons = append(reasons, Reason{a, "tf:replace-requested", up})
			}
			tier = up
		}
		out.Tier = tier
	}
	out.Reasons = reasons
	return out, nil
}
