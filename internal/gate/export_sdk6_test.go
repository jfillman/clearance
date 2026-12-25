package gate

import "github.com/jfillman/clearance/internal/describe"

// PlanTier is planTier, for the SDK-6 replay in gate_test (which imports internal/tfplan, which imports this package).
func PlanTier(d *describe.Description, protected, targeted bool, pol Policy, reasons []Reason) ([]Reason, int) {
	return planTier(d, protected, targeted, pol, reasons)
}

// PlanKindRules are the item rules of the terraform-plan kind under pol.
func PlanKindRules(pol Policy) ([]string, error) {
	k, err := planKind(pol)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range k.kind.ItemRules {
		out = append(out, k.reason(r.Name))
	}
	return out, nil
}
