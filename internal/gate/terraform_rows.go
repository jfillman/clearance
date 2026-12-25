package gate

import (
	"encoding/json"
	"slices"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

// TerraformRows is the Terraform tier table (docs/gate/subjects.md "The Terraform baseline") written as SDK-13 rule
// rows, from the policy's TFTier3Types, TFTagFields and TFTier2Types: the table as a person reads it. A plan is tiered
// by the CEL rules of the embedded kind terraform-plan (planTier, SDK-6), which also read the fact protected; the rows
// give the same tiers to a plan that reaches classification (always a protected workspace: an unprotected environment
// is tier 0 before the plan is read), and the core's no-items rule gives an empty plan its tier 1.
// TestTheTerraformRowsAreTheCELAndTheGo checks that over every fixture.
func TerraformRows(p Policy) []kinds.Row {
	tier := func(n int) *int { return &n }
	rows := []kinds.Row{
		{Name: "tf:destroy", When: kinds.RowWhen{Op: []string{describe.OpDelete}}, Tier: tier(3), Reason: "a destroy"},
		{Name: "tf:replace", When: kinds.RowWhen{Op: []string{describe.OpReplace}}, Tier: tier(3), Reason: "a replace (delete and create, either order)"},
	}
	for _, r := range p.TFTier3Types {
		rows = append(rows, kinds.Row{Name: "tf-type:" + r.Category, When: kinds.RowWhen{Type: slices.Clone(r.Types)}, Tier: tier(3),
			Reason: "any change to a " + r.Category + " type, a tag included"})
	}
	if len(p.TFTagFields) > 0 {
		tags := kinds.RowWhen{Op: []string{describe.OpUpdate}, FieldsUnder: slices.Clone(p.TFTagFields)}
		rows = append(rows, kinds.Row{Name: "tf:tag-only", When: tags, Tier: tier(1), Reason: "a tag-only or description-only update"})
		if len(p.TFTier2Types) > 0 {
			t2 := tags
			t2.Type = slices.Clone(p.TFTier2Types)
			rows = append(rows, kinds.Row{Name: "tf-type:tier2", When: t2, Tier: tier(2), Reason: "a tag-only update of a type the policy keeps at tier 2"})
		}
	}
	rows = append(rows,
		kinds.Row{Name: "tf:targeted", When: kinds.RowWhen{Fact: map[string]any{"targeted": true}}, Raise: tier(1), Floor: tier(2),
			Reason: "-target: one tier up, at least 2"},
		kinds.Row{Name: "tf:replace-requested", When: kinds.RowWhen{Attr: map[string]any{"actionReason": replaceByRequest}}, Raise: tier(1), Floor: tier(2),
			Reason: "-replace: one tier up, at least 2"},
	)
	return rows
}

// TerraformRowsKind is the embedded terraform-plan kind with TerraformRows(p) in place of its own rules: what
// `clearance kinds explain terraform-plan --table` prints. The embedded rules have the rows' names, so they are
// cleared, and with them the fixtures, which name the rules they expect (tf:no-change has no row).
func TerraformRowsKind(p Policy) (*kinds.Compiled, error) {
	b, err := kinds.Builtin(kinds.TerraformPlan)
	if err != nil {
		return nil, err
	}
	k := b.Kind
	k.ItemRules, k.ChangeRules, k.Tests = nil, nil, nil
	k.Rows = TerraformRows(p)
	raw, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	return kinds.Parse(raw)
}
