package gate

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

// TypeRule is one category of Terraform resource types the baseline makes tier 3, by fnmatch glob.
type TypeRule struct {
	Category string   `json:"category"`
	Types    []string `json:"types"`
}

// DefaultTerraformTier3 is the baseline's tier-3 resource types (G-TF-1): identity and access, security groups and
// firewalls, network ACLs, keys, and databases, for the AWS, Google Cloud, Azure and Kubernetes providers. A change of
// any kind to one of these is tier 3, a tag included. They are the tf-type rows of the embedded kind terraform-plan
// (internal/kinds/builtin/terraform-plan.json, SDK-6), in its order.
func DefaultTerraformTier3() []TypeRule {
	var out []TypeRule
	for _, r := range planBaseline().kind.ItemRules {
		if cat, ok := strings.CutPrefix(r.Name, ruleTFType); ok && cat != tier2Category {
			out = append(out, TypeRule{cat, slices.Clone(r.Types)})
		}
	}
	return out
}

// DefaultPlanTTLDays is how long a saved Terraform plan holds before it expires: one day, 24 hours (G-TF-2), because a
// plan goes stale as the state moves. A gitops change keeps DefaultTTLDays.
const DefaultPlanTTLDays = 1

// DefaultTagFields are the attributes a tag-only or description-only update touches (tier 1): the JSON pointer is
// one of these or under one. They are the fields of the embedded kind's tf:tag-only rule. A function and not a variable:
// the kind is compiled at the first use, not at the start of every program that links this package.
func DefaultTagFields() []string { return slices.Clone(planBaseline().tags) }

// replaceByRequest is Terraform's action_reason for a resource `-replace` named.
const replaceByRequest = "replace_by_request"

// WorkspaceProtected is whether a workspace is protected: the verifier says so (the request's protected, true unless
// it says false), or clearance.yaml's workspaces.protected names its state key or its name.
func (p Policy) WorkspaceProtected(w Workspace, protected bool) bool {
	return protected || globs(w.Key, p.ProtectedWorkspaces) || globs(w.Name, p.ProtectedWorkspaces)
}

func tagOnly(fields, tags []string) bool {
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if !slices.ContainsFunc(tags, func(t string) bool { return f == t || strings.HasPrefix(f, t+"/") }) {
			return false
		}
	}
	return true
}

// setBy names what set the tier: the subjects of the reasons at it, at most five and how many more.
func setBy(reasons []Reason, tier int) string {
	var names []string
	for _, r := range reasons {
		if r.Tier == tier && !slices.Contains(names, r.Subject) {
			names = append(names, r.Subject)
		}
	}
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return strings.Join(names, ", ")
}

// checksPlanOK is what each check must say for policy to clear a tier-1 plan: the clearance-gate checks without
// render (a plan is not rendered; its digest is the subject).
var checksPlanOK = checksOK[:2]

// planTier is the tier a plan's description gives under pol, with the reasons that set it appended to reasons. The
// tiers are the embedded kind terraform-plan's rules (SDK-6, internal/kinds/builtin/terraform-plan.json), or the
// policy's variant of them (planKind), run by the kind engine (kinds.Compiled.Evaluate) with the facts protected and
// targeted set by the core. Each resource change gives one reason, as the Go table did: the first item rule that
// fires on it (the rules are in order of tier, so it is its tier), or tf:<action> at the default tier when none
// fires; a plan that changes nothing is tier 1; then -target or -replace one tier up with a floor of 2, over the tier
// the path rules and the resources give together. Classify (classifyPlan) and Explain share it, so what a
// registration gives and what explain says cannot differ. A kind that cannot tier the plan (a policy table that does
// not compile; a description that does not bind, which registration and explain refuse before this) is tier 3,
// never lower.
func planTier(d *describe.Description, protected, targeted bool, pol Policy, reasons []Reason) ([]Reason, int) {
	failed := func(err error) ([]Reason, int) {
		reasons = append(reasons, Reason{"the plan", "tf:kind: the plan could not be tiered, so it is tier 3: " + err.Error(), 3})
		return reasons, 3
	}
	k, err := planKind(pol)
	if err != nil {
		return failed(err)
	}
	dd := *d
	dd.Subject.Facts = maps.Clone(d.Subject.Facts)
	if dd.Subject.Facts == nil {
		dd.Subject.Facts = map[string]any{}
	}
	if dd.Items == nil {
		dd.Items = []describe.Item{} // the rules read change.items as a list: nil would be JSON's null
	}
	// The core's, never a caller's.
	dd.Subject.Facts["protected"], dd.Subject.Facts["targeted"] = protected, targeted
	ev, err := k.kind.Evaluate(&dd)
	if err != nil {
		return failed(err)
	}
	ruleReason := func(f kinds.Firing) string {
		r := k.reason(f.Rule)
		if f.Error != "" {
			r += ": the rule could not be evaluated, so it raises to tier 3: " + f.Error
		}
		return r
	}
	for i, it := range ev.Items {
		addr := d.Items[i].ID
		if len(it.Firing) == 0 {
			reasons = append(reasons, Reason{addr, "tf:" + ItemResource(d.Items[i]).action(), it.Tier})
			continue
		}
		first := it.Firing[0]
		reasons = append(reasons, Reason{addr, ruleReason(first), first.Tier})
		for _, f := range it.Firing[1:] {
			if f.Tier > first.Tier { // only a rule that errored (tier 3) after a lower one: never in the kind's order
				reasons = append(reasons, Reason{addr, ruleReason(f), f.Tier})
			}
		}
	}
	tier := maxTier(reasons)
	raise, floor := 0, 0
	var raised []kinds.Firing
	for _, f := range ev.Change {
		r := k.changeRule(f.Rule)
		switch {
		case f.Error != "" || r == nil || r.Raise == nil:
			reasons = append(reasons, Reason{"the plan", ruleReason(f), f.Tier})
			tier = max(tier, f.Tier)
		default:
			raise, floor = max(raise, *r.Raise), max(floor, ptr0(r.Floor))
			raised = append(raised, f)
		}
	}
	if raise > 0 {
		// Over the tier the path rules and the resources give together, as the Go table did: the kind engine's own
		// raise sees only the items.
		up := min(3, max(floor, tier+raise))
		for _, f := range raised {
			if f.Rule != ruleReplaceRequested {
				reasons = append(reasons, Reason{"the plan", k.reason(f.Rule), up})
				continue
			}
			for _, it := range d.Items {
				if ItemResource(it).ActionReason == replaceByRequest {
					reasons = append(reasons, Reason{it.ID, k.reason(f.Rule), up})
				}
			}
		}
		tier = up
	}
	return reasons, tier
}

func ptr0(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// classifyPlan is Classify for a terraform-plan subject: the path rules, the plan's tier (planTier), then provenance
// and the checks. The resource changes are the description's items (describe.go): a no-op or a read is not one.
func classifyPlan(req ChangeRequest, d *describe.Description, pol Policy, reasons []Reason) Classification {
	s := req.Subject
	pol.TTLDays = pol.planTTLDays() // a plan goes stale: it holds 24 hours, not the gitops week (G-TF-2)
	protected := pol.WorkspaceProtected(*s.Workspace, req.Protected)
	reasons, tier := planTier(d, protected, *s.Targeted, pol, reasons)
	if req.ProposerKind == "unknown" {
		return unknownProposer(req, pol, tier, reasons, "the PR looks like an agent's but Clearance has no record of opening it")
	}
	if tier == 1 {
		var missing []string
		for _, c := range checksPlanOK {
			if v, ok := req.Checks[c.name]; !ok || !slices.Contains(c.ok, v) {
				missing = append(missing, c.name)
			}
		}
		if len(missing) > 0 {
			reasons = append(reasons, Reason{"the checks", "checks:" + strings.Join(missing, ","), 2})
			tier = 2
		}
	}
	where := s.Workspace.Ref()
	if protected {
		where += ", protected"
	}
	if tier <= 1 {
		return Classification{tier, reasons, "clear", nil,
			fmt.Sprintf("tier %d: cleared by policy (%s; set by %s)", tier, where, setBy(reasons, tier)), nil, pol}
	}
	c := holdFor(req, pol, tier, reasons)
	c.Why += fmt.Sprintf(" (%s; set by %s)", where, setBy(reasons, tier))
	return c
}

// ttlWords is how long c could hold, for its deploy.expire: a plan's own TTL in hours ("24 hours"), the baseline's
// days otherwise.
func (s *Service) ttlWords(c *Change) string {
	if c.Subject != nil && c.Subject.Kind == KindTerraformPlan {
		return fmt.Sprintf("%d hours", int(c.ExpiresAt.Sub(c.CreatedAt.Time)/time.Hour))
	}
	return fmt.Sprintf("%d days", s.Policy.TTLDays)
}
