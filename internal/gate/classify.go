package gate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jfillman/clearance/internal/gate/render"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/review"
)

// Reason is one thing that sets the tier: an object, a path, or the change itself, and the rule that tiered it.
type Reason struct {
	Subject string `json:"subject"`
	Rule    string `json:"rule"`
	Tier    int    `json:"tier"`
}

// Requirement is who must clear a held change.
type Requirement struct {
	Owner         int      `json:"owner"`
	Outside       int      `json:"outside"`
	OwnerGroup    string   `json:"ownerGroup"`
	OutsideGroups []string `json:"outsideGroups"`
}

// Satisfied says whether the approvals so far meet the requirement.
func (q Requirement) Satisfied(approvals []Approval) bool {
	owner, outside := 0, 0
	for _, a := range approvals {
		if !a.Counts() {
			continue
		}
		switch a.Role {
		case "owner":
			owner++
		case "outside":
			outside++
		}
	}
	return owner >= q.Owner && outside >= q.Outside
}

// Words is "1 from group:x and 1 from outside (group:default/admins)", or "nobody".
func (q Requirement) Words() string {
	var parts []string
	if q.Owner != 0 {
		parts = append(parts, fmt.Sprintf("%d from %s", q.Owner, q.OwnerGroup))
	}
	if q.Outside != 0 {
		parts = append(parts, fmt.Sprintf("%d from outside (%s)", q.Outside, strings.Join(q.OutsideGroups, ", ")))
	}
	if len(parts) == 0 {
		return "nobody"
	}
	return strings.Join(parts, " and ")
}

// Classification is the tier, why, and what follows.
type Classification struct {
	Tier        int
	Reasons     []Reason
	Decision    string  // clear | hold | deny
	Rule        *string // the deny rule, when denied
	Why         string
	Requirement *Requirement
	Policy      Policy // the effective (tightened) policy
}

func objectTier(ch ObjectChange, pol Policy) Reason {
	full := fieldsFull(ch) // read before every rule that takes the list as complete
	// Only what the release stamps on the object's own metadata: first, because it is no change to the object, however
	// sensitive the kind. A stamp in a pod template restarts the pods, so it never counts as nothing on its own.
	rest := withoutStamps(ch.Fields, pol.ReleaseStamps)
	if ch.Op == "changed" && len(ch.Fields) > 0 && len(rest) == 0 && allMetadata(ch.Fields) && !full {
		return Reason{ch.Subject(), "release-stamp", 0}
	}
	if pol.tier3Kind(ch) {
		return Reason{ch.Subject(), "kind:" + ch.Kind, 3}
	}
	if pol.UnknownClusterTier >= 3 && ch.Namespace == "" && ch.Op != "unchanged" && !knownKind(ch, pol) {
		return Reason{ch.Subject(), "cluster-scoped:unknown-kind", 3}
	}
	for _, f := range ch.Fields {
		for _, token := range pol.Tier3Fields {
			if strings.Contains(f, token) {
				return Reason{ch.Subject(), "field:" + strings.Trim(token, "/"), 3}
			}
		}
	}
	if full {
		return Reason{fmt.Sprintf("%s: the list of changed fields is full (%d), so some changes may be missing here: look at the Git diff", ch.Subject(), MaxFields), RuleFieldsFull, 3}
	}
	if ch.Op == "changed" && len(ch.Fields) > 0 {
		if allMetadata(ch.Fields) {
			return Reason{ch.Subject(), "metadata-only", 0}
		}
		if slices.ContainsFunc(rest, func(f string) bool { return strings.Contains(f, gpuField) }) {
			return Reason{ch.Subject(), "capacity:nvidia.com/gpu", 2}
		}
		image := len(rest) > 0
		for _, f := range rest {
			if !imageField.MatchString(f) {
				image = false
			}
		}
		if image {
			if len(pol.TrustedRegistries) > 0 {
				for _, i := range ch.Images {
					from := false
					for _, r := range pol.TrustedRegistries {
						if strings.HasPrefix(i, r) {
							from = true
							break
						}
					}
					if !from {
						return Reason{ch.Subject(), "image:not-trusted-registry", 2}
					}
				}
			}
			return Reason{ch.Subject(), "image-bump", 1}
		}
	}
	return Reason{ch.Subject(), "kind:" + ch.Kind, 2}
}

// The rules of a full list, one as long as a registration may send: it counts as not complete, so the change is tier 3.
var (
	RuleFieldsFull = fmt.Sprintf("fields>=%d", MaxFields)
	RulePathsFull  = fmt.Sprintf("paths>=%d", MaxPaths)
)

// fieldsFull says whether the object's list of changed fields is full.
func fieldsFull(ch ObjectChange) bool { return len(ch.Fields) >= MaxFields }

// gpuField is the JSON pointer token of a GPU request or limit ("nvidia.com/gpu", the slash escaped).
const gpuField = "nvidia.com~1gpu"

// tier3Kind says whether the policy holds the object's kind at tier 3: by its bare kind (as ever) or as "group/Kind".
func (p Policy) tier3Kind(ch ObjectChange) bool {
	if p.Tier3Kinds[ch.Kind] {
		return true
	}
	g := ch.Group()
	return g != "" && p.Tier3Kinds[g+"/"+ch.Kind]
}

// knownKind says whether a table names the object's kind: the tier-3 kinds or the operational-class kinds.
func knownKind(ch ObjectChange, pol Policy) bool {
	if pol.tier3Kind(ch) {
		return true
	}
	if _, ok := opMap.Kinds[ch.Kind]; ok {
		return true
	}
	if g := ch.Group(); g != "" {
		_, ok := opMap.Kinds[g+"/"+ch.Kind]
		return ok
	}
	return false
}

// IsInferenceService says whether the object is KServe's InferenceService.
func IsInferenceService(ch ObjectChange) bool {
	return ch.Kind == "InferenceService" && ch.Group() == "serving.kserve.io"
}

// modelReasons are the extra tier-2 reasons of an updated InferenceService whose model changed, one per changed model
// field, worded for the approver: "model changed from X to Y" when the verifier sent the values.
func modelReasons(ch ObjectChange) []Reason { return modelReasonsFrom(ch, nil) }

// modelReasonsFrom is modelReasons with where the core filled an added object's From from (CF-43): such a value is
// worded as a change and names the registration it was read from.
func modelReasonsFrom(ch ObjectChange, from map[string]modelSource) []Reason {
	if !IsInferenceService(ch) {
		return nil
	}
	var out []Reason
	if ch.Op == "added" {
		// An added object has no before: the verifier sends the values it is being changed to (the Argo CD plugin),
		// and the reason says what the model is. When a From is known (the verifier's, or the model the core last
		// recorded for the object, CF-43) and differs, the reason says what it changed from.
		for _, v := range ch.Values {
			if !render.IsModelField(v.Field) || v.To == "" {
				continue
			}
			if v.From != "" && redactURL(v.From) != redactURL(v.To) {
				note := ""
				if s, ok := from[modelKey(ch.Group(), ch.Kind, ch.Namespace, ch.Name, v.Field)]; ok && s.Value == v.From {
					note = s.note()
				}
				out = append(out, Reason{fmt.Sprintf("%s: model changed from %s to %s (%s%s)", ch.Subject(), showValue(v.From),
					showValue(v.To), v.Field, note), "model-change", 2})
				continue
			}
			out = append(out, Reason{fmt.Sprintf("%s: model is %s (%s)", ch.Subject(), showValue(v.To), v.Field), "model-change", 2})
		}
		return out
	}
	if ch.Op != "changed" {
		return nil
	}
	for _, f := range ch.Fields {
		if !render.IsModelField(f) {
			continue
		}
		subject := ch.Subject() + ": model changed (" + f + ")"
		for _, v := range ch.Values {
			if v.Field == f {
				if redactURL(v.From) == redactURL(v.To) {
					// What differs is hidden (a login, a query value) or past the cut at MaxValueLen: the field changed, and the
					// reason says so without claiming which.
					subject = fmt.Sprintf("%s: model changed, only a part of the address that is not shown differs (%s)", ch.Subject(), f)
					break
				}
				subject = fmt.Sprintf("%s: model changed from %s to %s (%s)", ch.Subject(), showValue(v.From), showValue(v.To), f)
				break
			}
		}
		out = append(out, Reason{subject, "model-change", 2})
	}
	return out
}

// showValue is a value for a reason: quoted, "none" when absent, and a URL's credentials never shown.
func showValue(v string) string {
	if v == "" {
		return "(none)"
	}
	return strconv.Quote(redactURL(v))
}

func redactURL(v string) string { return render.RedactURL(v) }

func allMetadata(fields []string) bool {
	for _, f := range fields {
		if !strings.HasPrefix(f, metadataOnly[0]) && !strings.HasPrefix(f, metadataOnly[1]) {
			return false
		}
	}
	return true
}

func withoutStamps(fields, stamps []string) []string {
	rest := make([]string, 0, len(fields))
	for _, f := range fields {
		if !slices.Contains(stamps, f) {
			rest = append(rest, f)
		}
	}
	return rest
}

func maxTier(rs []Reason) int {
	m := 0
	for _, r := range rs {
		if r.Tier > m {
			m = r.Tier
		}
	}
	return m
}

func strp(s string) *string { return &s }

// Classify is gate.classify: cleared by policy, held for people, or denied. A clearance.yaml that loosens the
// baseline is an *Error (DG-POLICY). A terraform-plan subject is tiered by classifyPlan (terraform.go), its reasons
// naming the resource addresses that set the tier. An agent definition's release is tiered by review.Classify over the two
// documents; problems (review.Validate's, for the new document) deny it (DG-DEFINITION).
func Classify(req ChangeRequest, baseline Policy, tools review.Registry, problems []review.Problem) (Classification, error) {
	pol, err := baseline.Tightened(anyOrNil(req.Policy))
	if err != nil {
		return Classification{}, err
	}
	var reasons []Reason
	hold := func(tier int) Classification { return holdFor(req, pol, tier, reasons) }
	if req.treeKind() && Unbound(req.TreeDigest) {
		// Flagged, not refused, for one release (CLEARANCE_GATE_UNBOUND_TREE=refuse refuses it): the change binds to
		// its commit only. A manifest tree's is tier 1, so it clears only when every check (render too) is ok: an
		// empty-tree digest may be a render that failed. A definition's stays tier 0: its release sends no render.
		tier := 0
		if req.Kind() == KindManifestTree {
			tier = 1
		}
		reasons = append(reasons, Reason{"the tree", "tree:unbound", tier})
	}
	if req.Definition != nil {
		name, _ := req.Definition["name"].(string)
		if len(problems) > 0 {
			msgs := make([]string, len(problems))
			for i, p := range problems {
				reasons = append(reasons, Reason{"agent " + name, p.Rule + ":" + p.Path, 3})
				msgs[i] = p.Message
			}
			return Classification{3, reasons, "deny", strp("DG-DEFINITION"),
				"the new definition would not load or could not use what it lists: " + pycompat.Truncate(strings.Join(msgs, "; "), 400), nil, pol}, nil
		}
		old, _ := req.Definition["old"].(map[string]any)
		new, _ := req.Definition["new"].(map[string]any)
		tier, changes := review.Classify(old, new, tools)
		for _, ch := range changes {
			reasons = append(reasons, Reason{fmt.Sprintf("agent %s: %s", name, ch.Field), ch.Change, ch.Tier})
		}
		if req.ProposerKind == "unknown" {
			return unknownProposer(req, pol, tier, reasons, "the PR looks like an agent's but Clearance has no record of opening it"), nil
		}
		if req.ProposerKind == "agent" && tier == 0 {
			reasons = append(reasons, Reason{"the PR", "provenance:agent", 1})
			tier = 1
		}
		if tier <= 1 {
			why := "no change in authority"
			if tier != 0 {
				why = "narrows only"
			}
			return Classification{tier, reasons, "clear", nil, fmt.Sprintf("tier %d: cleared by policy (%s)", tier, why), nil, pol}, nil
		}
		return hold(tier), nil
	}
	if len(req.Paths) >= MaxPaths {
		reasons = append(reasons, Reason{fmt.Sprintf("the list of changed files is full (%d), so some files may be missing here: look at the Git diff", MaxPaths), RulePathsFull, 3})
	}
	for _, p := range req.Paths {
		switch {
		case globs(p, pol.Tier3Paths):
			reasons = append(reasons, Reason{p, "path:" + p[strings.LastIndex(p, "/")+1:], 3})
		case globs(p, pol.Tier2Paths):
			reasons = append(reasons, Reason{p, "path:tier2", 2})
		case globs(p, pol.NonruntimePaths):
			reasons = append(reasons, Reason{p, "non-runtime", 0})
		}
	}
	if req.Description != nil {
		return classifyKind(req, pol, reasons)
	}
	if req.Kind() == KindTerraformPlan {
		d, err := Describe(req)
		if err != nil {
			return Classification{}, err
		}
		return classifyPlan(req, d, pol, reasons), nil
	}
	// The objects the change touches are the description's items (describe.go). An object listed as unchanged (so a
	// grant covers the whole rendered tree) is not an item: it adds no risk to the diff.
	d, err := Describe(req)
	if err != nil {
		return Classification{}, err
	}
	for _, it := range d.Items {
		obj := ItemObject(it)
		reasons = append(reasons, objectTier(obj, pol))
		reasons = append(reasons, modelReasonsFrom(obj, req.modelFrom)...)
	}
	tier := maxTier(reasons)
	if tier == 1 && req.LinesChanged > int64(pol.MaxLinesTier1) {
		reasons = append(reasons, Reason{"the diff", fmt.Sprintf("lines>%d", pol.MaxLinesTier1), 2})
		tier = 2
	}
	if req.ProposerKind == "unknown" {
		return unknownProposer(req, pol, tier, reasons,
			"the PR looks like an agent's but Clearance has no record of opening it (the agent gates fail it too)"), nil
	}
	if req.ProposerKind == "agent" && tier == 0 {
		reasons = append(reasons, Reason{"the PR", "provenance:agent", 1})
		tier = 1
	}
	if tier == 1 {
		var missing []string
		for _, c := range checksOK {
			if !checkOK(req.Checks, c.name) {
				missing = append(missing, c.name)
			}
		}
		if len(missing) > 0 {
			reasons = append(reasons, Reason{"the checks", "checks:" + strings.Join(missing, ","), 2})
			tier = 2
		}
	}
	if tier == 0 && !checkOK(req.Checks, "render") {
		// A manifest tree with nothing to tier may be a render that failed or was lost, not one that rendered to
		// nothing: the render verdict tells them apart, so tier 0 needs it ok too.
		reasons = append(reasons, Reason{"the checks", "checks:render", 2})
		tier = 2
	}
	if tier <= 1 {
		return Classification{tier, reasons, "clear", nil, fmt.Sprintf("tier %d: cleared by policy", tier), nil, pol}, nil
	}
	return hold(tier), nil
}

// checkOK says whether the verdict for the named check is one checksOK clears.
func checkOK(checks Checks, name string) bool {
	v, sent := checks[name]
	for _, c := range checksOK {
		if c.name == name {
			return sent && slices.Contains(c.ok, v)
		}
	}
	return false
}

// unknownProposer is the decision for a change whose proposer is unknown (proposerKind unknown). Only a verifier's
// provenanceReason unvouched-commits holds it: at tier 3 whatever its other reasons say, for at least one person
// from the owner group and one from an outside group (never the people behind it, never one person twice; the
// approval rules of every hold). Any other reason (unrecorded-agent: agent impersonation) and no reason at all deny
// it (DG-PROVENANCE), as before provenanceReason existed: a verifier that does not say why fails closed.
func unknownProposer(req ChangeRequest, pol Policy, tier int, reasons []Reason, denyWhy string) Classification {
	if req.ProvenanceReason != ProvenanceUnvouchedCommits || len(req.UnvouchedCommits) == 0 {
		reasons = append(reasons, Reason{"the PR", "provenance:unknown", 3})
		return Classification{max(tier, 2), reasons, "deny", strp("DG-PROVENANCE"), denyWhy, nil, pol}
	}
	n := len(req.UnvouchedCommits)
	reasons = append(reasons, Reason{unvouchedSubject(req.UnvouchedCommits), "provenance:" + ProvenanceUnvouchedCommits, 3})
	cl := holdFor(req, pol, 3, reasons)
	// Two people, whatever the tier-3 approver table says (the baseline is 1 and 1; clearance.yaml may only raise it).
	cl.Requirement.Owner, cl.Requirement.Outside = max(cl.Requirement.Owner, 1), max(cl.Requirement.Outside, 1)
	cl.Why = fmt.Sprintf("tier 3: holding for %s: %s no merged pull request contains (a direct push or a merge made outside a "+
		"pull request), so no review vouches for %s", cl.Requirement.Words(), plural(n, "commit"), map[bool]string{true: "it", false: "them"}[n == 1])
	return cl
}

// unvouchedSubject names the unvouched commits for the reason a reviewer reads: the count and the first few, short.
func unvouchedSubject(commits []string) string {
	const shown = 8
	short := make([]string, 0, shown)
	for i, c := range commits {
		if i == shown {
			break
		}
		short = append(short, pycompat.Truncate(c, 7))
	}
	s := plural(len(commits), "commit") + " in no merged pull request: " + strings.Join(short, ", ")
	if len(commits) > shown {
		s += fmt.Sprintf(" and %d more", len(commits)-shown)
	}
	return s
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// holdFor is a change held for people at tier: the approvers the policy asks for, from the owner and outside groups.
func holdFor(req ChangeRequest, pol Policy, tier int, reasons []Reason) Classification {
	a, ok := pol.Approvers[tier]
	if !ok {
		a = Approvers{1, 1}
	}
	q := &Requirement{a.Owner, a.Outside, req.Owner, nonNil(pol.OutsideGroups)}
	return Classification{tier, reasons, "hold", nil, fmt.Sprintf("tier %d: holding for %s", tier, q.Words()), q, pol}
}

func anyOrNil(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}
