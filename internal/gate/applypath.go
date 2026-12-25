package gate

import (
	"context"
	"fmt"
	"time"

	"github.com/jfillman/clearance/internal/applypath"
	"github.com/jfillman/clearance/internal/authn"
)

// The apply path a registration declares (SDK-10, D-8; docs/cli-gate.md "The apply path"). The core assesses it
// once, before the registration's transaction, from what it established itself: the caller's verified GitHub
// Actions token (its repository and environment claims) and its own GitHub App's read of that environment's
// deployment protection rules. A status is never the provider's word about itself.
//
// For now the core records a path it saw hold as claimed, not verified (RecordedStatus): the field apply_path is
// claimed in the evidence record, and a later card raises it to verified. It still records failed when its read shows
// the path does not hold.
//
// CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH (Config.RequireVerifiedApplyPath) names the targets that require a
// verified path, in CLEARANCE_PROTECTED_ENVIRONMENTS' grammar ([<kind glob>:]<cluster glob>/<env glob>); empty
// requires it nowhere. A registration for such a target classified at tier 2 or above whose path is not verified
// is refused DG-APPLY-PATH (403), and nothing is written. No recorded status is verified yet, so such a list would
// refuse every one of them: until the core records verified, the core does not start with a list (internal/core
// FromEnv) and the chart does not render one, and this refusal is only the fail-closed backstop.

// DefaultApplyPathTimeout bounds all the GitHub reads of one registration's apply path together (an installation
// lookup, a token, the rules). A GitHub that hangs must not outlast the server's write timeout and fail the hold: past
// it the path is recorded as claimed.
const DefaultApplyPathTimeout = 5 * time.Second

// RequireApplyPathTier is the lowest tier at which a target that requires a verified apply path refuses one that
// is not.
const RequireApplyPathTier = 2

// assessApplyPath is what the core finds of the declared apply path; nil when none is declared.
func (s *Service) assessApplyPath(ctx context.Context, p authn.Principal, req ChangeRequest) *applypath.Result {
	switch req.ApplyPath {
	case "":
		return nil
	case applypath.None:
		return &applypath.Result{Declared: applypath.None, Status: applypath.NoPath, Detail: "the gate declares no apply path"}
	case applypath.GitHubEnvironment:
		repo, isWorkflow := p.Claims["repository"].(string)
		if !isWorkflow || p.Kind != authn.KindGitHubActions {
			return &applypath.Result{Declared: req.ApplyPath, Status: applypath.Claimed,
				Detail: "the caller is not a GitHub Actions workflow, so the core cannot read its environment"}
		}
		env, _ := p.Claims["environment"].(string)
		var rules applypath.RuleLister
		if s.ApplyPathRules != nil {
			rules = s.ApplyPathRules
		}
		wait := s.ApplyPathTimeout
		if wait <= 0 {
			wait = DefaultApplyPathTimeout
		}
		ctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		return ptrResult(RecordedStatus(applypath.EnvironmentRule(ctx, rules, s.ApplyPathAppID, lower(repo), env)))
	case applypath.RoleTrust:
		return &applypath.Result{Declared: req.ApplyPath, Status: applypath.Claimed,
			Detail: "the registration names no role, so the core cannot read its trust; clearance doctor gate checks it"}
	default: // admission
		return &applypath.Result{Declared: req.ApplyPath, Status: applypath.Claimed,
			Detail: "the core does not check an admission apply path"}
	}
}

func ptrResult(r applypath.Result) *applypath.Result { return &r }

// RecordedStatus is the status the core records for what it found: verified is recorded as claimed for now (the
// core's own GitHub read is not yet the evidence a verified field needs; a later card raises it). Every other status
// is recorded as found.
func RecordedStatus(r applypath.Result) applypath.Result {
	if r.Status == applypath.Verified {
		r.Status = applypath.Claimed
		r.Detail += "; recorded as claimed: the core does not record an apply path as verified yet"
	}
	return r
}

// RequiresVerifiedApplyPath says whether the deployment requires a verified apply path for a change of kind to
// env on cluster: an entry of CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH names it. An empty list requires none.
func (s *Service) RequiresVerifiedApplyPath(kind, cluster, env string) bool {
	if len(s.Config.RequireVerifiedApplyPath) == 0 {
		return false
	}
	return ProtectsKind(s.Config.RequireVerifiedApplyPath, kind, cluster, env)
}

// applyPathRefusal is DG-APPLY-PATH for a registration at tier whose target requires a verified apply path it
// does not show; nil otherwise.
func (s *Service) applyPathRefusal(req ChangeRequest, tier int) error {
	if tier < RequireApplyPathTier || !s.RequiresVerifiedApplyPath(req.Kind(), req.Cluster, req.Env) {
		return nil
	}
	ap := req.applyPath
	if ap != nil && ap.Status == applypath.Verified {
		return nil
	}
	why := "the registration declares no apply path"
	switch {
	case ap != nil && ap.Status == applypath.NoPath:
		why = "the gate declares no apply path (applyPath: none)"
	case ap != nil:
		why = fmt.Sprintf("its apply path %s is %s: %s", ap.Declared, ap.Status, ap.Detail)
	}
	return gerr("DG-APPLY-PATH", fmt.Sprintf("%s/%s requires a verified apply path at tier %d and above; this change is tier %d and %s",
		orStar(req.Cluster), req.Env, RequireApplyPathTier, tier, why),
		"The core records every apply path as claimed for now, so no registration meets this requirement yet: take the target off "+
			"CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH (clearance doctor gate checks the path from your side; docs/cli-gate.md, The apply path).", 403)
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}
