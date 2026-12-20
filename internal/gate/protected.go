package gate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/jfillman/clearance/internal/pycompat"
)

// Protected environments (C-6). Clearance decides which environments it protects from its own deployment
// configuration (CLEARANCE_PROTECTED_ENVIRONMENTS: "<cluster glob>/<env glob>" entries, fnmatch); the caller's
// `protected` field no longer decides anything. An empty list protects every environment: a deployment that has
// not said which environments it protects fails closed. A change to an environment the list does not name is
// cleared at tier 0 with the reason `unprotected`, and recorded like any other change.
//
// SDK-2 (D-3): an entry may name the subject kinds it protects, "<kind glob>:<cluster glob>/<env glob>"
// (com.example.*:db-*/prod). A bare entry protects every kind, as it always did. For a kind loaded from a pack the
// description's target.scope is the cluster and target.environment the env; an empty scope matches only a cluster
// glob made of "*" (fnmatch's own rule).

// ProtectedEntry is one parsed CLEARANCE_PROTECTED_ENVIRONMENTS entry: Kind is "" for a bare entry (every kind).
type ProtectedEntry struct {
	Kind  string
	Where string // "<cluster glob>/<env glob>"
}

var kindGlobRx = regexp.MustCompile(`^[a-z0-9.*?\[\]!-]{1,253}\z`)

// SplitProtected parses an entry: a kind qualifier is the text before the first ":" when that ":" comes before
// the first "/". A cluster name never holds a ":" (a registered cluster is a DNS label), so no bare entry that could
// match a change is read differently.
func SplitProtected(e string) ProtectedEntry {
	slash := strings.IndexByte(e, '/')
	if c := strings.IndexByte(e, ':'); c >= 0 && (slash < 0 || c < slash) {
		return ProtectedEntry{Kind: e[:c], Where: e[c+1:]}
	}
	return ProtectedEntry{Where: e}
}

// ParseProtected checks the configured entries: each is "[<kind glob>:]<cluster>/<env>", every part a non-empty
// fnmatch glob.
func ParseProtected(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		pe := SplitProtected(e)
		cluster, env, ok := strings.Cut(pe.Where, "/")
		if !ok || cluster == "" || env == "" || strings.Contains(env, "/") || strings.ContainsAny(e, " \t\r\n") ||
			len(e) > 200 || strings.Contains(pe.Where, ":") {
			return nil, fmt.Errorf("%q is not [<kind>:]<cluster>/<env> (globs allowed: prod-*/*, */prod, com.example.*:db-*/prod)", e)
		}
		if e != pe.Where && !kindGlobRx.MatchString(pe.Kind) {
			return nil, fmt.Errorf("%q: %q is not a kind name or glob (com.example.*, terraform-plan)", e, pe.Kind)
		}
		out = append(out, e)
	}
	return out, nil
}

// ProtectsKind says whether the deployment protects env on cluster for a change of kind: true when no environment
// is listed; otherwise when a bare entry, or an entry whose kind glob matches kind, names cluster/env.
func ProtectsKind(entries []string, kind, cluster, env string) bool {
	if len(entries) == 0 {
		return true
	}
	where := cluster + "/" + env
	for _, e := range entries {
		pe := SplitProtected(e)
		if pe.Kind != "" && !pycompat.Match(kind, pe.Kind) {
			continue
		}
		if pycompat.Match(where, pe.Where) {
			return true
		}
	}
	return false
}

// Protects says whether the deployment protects env on cluster for a manifest-tree change (an Argo CD
// Application's): true when no environment is listed.
func (s *Service) Protects(cluster, env string) bool {
	return s.ProtectsKind(KindManifestTree, cluster, env)
}

// ProtectsKind is ProtectsKind over the deployment's list.
func (s *Service) ProtectsKind(kind, cluster, env string) bool {
	return ProtectsKind(s.Config.Protected, kind, cluster, env)
}

// unprotected is the classification of a change to an environment Clearance does not protect.
func unprotected(req ChangeRequest, pol Policy) Classification {
	if req.Kind() == KindTerraformPlan {
		pol.TTLDays = pol.planTTLDays() // a plan's 24 hours bound its token's horizon here too (G-TF-2)
	}
	where := req.Cluster + "/" + req.Env
	return Classification{0, []Reason{{where, "unprotected", 0}}, "clear", nil,
		fmt.Sprintf("tier 0: cleared (%s is not a protected environment)", where), nil, pol}
}
