package gate_test

import (
	"encoding/json"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// An object that a manifest tree adds or removes is never tier 0, whatever its kind, its fields and the operator's policy are.
// clearedUnprotected in internal/providers/argocd/agent/grantenv.go relies on it: it reads a tier 0 token that lists an added or a
// removed object as one of an environment that the core does not protect, and the agent writes no grant from it in a protected
// namespace. The Argo CD plugin registers every object as added. So a rule that gives such an object tier 0 makes the grants of those
// changes disappear: change the agent first. A definition release can be tier 0 and its token names a manifest tree too, but it carries
// no objects, which the request parser checks (ParseRequest).
func TestAnAddedOrRemovedObjectIsNeverTierZero(t *testing.T) {
	const label, note = "/metadata/labels/app.kubernetes.io~1version", "/metadata/annotations/example.com~1release"
	stamps := baseline
	stamps.ReleaseStamps = []string{label, note}
	loose := stamps // nothing is sensitive, every path is non-runtime, and no diff is too long
	loose.Tier3Kinds, loose.Tier3Fields, loose.Tier3Paths, loose.Tier2Paths = map[string]bool{}, nil, nil, nil
	loose.NonruntimePaths, loose.TrustedRegistries = []string{"**", "**/*", "*"}, nil
	loose.UnknownClusterTier, loose.MaxLinesTier1 = 0, 1<<30

	const image = "/spec/template/spec/containers/0/image"
	images := []string{"registry.example.com/app@sha256:" + tree}
	for name, pol := range map[string]gate.Policy{"the default policy": baseline, "with release stamps": stamps, "a loosened policy": loose} {
		tier := func(op, kind, namespace string, fields []string) int {
			o := obj(kind, "x", op, fields, images, "v1")
			o["namespace"] = namespace
			return mustClassify(t, change(map[string]any{"objects": objs(o), "paths": strs([]string{"docs/x.md"}), "linesChanged": json.Number("1")}), pol).Tier
		}
		for _, fields := range [][]string{nil, {label}, {note}, {label, note}, {"/metadata/labels/team"}, {image}} {
			for _, kind := range []string{"ConfigMap", "Deployment", "Secret", "Namespace", "Widget"} {
				for _, namespace := range []string{"app-gate-api-prod", ""} {
					for _, op := range []string{"added", "removed"} {
						if got := tier(op, kind, namespace, fields); got == 0 {
							t.Errorf("%s: %s %s in %q with fields %v is tier 0", name, kind, op, namespace, fields)
						}
					}
				}
			}
			// The same fields on a changed object do reach tier 0, so it is the op that decides above.
			if len(fields) > 0 && fields[0] != image {
				if got := tier("changed", "ConfigMap", "app-gate-api-prod", fields); got != 0 {
					t.Errorf("%s: a changed ConfigMap with fields %v is tier %d, want 0", name, fields, got)
				}
			}
		}
	}
	// One added object among changes that are tier 0 on their own decides the tier of the tree.
	for _, op := range []string{"added", "removed"} {
		mixed := objs(obj("ConfigMap", "a", "changed", []string{label}, nil, "v1"), obj("ConfigMap", "b", "unchanged", nil, nil, "v1"), obj("ConfigMap", "c", op, []string{label}, nil, "v1"))
		if c := mustClassify(t, change(map[string]any{"objects": mixed}), loose); c.Tier == 0 {
			t.Errorf("an object %s among tier 0 changes: tier 0 (%v)", op, c.Reasons)
		}
	}
}
