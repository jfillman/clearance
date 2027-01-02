package gate_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// The Argo CD agent reads from a token whether the core protects the change's environment (clearedUnprotected in
// internal/providers/argocd/agent): tier 0 for a tree that adds or removes an object is given only where it does not.
func TestATreeThatAddsOrRemovesAnObjectIsTierZeroOnlyWhereNothingIsProtected(t *testing.T) {
	f, ks := withTokens(t)
	f.svc.Config.Protected = []string{"hangar-prod/prod"}
	for i, op := range []string{"added", "removed"} {
		for j, kind := range []string{"ConfigMap", "Deployment", "Widget"} {
			body := func(env, head string) map[string]any {
				return change(map[string]any{"env": env, "head": strings.Repeat(head, 40), "objects": objs(obj(kind, "x", op, nil, nil, "v1"))})
			}
			n := 2 * (i*3 + j)
			if c := f.register(t, "ci", body("prod", "0123456789ab"[n:n+1])); c.Tier < 2 || c.State != gate.StateHolding {
				t.Errorf("%s %s in a protected environment: tier %d, %s", op, kind, c.Tier, c.State)
			}
			c := f.register(t, "ci", body("dev", "0123456789ab"[n+1:n+2]))
			if c.Tier != 0 || c.State != gate.StateCleared {
				t.Fatalf("%s %s in an unprotected environment: tier %d, %s", op, kind, c.Tier, c.State)
			}
			cl, err := f.verify(t, ks, f.token(t, c.ID), f.svc)
			if err != nil {
				t.Fatal(err)
			}
			if cl.Tier != 0 || cl.Target.Env != "dev" || cl.Subjects.Kind != gate.KindManifestTree || len(cl.Objects) != 1 || cl.Objects[0].Op != op {
				t.Errorf("the token: tier %d, %+v, %s, %+v", cl.Tier, cl.Target, cl.Subjects.Kind, cl.Objects)
			}
		}
	}
}
