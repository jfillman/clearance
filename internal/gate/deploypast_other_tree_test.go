package gate_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
)

// The real outcome of another tree that belongs to no change ends the running version for the deployment rule too (endsRun).
// An outcome of the version's own tree without an id, and one without any tree, do not.
func TestAnOutcomeOfAnotherTreeEndsTheVersionForADeployment(t *testing.T) {
	for _, tc := range []struct{ name, tree, want string }{
		{"another tree", treeB, "rejected"}, {"its own tree", treeA, "approved"}, {"no tree", "", "approved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deployGate(t)
			c := f.add(t, gate.StateCleared, map[string]any{"treeDigest": treeA})
			f.synced(t, c.ID, true)
			ev := map[string]any{"ts": "2026-11-10T14:30:00Z", "tool": "deploy.outcome", "boundary": "deployment", "app": "gate-api",
				"destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"}, "target": "t", "principal": "p", "result": "r",
				"outcome": map[string]any{"applied": true, "digests": map[string]any{"sha256": strings.Repeat("c", 64)}}}
			if tc.tree != "" {
				ev["change"] = map[string]any{"tree": tc.tree}
			}
			if _, err := f.svc.RecordOutcome(f.ctx, ev, evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}}); err != nil {
				t.Fatal(err)
			}
			f.clock.advance(week + time.Hour)
			if out := f.ask(t, head, 1); answerOf(out) != tc.want {
				t.Fatal(answerOf(out), out.Comment)
			}
		})
	}
}
