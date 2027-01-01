package githubapp_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
)

// webCI is the pipeline of the app web, which has changes of its own in the same repository and pull request.
var webCI = authn.Principal{ID: "app-web-cicd/pipeline-runner", Kind: authn.KindServiceAccount}

// A new head that one app's pipeline registers does not take the clearance of another app's change, so the deployment of that
// change's commit is approved as before.
func TestAnotherAppsNewHeadLeavesTheDeploymentApproved(t *testing.T) {
	r := newRuleRig(t)
	cleared := r.call(ci, "/v1/clearances", changeBody(t, imageBump, map[string]any{"treeDigest": apiTree}))
	if cleared.State != gate.StateCleared {
		t.Fatal(cleared.State)
	}
	r.call(webCI, "/v1/clearances", changeBody(t, replicas, web(map[string]any{"head": strings.Repeat("9", 40)})))
	if s := r.state(cleared.ID); s != gate.StateCleared {
		t.Fatalf("gate-api's change is %s", s)
	}
	r.deploy(dhead)
	r.posted("approved: change `" + cleared.ID + "`")
	// Its own pipeline's new head replaces it, as ever.
	r.call(ci, "/v1/clearances", changeBody(t, replicas, map[string]any{"treeDigest": webTree, "head": strings.Repeat("8", 40)}))
	if s := r.state(cleared.ID); s != gate.StateSuperseded {
		t.Fatalf("gate-api's change is %s", s)
	}
}
