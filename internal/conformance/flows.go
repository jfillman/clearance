package conformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/gate/render"
	"github.com/jfillman/clearance/internal/pycompat"
)

// Flows a deployment provider can declare in Info.Flow. They differ in what the provider registers and what its
// subject digest is; the rules the suite asserts are the same.
const (
	// FlowRegister (the default, "") is a provider that registers the change it is given (ApplyRequest.Change, a
	// manifest-tree change whose treeDigest is the sha256 of Manifest) and applies Manifest.
	FlowRegister = ""
	// FlowTerraformPlan is a Terraform gate: Manifest stands for the saved plan file (the plan digest is its sha256),
	// and Change is the terraform-plan change `clearance hold` would register for it (subject.workspace names the
	// fake workspace; subject.resources says whether the plan changes anything). The change id is the plan's
	// (gate.ChangeRequest.ID), and the outcome goes through POST /v1/clearances/{id}/outcome.
	FlowTerraformPlan = "terraform-plan"
	// FlowPushedTree is an Argo CD gate: the provider renders Manifest, registers the pushed commit's tree itself
	// (pr 0 and the commit in Change.head, as the CMP does), and the tree's digest is render.TreeDigest of it. A tree
	// a pull request's check already cleared (Change.pr > 0, the CI's registration, which the harness makes) is
	// found by its tree rather than registered again. What the fake target receives is the rendered, stamped objects.
	FlowPushedTree = "pushed-tree"
	// FlowDescribed is a gate for a kind the core loads from a signed pack (SDK-8: the CLI gate, or one built on the
	// gate SDK): the provider describes the change itself, so the harness cannot compute it. Change is the
	// registration's fields (app, env, cluster, repo, pr, head, proposer, proposerKind, owner, checks) and tier, the
	// tier the change must come to: 2 (a person clears it) or 1 (policy clears it when the checks pass); the provider
	// describes a change of its kind that its pack tiers so. Manifest is content the provider binds into the change,
	// so each change is its own. The harness learns the change id from the provider's status, and the subject digest
	// is the description's merkle/1 root: what the fake target receives is the description that was applied, and it
	// recomputes that root. The core must load the provider's pack: Options.KindPacks.
	FlowDescribed = "described"
)

// ValidFlow reports whether f is a flow the harness knows.
func ValidFlow(f string) bool {
	return f == FlowRegister || f == FlowTerraformPlan || f == FlowPushedTree || f == FlowDescribed
}

// PlanJSON is the fake workspace's `terraform show -json`: a plan that changes nothing (tier 1, cleared by policy when
// the checks pass) or one that updates an instance (tier 2, held for a person). The harness and a Terraform
// provider's adapter use the same function, so the change the harness registers is the one the provider computes.
func PlanJSON(changes bool) []byte {
	if changes {
		return planJSON([]planResource{instanceUpdate})
	}
	return planJSON(nil)
}

// PlanJSONFor is the fake workspace's `terraform show -json` for the terraform-plan change the harness handed the
// provider (ApplyRequest.Change): the resources its subject names, so the gate role's tier-3 plan (an IAM role) is
// computed back as tier 3. A change that is not a plan change gives the plan that changes nothing.
func PlanJSONFor(change json.RawMessage) []byte {
	var c struct {
		Subject struct {
			Resources []struct {
				Type string `json:"type"`
			} `json:"resources"`
		} `json:"subject"`
	}
	_ = json.Unmarshal(change, &c)
	var rs []planResource
	for _, r := range c.Subject.Resources {
		if r.Type == iamRoleCreate.typ {
			rs = append(rs, iamRoleCreate)
		} else {
			rs = append(rs, instanceUpdate)
		}
	}
	return planJSON(rs)
}

type planResource struct {
	typ, name, action string
	before, after     map[string]any
}

var (
	instanceUpdate = planResource{"aws_instance", "web", "update",
		map[string]any{"instance_type": "t3.small"}, map[string]any{"instance_type": "t3.medium"}}
	iamRoleCreate = planResource{"aws_iam_role", "deploy", "create", nil, map[string]any{"name": "conformance-deploy"}}
)

func planJSON(rs []planResource) []byte {
	rc := []any{}
	for _, r := range rs {
		rc = append(rc, map[string]any{"address": r.typ + "." + r.name, "mode": "managed", "type": r.typ, "name": r.name,
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change":        map[string]any{"actions": []string{r.action}, "before": r.before, "after": r.after}})
	}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.9.8", "resource_changes": rc})
	if err != nil {
		panic(err)
	}
	return raw
}

// TreeDigestOf is the manifest-tree digest of a stream of objects with the provider's own annotations (Info.Stamps)
// removed first: they are added after the digest is taken, so they are not part of it. The fake target of a
// pushed-tree provider uses it to say what it received.
func TreeDigestOf(content string, stamps []string) (string, error) {
	set := render.Set{}
	if err := render.Add(set, []byte(content)); err != nil {
		return "", err
	}
	if len(set) == 0 {
		return "", errors.New("no objects")
	}
	for _, d := range set {
		m, _ := d.Value.(map[string]any)
		md, _ := m["metadata"].(map[string]any)
		ann, ok := md["annotations"].(map[string]any)
		if !ok {
			continue
		}
		for _, k := range stamps {
			delete(ann, k)
		}
		if len(ann) == 0 {
			delete(md, "annotations")
		}
	}
	return render.TreeDigest(set), nil
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// digestFor is the digest the target reports for content in a flow.
func digestFor(flow string, stamps []string) func(string) string {
	if flow == FlowDescribed {
		return DescriptionRoot
	}
	if flow != FlowPushedTree {
		return sha256hex
	}
	return func(content string) string {
		d, err := TreeDigestOf(content, stamps)
		if err != nil {
			return "unreadable:" + sha256hex(content)
		}
		return d
	}
}

// parseChange reads a change request body the way the core does (the id of a plan change is the gate's own).
func parseChange(raw []byte) (gate.ChangeRequest, error) {
	v, err := pycompat.Decode(bytes.NewReader(raw))
	if err != nil {
		return gate.ChangeRequest{}, fmt.Errorf("the change is not JSON: %w", err)
	}
	return gate.ParseRequest(v)
}

// DescriptionRoot is the digest the fake target of a described provider reports for what it received: the merkle/1
// root of the change description, recomputed (not the root the description claims).
func DescriptionRoot(content string) string {
	bad := "unreadable:" + sha256hex(content)
	v, err := pycompat.Decode(bytes.NewReader([]byte(content)))
	if err != nil {
		return bad
	}
	d, err := describe.Parse(v)
	if err != nil {
		return bad
	}
	if computed, err := d.VerifyRoot(); err != nil || !computed {
		return bad
	}
	return d.Subject.Root
}
