package gate

import (
	"context"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/token"
)

// The change description (SDK-1, schemas/change-description.schema.json, docs/change-description.md): aliases of the
// core's own types, so a Description has the core's methods (Validate, VerifyRoot, ProveItem, Summarize,
// MarshalCanonical) and means what the core reads.
type (
	Description = describe.Description
	Subject     = describe.Subject
	Target      = describe.Target
	Item        = describe.Item
	Source      = describe.Source
	DescribedBy = describe.DescribedBy
	Inclusion   = describe.Inclusion
)

// Root functions and item ops, as the description names them.
const (
	RootMerkle1 = describe.RootMerkle1
	RootTree1   = describe.RootTree1
	RootPlan1   = describe.RootPlan1

	OpCreate  = describe.OpCreate
	OpUpdate  = describe.OpUpdate
	OpDelete  = describe.OpDelete
	OpReplace = describe.OpReplace
)

// The built-in kinds the core registers today (internal/kinds).
const (
	KindManifestTree  = "manifest-tree"
	KindTerraformPlan = "terraform-plan"
)

// The client's types the SDK's API uses: aliases of package client's, so the example and any gate need import only
// this package.
type (
	ClientOptions   = client.Options
	TokenSource     = client.TokenSource
	Change          = client.Change
	ClearanceAnswer = client.ClearanceAnswer
	TokenView       = client.TokenView
	SourcePeople    = client.SourcePeople
)

// Token and grant-feed types: aliases of the core's (internal/token).
type (
	// Claims are what a verified clearance token says.
	Claims = token.Claims
	// Feed is a verified grant feed; FeedOptions are what VerifyFeed checks it against (Issuer is filled from Config
	// when empty; Cluster is required).
	Feed        = token.Feed
	FeedOptions = token.FeedOptions
	// Envelope is a DSSE envelope: a token as Feed.Match takes it.
	Envelope = token.Envelope
)

// Gate is what a gate author writes (refinement 11): what the change is, and where it came from.
type Gate interface {
	// Describe is the change: its subject, target and items. A merkle/1 subject's root is the gate's to compute
	// (Root); tree/1 and plan/1 roots are the digests the gate holds.
	Describe(ctx context.Context) (Description, error)
	// Provenance is who proposed the change and what checked it.
	Provenance(ctx context.Context) (Provenance, error)
}

// Applier is optional: a Gate that also lands the change. Run calls Apply only when the change may land: cleared
// with a verified token, or allowed by the outage rule (Grant.Degraded).
type Applier interface {
	Apply(ctx context.Context, g Grant) error
}

// Provenance is what a registration says about where a change came from, beside its description.
type Provenance struct {
	// Proposer is the principal that proposed the change (user:<name>); required.
	Proposer string
	// ProposerKind is person (the default), agent, system or unknown (docs/gate.md, Proposer kinds).
	ProposerKind string
	// ProvenanceReason and UnvouchedCommits: only with ProposerKind unknown (docs/gate.md, Unvouched commits).
	ProvenanceReason string
	UnvouchedCommits []string
	// Source is the people behind the change: the source pull requests' authors and mergers and the promoter.
	Source *SourcePeople
	// Agent and TaskID name the agent and the run, when an agent proposed the change.
	Agent  string
	TaskID string
	// Checks are the verifier's check results (ci, provenance, render, admission: docs/gate.md); nil sends none.
	Checks map[string]string
	// ApplyPath is the apply path the gate declares (experimental; docs/cli-gate.md, The apply path):
	// github-environment, role-trust, admission or none; "" declares none.
	ApplyPath string
}

// Grant is what Apply gets: a cleared change and its verified token, or a change the outage rule let through.
type Grant struct {
	ChangeID string // "" when the change was never registered
	Tier     int    // the verified token's tier; when Degraded, the tier the core last gave (-1 when unknown)
	// Claims are the verified token's claims; nil when Degraded. For a manifest tree described without a pull request,
	// Claims.Subjects.Commit can be the head of the pull request that cleared the tree, not the commit described: apply
	// what was described, never a checkout of the token's commit.
	Claims *Claims
	// Token is the token as the core served it; nil when Degraded.
	Token *TokenView
	// Degraded is true when the core could not be reached and the outage rule allowed the change (allow-and-record):
	// a deploy.degraded report is in the outbox.
	Degraded bool
}

// Result is what Run decided.
type Result struct {
	// Change is the change as last seen from the core; nil when it was never registered.
	Change *Change
	// State is the change's final state (cleared, denied, expired, superseded, exception, degraded), or "" when the
	// outage rule decided.
	State string
	// Proceed says the change may land: cleared with a verified token, or allowed by the outage rule.
	Proceed bool
	// Grant is set when Proceed is.
	Grant *Grant
	// Applied says Apply ran and returned nil.
	Applied bool
}
