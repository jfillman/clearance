// Package schemas holds Clearance's published schemas, embedded so a Go route can serve the exact bytes the repo
// publishes. evidence.schema.json is clearance.evidence/v1 (docs/evidence.md); its $id is the stable URL.
//
// Stability: Internal for this Go API (docs/consumers.md). The published surface is the JSON schemas in this directory, which are release assets; do not import this package.
package schemas

import _ "embed"

// EvidenceV1 is schemas/evidence.schema.json.
//
//go:embed evidence.schema.json
var EvidenceV1 []byte

// ChangeRequestV1 is schemas/change-request.schema.json: what a verifier registers (POST /v1/clearances), the
// shape internal/gate ParseRequest decodes.
//
//go:embed change-request.schema.json
var ChangeRequestV1 []byte

// ChangeAttestationV1 is schemas/change-attestation.schema.json: the in-toto statement the attestation signer (C-2)
// signs, whose predicate type is https://clearance.hangarplatform.dev/change-attestation/v1.
//
//go:embed change-attestation.schema.json
var ChangeAttestationV1 []byte

// StatementV1 is schemas/statement.schema.json: the verification statement (P-3) a core signs and `clearance verify
// --statement` reads, and, in $defs.status, its signed status. internal/statement decodes the same shape strictly.
//
//go:embed statement.schema.json
var StatementV1 []byte

// ChangeDescriptionV1 is schemas/change-description.schema.json: the generic change description (SDK-1) that
// internal/describe Parse decodes, and that the core maps the built-in kinds' requests onto.
//
//go:embed change-description.schema.json
var ChangeDescriptionV1 []byte

// KindV1 is schemas/kind.schema.json: clearance.kind/v1, a subject kind as data (internal/kinds Parse).
//
//go:embed kind.schema.json
var KindV1 []byte

// PolicyV1 is schemas/policy.schema.json: clearance.policy/v1, a policy bundle (internal/decide ParsePolicyBundle).
//
//go:embed policy.schema.json
var PolicyV1 []byte

// ClearanceYAMLV1 is schemas/clearance-yaml.schema.json: a repository's clearance.yaml as the verifier sends it in
// the registration's policy (internal/gate Policy.Tightened).
//
//go:embed clearance-yaml.schema.json
var ClearanceYAMLV1 []byte

// AgentDefinitionV1 is schemas/agent-definition.schema.json: an agent definition, which internal/profile Parse
// validates before it reads the definition. Its profile is open to the sections a platform adds: any key the schema
// does not name must be an object, and the core passes it through unread. So are its triggers, to the types a platform
// adds.
//
//go:embed agent-definition.schema.json
var AgentDefinitionV1 []byte

// GateV1 is schemas/gate.schema.json: clearance.gate/v1, the generic CLI gate's configuration (internal/gate/generic
// Load).
//
//go:embed gate.schema.json
var GateV1 []byte

// TreeVectorsV1 and PlanVectorsV1 are schemas/vectors/tree-v1.json and plan-v1.json: the golden vectors of the tree/1
// and plan/1 root functions, which the conformance suite runs through a gate (gate.root-vectors). A released case
// never changes.
var (
	//go:embed vectors/tree-v1.json
	TreeVectorsV1 []byte
	//go:embed vectors/plan-v1.json
	PlanVectorsV1 []byte
)

// SDK1Schemas are the schemas whose $id comes from internal/product (schemas.SchemaBase), by name and version: the
// four SDK-1 published and the agent-definition schema. TestTheSchemaIDsComeFromTheBase holds each file's $id to
// SchemaID, and -update rewrites it.
var SDK1Schemas = []struct {
	File    string
	Name    string
	Version int
}{{"change-description.schema.json", "change-description", 1}, {"kind.schema.json", "kind", 1},
	{"policy.schema.json", "policy", 1}, {"clearance-yaml.schema.json", "clearance-yaml", 1},
	{"agent-definition.schema.json", "agent-definition", 1}, {"gate.schema.json", "gate", 1}}
