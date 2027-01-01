package client

import (
	"encoding/json"
	"time"
)

// The wire types mirror the core's Go types field for field (json name, omitempty, shape); types_test.go walks
// both by reflection and fails on any difference, so they cannot drift from the server. They are declared here
// rather than aliased so a caller links no policy engine or store code. Two deliberate narrowings:
//
//   - the core's exact-at-any-size integers (decide.Int) are int64 here: a caller that holds its budgets in int64
//     sends nothing larger, and a larger value in an answer fails decoding (fail closed);
//   - the gate's Python-isoformat timestamps (gate.PyTime) are strings, passed through as the core wrote them.

// Action names (EvaluationRequest.Action.Name).
const (
	ActionToolCall     = "tool.call"
	ActionModelCall    = "model.call"
	ActionSessionOpen  = "session.open"
	ActionSessionSpawn = "session.spawn"
)

// Resource types (EvaluationRequest.Resource.Type).
const (
	ResourceTool  = "tool"
	ResourceModel = "model"
	ResourceAgent = "agent"
)

// RecordKinds are the kinds POST /v1/records takes (server.RecordKinds).
var RecordKinds = []string{"session.open", "run.launch", "run.delete", "run.finish", "human.answer",
	"session.freeze", "session.end", "trigger.hold", "trigger.release", "tool.call", "deploy.outcome",
	"deploy.exception", "deploy.degraded", "federated.decision",
	"observation", "assessment", "resolution", "observation.health", "observation.verification",
	"grc.push", "grc.report", "deploy.readback"}

// A deploy.readback's closed lists (evidence revision 17): Readback.Status, ReadbackValue.Check and Readback.Reason.
const (
	ReadbackRan    = "ran"
	ReadbackFailed = "failed"

	ReadbackCheckValue    = "value"    // compared with the value that was cleared
	ReadbackCheckPresence = "presence" // only whether the field is there: the kind marks it sensitive

	ReadbackInventoryMissing          = "inventory-missing"
	ReadbackCommandFailed             = "command-failed"
	ReadbackOutputUnreadable          = "output-unreadable"
	ReadbackAppliedChangesUnavailable = "applied-changes-unavailable"
	ReadbackAppliedChangesIncomplete  = "applied-changes-incomplete"
	ReadbackTimeout                   = "timeout"
	ReadbackOther                     = "other"
)

// ReadbackReasons are every reason a failed readback carries.
var ReadbackReasons = []string{ReadbackInventoryMissing, ReadbackCommandFailed, ReadbackOutputUnreadable,
	ReadbackAppliedChangesUnavailable, ReadbackAppliedChangesIncomplete, ReadbackTimeout, ReadbackOther}

// MaxReadbackValues bounds Readback.Values.
const MaxReadbackValues = 2000

// CoverageUnavailable is a tool.call record's coverage: a T0 read the provider allowed while the core was
// unreachable (the outage policy), posted once it answers.
const CoverageUnavailable = "coverage-unavailable"

// EnforcementRecordOnly is ChangeRequest.Enforcement for a provider in record-only mode.
const EnforcementRecordOnly = "record-only"

// -- POST /access/v1/evaluation ------------------------------------------------------------------------------------

// EvaluationRequest is an AuthZEN 1.0 Access Evaluation (decide.EvaluationRequest; internal/decide's package doc
// describes every field).
type EvaluationRequest struct {
	Subject  Subject  `json:"subject"`
	Action   Action   `json:"action"`
	Resource Resource `json:"resource"`
	Context  Context  `json:"context"`
}

// Subject is the authenticated caller.
type Subject struct {
	Type       string            `json:"type"`
	ID         string            `json:"id"`
	Properties SubjectProperties `json:"properties"`
}

// SubjectProperties are what the caller's authenticator vouches for.
type SubjectProperties struct {
	Kind        string `json:"kind"`
	TierCeiling int    `json:"tier_ceiling"`
	ActingAs    string `json:"acting_as,omitempty"`
}

// Action is what the caller asks to do.
type Action struct {
	Name       string           `json:"name"`
	Properties ActionProperties `json:"properties"`
}

// ActionProperties are the action's arguments.
type ActionProperties struct {
	Args      json.RawMessage `json:"args,omitempty"`
	EstTokens *int64          `json:"est_tokens,omitempty"`
	Limits    json.RawMessage `json:"limits,omitempty"`
	TaskID    string          `json:"task_id,omitempty"`
	Trigger   string          `json:"trigger,omitempty"`
	// Run marks a session.open for a person's run (no limits, no trigger); Via names the delegate they acted
	// through, recorded as "opened to run via <delegate>".
	Run bool   `json:"run,omitempty"`
	Via string `json:"via,omitempty"`
}

// Resource is what the action is on.
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Context is the state the decision reads; the caller holds it.
type Context struct {
	Now          time.Time     `json:"now"`
	SessionID    string        `json:"session_id,omitempty"`
	Session      *SessionState `json:"session,omitempty"`
	Scope        *Scope        `json:"scope,omitempty"`
	Agent        *AgentDef     `json:"agent,omitempty"`
	NewSessionID string        `json:"new_session_id,omitempty"`
	Hold         *Hold         `json:"hold,omitempty"`
	Live         *SessionState `json:"live,omitempty"`
	Models       *Models       `json:"models,omitempty"`
}

// SessionState is a session as the caller holds it.
type SessionState struct {
	ID        string    `json:"id"`
	Principal string    `json:"principal"`
	Agent     string    `json:"agent"`
	TaskID    string    `json:"task_id"`
	ParentID  *string   `json:"parent_id"`
	Depth     int       `json:"depth"`
	Limits    Limits    `json:"limits"`
	Used      Budgets   `json:"used"`
	Reserved  Budgets   `json:"reserved"`
	ExpiresAt time.Time `json:"expires_at"`
	Closed    bool      `json:"closed"`
	Tripped   bool      `json:"tripped"`
	Denials   int       `json:"denials"`
}

// Limits is a session's limits (limits.Limits.as_dict's shape).
type Limits struct {
	TierCeiling string   `json:"tier_ceiling"`
	TTLMinutes  int64    `json:"ttl_minutes"`
	ToolCalls   int64    `json:"tool_calls"`
	GithubCalls int64    `json:"github_calls"`
	OpenPRs     int64    `json:"open_prs"`
	ModelTokens int64    `json:"model_tokens"`
	Children    int64    `json:"children"`
	Tools       []string `json:"tools"`
	Models      []string `json:"models"`
	Network     string   `json:"network"`
	Compute     string   `json:"compute"`
}

// Budgets are the five budget counters.
type Budgets struct {
	ToolCalls   int64 `json:"tool_calls"`
	GithubCalls int64 `json:"github_calls"`
	OpenPRs     int64 `json:"open_prs"`
	ModelTokens int64 `json:"model_tokens"`
	Children    int64 `json:"children"`
}

// Scope is what a session's definition allows beyond its limits.
type Scope struct {
	AgentKind  string          `json:"agent_kind"`
	DenyPaths  []string        `json:"deny_paths"`
	ReposAllow []string        `json:"repos_allow"`
	APIAllow   []string        `json:"api_allow"`
	FieldDeny  []string        `json:"field_deny"`
	FieldAllow []string        `json:"field_allow"`
	Profile    json.RawMessage `json:"profile,omitempty"`
}

// AgentDef is the part of an agent definition a session.open or session.spawn reads.
type AgentDef struct {
	Name           string  `json:"name"`
	Kind           string  `json:"kind"`
	IdentityType   string  `json:"identity_type"`
	ServiceAccount *string `json:"service_account"`
	Limits         Limits  `json:"limits"`
}

// Hold is an active hold on an agent's triggers.
type Hold struct {
	By     string    `json:"by"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

// Models is the deployment's model routing.
type Models struct {
	Routes []string `json:"routes"`
}

// ForeignRequest is a plain AuthZEN 1.0 Access Evaluation, as a gateway with no session state sends it from a provider
// registered with profile foreign (decide.ForeignRequest, GW-2; the contract's DecideForeignRequest). It is its own
// request model: EvaluationRequest is the native shape and is unchanged, and Client.EvaluateForeign sends this one.
// SubjectID, ActionName and, unless the action is an MCP protocol method, ResourceID are required: a request without
// them is an unparsable-request deny, not an error. Args is the call's arguments, a JSON object, in
// Action.Properties.Args (or Context.Args); nil sends none.
type ForeignRequest struct {
	Subject  ForeignSubject `json:"subject"`
	Action   ForeignAction  `json:"action"`
	Resource ForeignEntity  `json:"resource"`
	Context  ForeignArgs    `json:"context"`
}

// ForeignSubject is the agent's identity as the gateway verified it; Type is any string and is not read.
type ForeignSubject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ForeignEntity is the resource: for a tool call, the tool.
type ForeignEntity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ForeignAction is the action: tools/call (the MCP form) or tool.call, or an MCP protocol method.
type ForeignAction struct {
	Name       string      `json:"name"`
	Properties ForeignArgs `json:"properties"`
}

// ForeignArgs is where the call's arguments, and whether they are all there, may be sent. Gateway is
// context.gateway (any JSON value; the core records a short string and no rule reads it).
type ForeignArgs struct {
	Args          json.RawMessage `json:"args"`
	ArgsTruncated *bool           `json:"args_truncated"`
	Gateway       json.RawMessage `json:"gateway"`
}

// EvaluationResult is the evaluation's answer. Decision false is a deny, not an error. DecisionID is nil when the
// core did not record the decision (then no outcome is taken).
type EvaluationResult struct {
	Decision   bool            `json:"decision"`
	Context    DecisionContext `json:"context"`
	DecisionID *string         `json:"decision_id"`
	Record     *RecordRef      `json:"record,omitempty"`
	// TraceID is the W3C trace id of the request's traceparent header, echoed by the core (OC-1). Empty when the request
	// had no valid one. It is the caller's own claim.
	TraceID string `json:"trace_id,omitempty"`
}

// DecisionContext explains the decision and carries the spend the caller must apply.
type DecisionContext struct {
	Rule     string    `json:"rule,omitempty"`
	Reason   string    `json:"reason,omitempty"` // a foreign gateway's refusal code (profile foreign); never set for the native profile
	Name     string    `json:"name,omitempty"`
	Message  string    `json:"message"`
	Hint     string    `json:"hint,omitempty"`
	Tier     *int      `json:"tier"`
	Problems []Problem `json:"problems,omitempty"`
	Spend    Spend     `json:"spend"`
	Grant    *Grant    `json:"grant,omitempty"`
	Policy   PolicyRef `json:"policy"`
}

// Problem is one structured problem behind a decision.
type Problem struct {
	Pointer string `json:"pointer"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Spend is what the caller applies to the request's session when it acts on the decision.
type Spend struct {
	ToolCalls   int64    `json:"tool_calls,omitempty"`
	GithubCalls int64    `json:"github_calls,omitempty"`
	OpenPRs     int64    `json:"open_prs,omitempty"`
	Children    int64    `json:"children,omitempty"`
	Reserve     *Budgets `json:"reserve,omitempty"`
	Denial      bool     `json:"denial,omitempty"`
	Trip        string   `json:"trip,omitempty"`
	TripTree    string   `json:"trip_tree,omitempty"`
}

// Grant is the session an allowed session.open or session.spawn creates.
type Grant struct {
	Session   string    `json:"session"`
	TaskID    string    `json:"task_id"`
	Principal string    `json:"principal"`
	Agent     string    `json:"agent"`
	Parent    *string   `json:"parent"`
	Depth     int       `json:"depth"`
	Limits    Limits    `json:"limits"`
	ExpiresAt time.Time `json:"expires_at"`
	Deduped   bool      `json:"deduped,omitempty"`
}

// PolicyRef names the policy that decided: the core and bundle names, the digest over all of it, and each loaded
// policy bundle with its own version.
type PolicyRef struct {
	Bundle  string      `json:"bundle"`
	Version string      `json:"version"`
	Bundles []BundleRef `json:"bundles,omitempty"`
}

// BundleRef is one loaded policy bundle: its declared version, the digest of what was loaded, and the source
// documents it read.
type BundleRef struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Digest  string      `json:"digest"`
	Sources []SourceRef `json:"sources,omitempty"`
	// Status is "loaded", or "unavailable" while a source could not be read (Unavailable names which and why).
	Status      string          `json:"status"`
	Unavailable []SourceFailure `json:"unavailable,omitempty"`
}

// SourceFailure is a source a degraded bundle could not read.
type SourceFailure struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

// SourceRef is a source document a bundle read at load.
type SourceRef struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
	Digest  string `json:"digest"`
}

// RecordRef names a stored evidence record.
type RecordRef struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	// Duplicate: the provider's own event (source.event_id) was already recorded; this is that record's reference.
	Duplicate bool `json:"duplicate,omitempty"`
}

// -- POST /v1/decisions/{id}/outcome -------------------------------------------------------------------------------

// OutcomeRequest is what the caller saw when it acted on an allowed decision.
type OutcomeRequest struct {
	Result  string         `json:"result"`
	Effect  *Effect        `json:"effect,omitempty"`
	Receipt map[string]any `json:"receipt,omitempty"`
	// Refusal is a refusal the caller's handler made after the core allowed the call.
	Refusal *Refusal `json:"refusal,omitempty"`
	// ModelVersion is the model that answered a model call, as its provider named it (model.call only).
	ModelVersion *string `json:"model_version,omitempty"`
	// Usage is a model call's token usage and what the model proxy charged for it (model.call only).
	Usage *Usage `json:"usage,omitempty"`
}

// Usage is one model call's token usage: the provider's four kinds of token and charged_tokens, what the model
// proxy charged the session's budget for them.
type Usage struct {
	InputTokens              int64  `json:"input_tokens,omitempty"`
	OutputTokens             int64  `json:"output_tokens,omitempty"`
	CacheCreationInputTokens int64  `json:"cache_creation_input_tokens,omitempty"`
	CacheReadInputTokens     int64  `json:"cache_read_input_tokens,omitempty"`
	ChargedTokens            *int64 `json:"charged_tokens"`
}

// Preflight is the Preflight result of a run's definition: pass, fail or not-run.
type Preflight struct {
	Result     string `json:"result"`
	Definition string `json:"definition,omitempty"`
	Cases      *int64 `json:"cases,omitempty"`
}

// Cost is a run's usage summary when it ends (run.finish only).
type Cost struct {
	ChargedTokens            *int64 `json:"charged_tokens"`
	InputTokens              int64  `json:"input_tokens,omitempty"`
	OutputTokens             int64  `json:"output_tokens,omitempty"`
	CacheCreationInputTokens int64  `json:"cache_creation_input_tokens,omitempty"`
	CacheReadInputTokens     int64  `json:"cache_read_input_tokens,omitempty"`
	ModelCalls               int64  `json:"model_calls,omitempty"`
	ToolCalls                int64  `json:"tool_calls,omitempty"`
	WallSeconds              int64  `json:"wall_seconds,omitempty"`
	Compute                  string `json:"compute,omitempty"`
}

// Refusal is a handler's refusal: its rule id and message.
type Refusal struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// Effect is a write's receipt (a pull request's repo, pr, commit, branch and paths). Merge "person" with NeedsPerson marks a
// pull request only a person may merge, and the paths that need one: set by the tool that opened it, read by the agent-scope
// verdict (needs-person).
type Effect struct {
	Repo        string   `json:"repo,omitempty"`
	PR          int64    `json:"pr,omitempty"`
	Commit      string   `json:"commit,omitempty"`
	Branch      string   `json:"branch,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Merge       string   `json:"merge,omitempty"`
	NeedsPerson []string `json:"needsPerson,omitempty"`
}

// -- POST /v1/records ----------------------------------------------------------------------------------------------

// RecordRequest is a provider's own record. Provider empty is Options.Provider.
type RecordRequest struct {
	Provider string        `json:"provider"`
	Kind     string        `json:"kind"`
	Record   ProviderEvent `json:"record"`
}

// ProviderEvent is the fields a provider may report; every one is claimed.
type ProviderEvent struct {
	TaskID      *string        `json:"task_id,omitempty"`
	Session     *string        `json:"session,omitempty"`
	Parent      *string        `json:"parent,omitempty"`
	Principal   *string        `json:"principal,omitempty"`
	Agent       *string        `json:"agent,omitempty"`
	Tool        *string        `json:"tool,omitempty"` // tool.call records only: the tool that was called
	Target      *string        `json:"target,omitempty"`
	App         *string        `json:"app,omitempty"`
	Decision    *string        `json:"decision,omitempty"`
	Rule        *string        `json:"rule,omitempty"`
	Tier        *int           `json:"tier,omitempty"`
	ArgsSHA256  *string        `json:"args_sha256,omitempty"`
	Result      *string        `json:"result,omitempty"`
	Reason      *string        `json:"reason,omitempty"`
	Intent      *string        `json:"intent,omitempty"`
	Coverage    *string        `json:"coverage,omitempty"`
	Subject     map[string]any `json:"subject,omitempty"`
	Initiator   map[string]any `json:"initiator,omitempty"`
	Source      map[string]any `json:"source,omitempty"`
	Destination map[string]any `json:"destination,omitempty"`
	Change      map[string]any `json:"change,omitempty"`
	// Release is {id}: the release a deploy.outcome belongs to (G-ARGO-6), copied into the change's attestation.
	Release map[string]any `json:"release,omitempty"`
	Effect  map[string]any `json:"effect,omitempty"`
	Outcome map[string]any `json:"outcome,omitempty"`
	// Exception is a deploy.exception's {kind, objects, addresses, actor, expected, observed, state, detected_at,
	// detail}; Outage a deploy.degraded's {from, to} (docs/gate.md).
	Exception map[string]any `json:"exception,omitempty"`
	Outage    map[string]any `json:"outage,omitempty"`
	// ModelVersion, Preflight: a run's records (session.open, run.launch, run.finish, run.delete). Cost: run.finish.
	ModelVersion *string    `json:"model_version,omitempty"`
	Preflight    *Preflight `json:"preflight,omitempty"`
	Cost         *Cost      `json:"cost,omitempty"`

	// The observation kinds' fields (clearance.evidence/v1.1, docs/evidence.md "Observations"): observation,
	// assessment, resolution and observation.health, for a provider registered for them.
	Scope       *string        `json:"scope,omitempty"`
	Resource    map[string]any `json:"resource,omitempty"`
	Actor       map[string]any `json:"actor,omitempty"`
	Action      map[string]any `json:"action,omitempty"`
	StateChange map[string]any `json:"state_change,omitempty"`
	Correlation map[string]any `json:"correlation,omitempty"`
	Integrity   map[string]any `json:"integrity,omitempty"`
	Times       map[string]any `json:"times,omitempty"`
	Health      map[string]any `json:"health,omitempty"`
	About       map[string]any `json:"about,omitempty"`
	RuleSet     map[string]any `json:"rule_set,omitempty"`
	Attribution map[string]any `json:"attribution,omitempty"`
	Resolution  map[string]any `json:"resolution,omitempty"`
	// Verification is an observation.verification's {method, verified, reference?}: a feed's later proof that the
	// observation About names was delivered unaltered.
	Verification map[string]any `json:"verification,omitempty"`

	// Readback is a deploy.readback's: what the gate's readback checked after the apply.
	Readback *Readback `json:"readback,omitempty"`
}

// Readback is what a gate's readback checked (evidence revision 17). It has no member for a value, a digest or text of
// the gate's own. At is when the gate read the target, in UTC and whole seconds (2026-01-02T15:04:05Z). Values are the
// values it compared, and only those: a value that is not listed was not checked. A failed readback has a Reason and
// no Values. Truncated says the list was cut.
type Readback struct {
	Status    string          `json:"status"`
	At        string          `json:"at"`
	Values    []ReadbackValue `json:"values,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// ReadbackValue is one value a readback checked: a field (a JSON pointer) of an item of the change, how it was checked
// and whether it matched. Matched is required.
type ReadbackValue struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Pointer string `json:"pointer"`
	Check   string `json:"check"`
	Matched *bool  `json:"matched"`
}

// String is a pointer to s, for ProviderEvent's optional fields.
func String(s string) *string { return &s }

// -- PUT /v1/targets/{source} --------------------------------------------------------------------------------------

// TargetsRequest is every target one source declares (the Map's registry): it replaces the set the core holds for that
// source. Targets nil is sent as [] (withdraw everything the source declared).
type TargetsRequest struct {
	Targets []Target `json:"targets"`
}

// Target is one declared target: what it is, where it belongs, the coverage scope its observations arrive under, the
// gates that guard it and the observers that watch it.
type Target struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"` // k8s-namespace, k8s-cluster, aws-account, github-environment or other
	Group string `json:"group"`
	Env   string `json:"env,omitempty"`
	App   string `json:"app,omitempty"`
	Owner string `json:"owner,omitempty"`
	// Registry is the target's registry tier, a lower-case name.
	Registry  string           `json:"registry,omitempty"`
	Scope     string           `json:"scope,omitempty"`
	Gates     []TargetGate     `json:"gates"`
	Observers []TargetObserver `json:"observers"`
}

// TargetGate is a gate that guards a target: its type, its instance (the name its records carry) and its mode
// (enforce or flag).
type TargetGate struct {
	Type     string `json:"type"`
	Instance string `json:"instance"`
	Mode     string `json:"mode"`
}

// TargetObserver is an observer that watches a target: its provider and the source its health records carry.
type TargetObserver struct {
	Provider string `json:"provider"`
	Source   string `json:"source"`
}

// TargetsResult is what a publish did: the set's digest, how many targets it declares, whether it differs from what the
// core held (a change is one targets.load record, whose seq is Seq).
type TargetsResult struct {
	Source  string `json:"source"`
	Digest  string `json:"digest"`
	Targets int    `json:"targets"`
	Changed bool   `json:"changed"`
	Seq     *int64 `json:"seq"`
}

// -- PUT /v1/protection/{cluster} ---------------------------------------------------------------------------------

// ProtectedPair is one app and environment an agent reports as protected.
type ProtectedPair struct {
	App string `json:"app"`
	Env string `json:"env"`
}

// ProtectionRequest is a cluster agent's whole set of protected pairs. Pairs nil is sent as [] (withdraw every pair).
// Reason is free text the core records as claimed (an opt-out says which Application).
type ProtectionRequest struct {
	Pairs  []ProtectedPair `json:"pairs"`
	Reason string          `json:"reason,omitempty"`
	// Seq is the report's number, which only goes up per cluster: the core refuses a lower or equal one that carries a
	// different set (an old or replayed report cannot replace a newer one). 0: not numbered.
	Seq int64 `json:"seq,omitempty"`
	// Exempted are the pairs the report removes because a gate exemption released their Application. The core refuses
	// (409) a pair whose environment its CLEARANCE_PROTECTED_ENVIRONMENTS protects. Empty: none.
	Exempted []ProtectedPair `json:"exempted,omitempty"`
}

// ProtectionResult is what a report did: the digest of the set the core now holds, whether it differs from the last
// (a change is one protection.report record, whose seq is Seq), the pairs it added and removed, and which removed pairs
// CLEARANCE_PROTECTED_ENVIRONMENTS still protects.
type ProtectionResult struct {
	Cluster       string          `json:"cluster"`
	Digest        string          `json:"digest"`
	Pairs         int             `json:"pairs"`
	Changed       bool            `json:"changed"`
	Seq           *int64          `json:"seq"`
	HeldSeq       int64           `json:"held_seq"`
	Added         []ProtectedPair `json:"added"`
	Removed       []ProtectedPair `json:"removed"`
	StaticRemoved []ProtectedPair `json:"static_removed"`
}

// -- PUT /v1/grant-reports/{cluster} ------------------------------------------------------------------------------

// GrantReportRequest is the change ids a cluster's active grants list (the whole set; nil is sent as []).
//
// InUse says of the changes in the last answer's Asked whether the cluster still uses them. Set it in every report, empty when
// there is nothing to say: that tells the core that this reporter answers. nil is not sent, and the core then asks nothing. A core
// from before the field refuses it with a 400.
type GrantReportRequest struct {
	Changes []string        `json:"changes"`
	InUse   map[string]bool `json:"in_use,omitzero"`
}

// GrantReportResult is what a report did: how many reported changes the core took, the cluster's cleared changes no
// report lists yet (Pending) and how many of its changes are held for people (Holding). Asked are the superseded changes whose use
// the core does not know: look for their tree on the live objects, and send the report again with InUse.
type GrantReportResult struct {
	Cluster string   `json:"cluster"`
	Granted int      `json:"granted"`
	Pending []string `json:"pending"`
	Holding int      `json:"holding"`
	Asked   []string `json:"asked,omitempty"`
}

// -- PUT /v1/definitions -------------------------------------------------------------------------------------------

// DefinitionsRequest is the provider's whole set of cluster-pinned agent definitions. Provider empty is
// Options.Provider. Pins nil is sent as [] (unpin everything).
type DefinitionsRequest struct {
	Provider string             `json:"provider"`
	Pins     []PinnedDefinition `json:"pins"`
	Rejected []RejectedPin      `json:"rejected,omitempty"`
	// Bundled are the definitions that ship with the provider itself. nil keeps the set the core holds for the
	// provider; an empty slice clears it. A core older than this field refuses the request (400, unknown field).
	Bundled []ProvidedDefinition `json:"bundled,omitempty"`
}

// MarshalJSON keeps an empty non-nil Bundled on the wire as [] (which clears the provider's set); omitempty alone
// would drop it, and the core would read it as absent (keep).
func (r DefinitionsRequest) MarshalJSON() ([]byte, error) {
	type plain DefinitionsRequest
	if r.Bundled != nil && len(r.Bundled) == 0 {
		return json.Marshal(struct {
			plain
			Bundled []ProvidedDefinition `json:"bundled"`
		}{plain(r), r.Bundled})
	}
	return json.Marshal(plain(r))
}

// ProvidedDefinition is one definition that ships with the provider: its name, the provider build it ships in and
// its document.
type ProvidedDefinition struct {
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Doc     map[string]any `json:"doc"`
}

// PinnedDefinition is one fetched pin: its source, its Agent XR's spec.owner and the file's document.
type PinnedDefinition struct {
	Source PinSource      `json:"source"`
	Owner  string         `json:"owner"`
	Doc    map[string]any `json:"doc"`
}

// PinSource is where a pin came from.
type PinSource struct {
	Repo      *string `json:"repo,omitempty"`
	Path      *string `json:"path,omitempty"`
	Commit    *string `json:"commit,omitempty"`
	Namespace *string `json:"namespace,omitempty"`
	XR        *string `json:"xr,omitempty"`
	LoadedAt  *string `json:"loaded_at,omitempty"`
}

// RejectedPin is a pin the provider could not load, and why.
type RejectedPin struct {
	Name   string    `json:"name"`
	Source PinSource `json:"source"`
	Reason string    `json:"reason"`
}

// DefinitionsResult is what a publish changed.
type DefinitionsResult struct {
	Added    []string       `json:"added"`
	Changed  []string       `json:"changed"`
	Removed  []string       `json:"removed"`
	Rejected []RejectedView `json:"rejected"`
	Cleared  []RejectedView `json:"cleared"`
	Cluster  int            `json:"cluster"`
	Provided int            `json:"provided,omitempty"`
}

// RejectedView is a rejection as the core keeps it.
type RejectedView struct {
	Name   string     `json:"name"`
	Source SourceView `json:"source"`
	Reason string     `json:"reason"`
}

// SourceView is a pin's source as the core keeps it, with its one-line pin.
type SourceView struct {
	Kind      string  `json:"kind"`
	Repo      *string `json:"repo,omitempty"`
	Path      *string `json:"path,omitempty"`
	Commit    *string `json:"commit,omitempty"`
	Namespace *string `json:"namespace,omitempty"`
	XR        *string `json:"xr,omitempty"`
	LoadedAt  *string `json:"loaded_at,omitempty"`
	Provider  *string `json:"provider,omitempty"`
	Version   *string `json:"version,omitempty"`
	Pin       string  `json:"pin"`
}

// -- the deployment gate -------------------------------------------------------------------------------------------

// ChangeRequest is what a verifier registers (POST /v1/clearances; docs/gate.md). Its keys are the gate's
// camelCase ones; the core refuses an unknown key.
type ChangeRequest struct {
	App          string `json:"app"`
	Env          string `json:"env"`
	Cluster      string `json:"cluster"`
	Repo         string `json:"repo"`
	PR           int64  `json:"pr"`
	Head         string `json:"head"`
	Base         string `json:"base,omitempty"`
	Proposer     string `json:"proposer"`
	ProposerKind string `json:"proposerKind,omitempty"`
	// ProvenanceReason says why ProposerKind is "unknown" (sent only with it; docs/gate.md, Unvouched commits):
	// "unvouched-commits" (every pull request the change carries is accounted for, but it also carries commits no
	// merged pull request contains: a direct push, a merge made outside a PR) holds the change at tier 3 for two
	// people; "unrecorded-agent" (it looks like an agent's work and Clearance has no record of an agent opening it), or
	// no reason at all, denies it (DG-PROVENANCE). UnvouchedCommits are those commits (40-hex, 1 to 250, distinct),
	// required with "unvouched-commits" and refused without it.
	ProvenanceReason string   `json:"provenanceReason,omitempty"`
	UnvouchedCommits []string `json:"unvouchedCommits,omitempty"`
	// Source is the people behind the change (docs/gate.md, The people behind a change): the source pull requests'
	// authors and mergers and the promoter. The set only grows: a re-registration adds to it, and a shorter or absent set changes
	// nothing (docs/gate.md).
	Source    *SourcePeople `json:"source,omitempty"`
	Owner     string        `json:"owner,omitempty"`
	Protected bool          `json:"protected"`
	// Enforcement is "record-only" for a provider in record-only mode: Clearance classifies the change and records what it
	// would have decided, and opens nothing. Empty (omitted) is the default, enforce.
	Enforcement  string            `json:"enforcement,omitempty"`
	TreeDigest   string            `json:"treeDigest"`
	Paths        []string          `json:"paths"`
	LinesChanged int64             `json:"linesChanged"`
	Objects      []ObjectChange    `json:"objects"`
	Checks       map[string]string `json:"checks"`
	Policy       map[string]any    `json:"policy,omitempty"`
	PolicyCommit string            `json:"policyCommit,omitempty"`
	Admission    *Admission        `json:"admission,omitempty"`
	Agent        *string           `json:"agent,omitempty"`
	TaskID       *string           `json:"taskId,omitempty"`
	Definition   map[string]any    `json:"definition,omitempty"`
	// Subject is a saved Terraform plan (G-TF-1); with it, Cluster and TreeDigest may be empty and Objects is an
	// empty list (not nil: the core refuses "objects": null).
	Subject *PlanSubject `json:"subject,omitempty"`
	// Description is a change of a kind loaded from a signed pack (SDK-2): the description binds it, so the request
	// carries no subject, objects or definition, and treeDigest is left out of the JSON (the core refuses the key
	// beside a description). App, Env, Cluster, Repo, PR, Head and Base must be the description's target and source
	// (they are sent, so an empty one is refused unless the description's is empty too).
	Description *ChangeDescription `json:"description,omitempty"`
	// ApplyPath is the apply path the provider declares (experimental): github-environment, role-trust, admission or
	// none; empty sends none. The core records it with what it found, and refuses DG-APPLY-PATH where the target
	// requires a verified path at tier 2 and above.
	ApplyPath string `json:"applyPath,omitempty"`
}

// MarshalJSON is the request as the core reads it: with a Description, the treeDigest key is left out.
func (r ChangeRequest) MarshalJSON() ([]byte, error) {
	type plain ChangeRequest
	raw, err := json.Marshal(plain(r))
	if err != nil || r.Description == nil {
		return raw, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	delete(m, "treeDigest")
	return json.Marshal(m)
}

// BehindPerson is a person added to a change's excluded set after its first registration (Role: proposer or promoter).
type BehindPerson struct {
	Role   string `json:"role"`
	Person string `json:"person"`
}

// SourcePeople is request.source: the openers of the source pull requests a release bundles, the people who merged
// them and the promoter, each a principal (user:<name>, as proposer). At most 64 authors and 64 mergers, no
// duplicates. None of them, nor the proposer, can clear the change.
type SourcePeople struct {
	Authors  []string `json:"authors,omitempty"`
	Mergers  []string `json:"mergers,omitempty"`
	Promoter string   `json:"promoter,omitempty"`
}

// PlanSubject is a terraform-plan change's subject as a verifier sends it (schemas/change-request.schema.json):
// the saved plan's digests, its workspace and versions, the summary and every resource change. Digests are sha256
// (bare hex or "sha256:"); a variable's value is never sent, only the variable set's hash.
type PlanSubject struct {
	Kind              string         `json:"kind"` // terraform-plan
	PlanDigest        string         `json:"planDigest"`
	PlanJSONDigest    string         `json:"planJsonDigest"`
	Workspace         PlanWorkspace  `json:"workspace"`
	Versions          PlanVersions   `json:"versions"`
	Summary           PlanSummary    `json:"summary"`
	Targeted          bool           `json:"targeted"`
	VariableSetDigest string         `json:"variableSetDigest"`
	Resources         []PlanResource `json:"resources"`
}

// PlanWorkspace is a Terraform workspace: backend type, state key, workspace name.
type PlanWorkspace struct {
	Backend string `json:"backend"`
	Key     string `json:"key"`
	Name    string `json:"name"`
}

// PlanVersions are Terraform's version and each provider's (source address to version).
type PlanVersions struct {
	Terraform string            `json:"terraform"`
	Providers map[string]string `json:"providers"`
}

// PlanSummary is the plan's counts and the addresses it destroys; the core checks it against the resources.
type PlanSummary struct {
	Create             int64    `json:"create"`
	Update             int64    `json:"update"`
	Replace            int64    `json:"replace"`
	Destroy            int64    `json:"destroy"`
	DestroyedAddresses []string `json:"destroyedAddresses,omitempty"`
}

// PlanResource is one resource change: address, type, actions, the changed attributes' JSON pointers and Terraform's
// action_reason.
type PlanResource struct {
	Address      string   `json:"address"`
	Type         string   `json:"type"`
	Actions      []string `json:"actions"`
	Fields       []string `json:"fields,omitempty"`
	ActionReason string   `json:"actionReason,omitempty"`
}

// ChangeSubject is what a change on record binds to: kind manifest-tree, definition or terraform-plan, its digests
// (sha256, gitCommit; planJson and variableSet for a plan) and, for a plan, the request's subject.
type ChangeSubject struct {
	Kind              string            `json:"kind"`
	Name              string            `json:"name,omitempty"`
	Digests           map[string]string `json:"digests"`
	Flags             []string          `json:"flags,omitempty"`
	PlanDigest        string            `json:"planDigest,omitempty"`
	PlanJSONDigest    string            `json:"planJsonDigest,omitempty"`
	Workspace         *PlanWorkspace    `json:"workspace,omitempty"`
	Versions          *PlanVersions     `json:"versions,omitempty"`
	Summary           *PlanSummary      `json:"summary,omitempty"`
	Targeted          *bool             `json:"targeted,omitempty"`
	VariableSetDigest string            `json:"variableSetDigest,omitempty"`
	Resources         []PlanResource    `json:"resources,omitempty"`
}

// Admission is a verifier's offline admission result for a change's rendered tree (docs/gate.md "The policy in
// the record"): the engine and version (kyverno/1.19.0), the verdict (pass, warn, fail, skipped, error), the rule
// set it ran (<repo>//<path>@<commit>) and the blocking and warning finding counts.
type Admission struct {
	Engine  string `json:"engine"`
	Verdict string `json:"verdict"`
	Bundle  string `json:"bundle,omitempty"`
	Deny    int64  `json:"deny"`
	Warn    int64  `json:"warn"`
}

// ObjectChange is one Kubernetes object a change touches.
type ObjectChange struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Namespace  string   `json:"namespace"`
	Name       string   `json:"name"`
	Op         string   `json:"op"`
	Fields     []string `json:"fields"`
	Images     []string `json:"images"`
	Digest     string   `json:"digest"`
	// Values are the old and new value of each model field of an updated InferenceService, when the verifier sent them.
	Values []FieldValue `json:"values,omitempty"`
}

// FieldValue is a field's value before and after a change; Field is its JSON pointer.
type FieldValue struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// Change is a change on record.
type Change struct {
	ID           string `json:"id"`
	App          string `json:"app"`
	Env          string `json:"env"`
	Cluster      string `json:"cluster"`
	Repo         string `json:"repo"`
	PR           int64  `json:"pr"`
	Head         string `json:"head"`
	Base         string `json:"base"`
	Proposer     string `json:"proposer"`
	ProposerKind string `json:"proposer_kind"`
	// Enforcement is "record-only" on the answer to a record-only registration: State and Tier are what the change
	// would have had, and no change was opened.
	Enforcement string  `json:"enforcement,omitempty"`
	Agent       *string `json:"agent"`
	TaskID      *string `json:"task_id"`
	// Source is the people behind the change as registered; nil for a change registered without them.
	Source *SourcePeople `json:"source,omitempty"`
	// AlsoBehind is who else is excluded from clearing it, added after the first registration. PeopleNotes counts the
	// deploy.people records and RefusalNotes the deploy.refuse records written for the change, each bounded apart.
	AlsoBehind       []BehindPerson    `json:"also_behind,omitempty"`
	PeopleNotes      int               `json:"people_notes,omitempty"`
	RefusalNotes     int               `json:"refusal_notes,omitempty"`
	Owner            string            `json:"owner"`
	Protected        bool              `json:"protected"`
	TreeDigest       string            `json:"tree_digest"`
	Subject          *ChangeSubject    `json:"subject"`
	Paths            []string          `json:"paths"`
	LinesChanged     int64             `json:"lines_changed"`
	Objects          []ObjectChange    `json:"objects"`
	Checks           map[string]string `json:"checks"`
	PolicyVersion    string            `json:"policy_version"`
	RepoPolicyDigest *string           `json:"repo_policy_digest"`
	PolicyRef        string            `json:"policy_ref,omitempty"`
	Admission        *Admission        `json:"admission,omitempty"`
	Tier             int               `json:"tier"`
	Reasons          []Reason          `json:"reasons"`
	Requirement      *Requirement      `json:"requirement"`
	State            string            `json:"state"`
	CreatedAt        string            `json:"created_at"`
	UpdatedAt        string            `json:"updated_at"`
	ExpiresAt        string            `json:"expires_at"`
	RegisteredBy     string            `json:"registered_by"`
	Approvals        []Approval        `json:"approvals"`
	ClearedBy        *string           `json:"cleared_by"`
	DecidedAt        *string           `json:"decided_at"`
	DenyReason       *string           `json:"deny_reason"`
	DeniedBy         *string           `json:"denied_by"`
	SupersededBy     *string           `json:"superseded_by"`
	Deployments      []Deployment      `json:"deployments"`
	Outcome          *ChangeOutcome    `json:"outcome,omitempty"`
	Target           string            `json:"target"`
	ObjectsCount     int               `json:"objects_count"`
	PathsCount       int               `json:"paths_count"`
	// Outage is allow-and-record or hold: what a provider does with the change while the core is unreachable.
	Outage string `json:"outage,omitempty"`
	// OperationalClass is what the change does, apart from its tier (I-1): one or more of availability, privilege,
	// data-integrity, security-boundary, credential-exposure, or ["none"]; ClassMapping is the mapping version.
	OperationalClass []string `json:"operational_class,omitempty"`
	ClassMapping     string   `json:"class_mapping,omitempty"`
	// Ended is the record that moved the change to degraded or exception.
	Ended *Ended `json:"ended,omitempty"`
	// EvidenceWait is set while an approved tier 3 change waits for evidence to be checkpointed (C-3).
	EvidenceWait *EvidenceWait `json:"evidence_wait,omitempty"`
	// Kind names the change's subject kind as its records do: name, and for a kind loaded from a signed pack the
	// kind's version and the pack's digest (both empty for a built-in kind). Absent on a definition release and on
	// changes registered before it was added.
	Kind *KindRef `json:"kind,omitempty"`
	// Description is the change description of a change of a kind loaded from a pack, as registered.
	Description *ChangeDescription `json:"description,omitempty"`
	// Firing are the kind's rules that fired on such a change, with the operational classes they name.
	Firing []KindFiring `json:"firing,omitempty"`
	// ApplyPath is the apply path the registration declared and what the core found of it (experimental). Absent
	// when none was declared.
	ApplyPath *ApplyPath `json:"apply_path,omitempty"`
}

// ApplyPath is a declared apply path as the core found it: Declared (github-environment, role-trust, admission,
// none), Status (claimed, failed or none; verified is reserved), the GitHub environment the check read and why.
type ApplyPath struct {
	Declared    string `json:"declared"`
	Status      string `json:"status"`
	Environment string `json:"environment,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// RegisteredChange is a registration's answer (gate.RegisteredChange): the change and, while it is cleared, its live
// clearance token. Token is nil when the change is not cleared, the core has no signing key, or the core predates it.
type RegisteredChange struct {
	Change
	Token *TokenView `json:"token,omitempty"`
	// Render is a signed render statement (internal/token.Render) for a cleared manifest tree that has no live token: it may
	// be rendered. It is not a clearance token; never apply or grant anything on it.
	Render *Envelope `json:"render,omitempty"`
}

// KindRef names a subject kind and, for one loaded from a signed pack, its version and the pack's digest.
type KindRef struct {
	Name        string `json:"name"`
	PackVersion string `json:"pack_version"`
	PackDigest  string `json:"pack_digest"`
}

// KindFiring is one rule of a subject kind that fired: the rule, what it fired on, the tier it set, its operational
// classes, its reason and, when the rule could not be evaluated (it then raises to tier 3), the error.
type KindFiring struct {
	Rule    string   `json:"rule"`
	Subject string   `json:"subject"`
	Tier    int      `json:"tier"`
	Class   []string `json:"class,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// ChangeDescription is a change description (schemas/change-description.schema.json).
type ChangeDescription struct {
	Subject     DescriptionSubject `json:"subject"`
	Target      DescriptionTarget  `json:"target"`
	Items       []DescriptionItem  `json:"items"`
	Source      DescriptionSource  `json:"source"`
	DescribedBy DescribedBy        `json:"describedBy"`
}

// DescriptionSubject is what a described change binds to: its kind and version, the root function and the root, and
// the change-level facts.
type DescriptionSubject struct {
	Kind    string         `json:"kind"`
	Version int            `json:"version"`
	RootFn  string         `json:"rootFn"`
	Root    string         `json:"root"`
	Facts   map[string]any `json:"facts,omitempty"`
}

// DescriptionTarget is where a described change lands.
type DescriptionTarget struct {
	Scope       string `json:"scope"`
	Environment string `json:"environment"`
	App         string `json:"app,omitempty"`
}

// DescriptionItem is one thing a described change creates, updates, deletes or replaces.
type DescriptionItem struct {
	Type   string         `json:"type"`
	ID     string         `json:"id"`
	Op     string         `json:"op"`
	Fields []string       `json:"fields,omitempty"`
	Attrs  map[string]any `json:"attrs,omitempty"`
	Hash   string         `json:"hash,omitempty"`
	// ValueDigests are the declared fields' after-values (SDK-11): JSON pointer to bare hex sha256, or "present" for
	// a sensitive field.
	ValueDigests map[string]string `json:"valueDigests,omitempty"`
}

// AppliedChanges is GET /v1/clearances?applied=true's answer (SDK-11, D-12): a target's changes recorded applied in a
// window, in the order of their outcome records, and whether that is all of them.
type AppliedChanges struct {
	Items    []Change `json:"items"`
	Complete bool     `json:"complete"`
}

// DescriptionSource is where a described change came from.
type DescriptionSource struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
	Base   string `json:"base,omitempty"`
	PR     int64  `json:"pr,omitempty"`
}

// DescribedBy names what described a change: the provider and its version.
type DescribedBy struct {
	Provider string `json:"provider"`
	Version  string `json:"version,omitempty"`
}

// EvidenceWait says why an approved tier 3 change is still holding: the evidence ledger cannot checkpoint.
type EvidenceWait struct {
	Since     string `json:"since"`
	Assurance string `json:"assurance"` // waiting-for-checkpoint
	Reason    string `json:"reason"`
}

// Ended names the provider record that took a change out of the main path.
type Ended struct {
	Seq  int64  `json:"seq"`
	Tool string `json:"tool"`
	Kind string `json:"kind,omitempty"`
}

// Reason is one classification reason of a change.
type Reason struct {
	Subject string `json:"subject"`
	Rule    string `json:"rule"`
	Tier    int    `json:"tier"`
}

// Requirement is who must clear a change.
type Requirement struct {
	Owner         int      `json:"owner"`
	Outside       int      `json:"outside"`
	OwnerGroup    string   `json:"ownerGroup"`
	OutsideGroups []string `json:"outsideGroups"`
}

// Approval is one person's clearance.
type Approval struct {
	Person string  `json:"person"`
	Via    *string `json:"via"`
	Role   string  `json:"role"`
	At     string  `json:"at"`
	// Sub and Iss name the person at their identity provider ("delegate:<delegate>" as Iss through a delegate).
	Sub string `json:"sub,omitempty"`
	Iss string `json:"iss,omitempty"`
	// Kind is "person" once the clear route checked the approver is a person, not automation (GATE-APPROVER-001).
	Kind string `json:"kind,omitempty"`
	// Session is a digest of the approver's session at their identity provider, when the token carried one.
	Session string `json:"session,omitempty"`
	// SetAside is why the approval no longer counts (the person is behind the change since they approved); empty when it counts.
	SetAside string `json:"set_aside,omitempty"`
	// OwnChangeCheck is whether the core could compare the approver's name with the people behind the change: compared,
	// not-comparable or no-person. compared does not say that they are different people. Empty from an older core, and on an
	// approval an older core recorded.
	OwnChangeCheck string `json:"own_change_check,omitempty"`
}

// Deployment is a GitHub Actions deployment waiting on a change.
type Deployment struct {
	RunID        int64   `json:"run_id"`
	Environment  string  `json:"environment"`
	Installation string  `json:"installation"`
	CallbackURL  string  `json:"callback_url"`
	RequestedAt  string  `json:"requested_at"`
	Answer       *string `json:"answer"`
	AnsweredAt   *string `json:"answered_at"`
	Delivered    bool    `json:"delivered"`
	DeliveredAt  *string `json:"delivered_at"`
}

// Decided is a clear's or a deny's answer: the change and the seq of the record that recorded the person's act.
type Decided struct {
	Change
	AuditSeq int64 `json:"audit_seq"`
}

// -- POST /v1/clearances/{change_id}/outcome ----------------------------------------------------------------------

// AppliedChange is one resource a Terraform apply acted on, from its JSON log (gate.AppliedChange): the address, the
// action (gate.ApplyActions) and, when the log says, complete or errored.
type AppliedChange struct {
	Address string `json:"address"`
	Action  string `json:"action"`
	Status  string `json:"status,omitempty"`
}

// ChangeOutcomeRequest is what a terraform-plan change's apply did (gate.OutcomeRequest): whether it ran, the sha256
// of the saved plan file applied, the resources from the apply's JSON log, when it started and finished (RFC 3339),
// and its error.
type ChangeOutcomeRequest struct {
	Applied    *bool           `json:"applied"`
	PlanDigest string          `json:"planDigest"`
	Changes    []AppliedChange `json:"changes"`
	StartedAt  string          `json:"startedAt"`
	FinishedAt string          `json:"finishedAt"`
	Error      string          `json:"error,omitempty"`
}

// ChangeOutcome is a change's recorded outcome (gate.Outcome): the deploy.outcome's seq, whether the apply ran and
// matched the cleared plan, the digest reported, when it was recorded, and on a mismatch the deploy.exception's seq.
type ChangeOutcome struct {
	Seq        int64  `json:"seq"`
	Applied    bool   `json:"applied"`
	Matched    bool   `json:"matched"`
	PlanDigest string `json:"plan_digest,omitempty"`
	At         string `json:"at"`
	Exception  *int64 `json:"exception,omitempty"`
	// Digest, Release, Hash, Provider: a manifest change's outcome as its provider reported it (G-ARGO-6).
	Digest   string `json:"digest,omitempty"`
	Release  string `json:"release,omitempty"`
	Hash     string `json:"hash,omitempty"`
	Provider string `json:"provider,omitempty"`
}

// ChangeOutcomeResult is the outcome route's answer (gate.OutcomeResult).
type ChangeOutcomeResult struct {
	Change       *Change `json:"change"`
	Matched      bool    `json:"matched"`
	AuditSeq     int64   `json:"audit_seq"`
	ExceptionSeq *int64  `json:"exception_seq"`
}

// -- POST /v1/provenance -------------------------------------------------------------------------------------------

// ProvenanceRequest asks for a pull request's agent-identity and agent-scope verdicts.
type ProvenanceRequest struct {
	Repo     string            `json:"repo"`
	PR       int64             `json:"pr"`
	Head     string            `json:"head"`
	Paths    []string          `json:"paths"`
	Author   string            `json:"author,omitempty"`
	Trailers map[string]string `json:"trailers,omitempty"`
	// Coauthors are the PR's Co-Authored-By, Assisted-by and Generated-by trailer lines with their commits; the core
	// matches them against its AI co-author matchers (an unattested verdict, a warning).
	Coauthors []CoauthorTrailer `json:"coauthors,omitempty"`
	// Merged, MergedBy and MergedByBot are what GitHub says of a merged PR (merged, merged_by.login, and whether that
	// account is a bot). Only a human-merge PR's scope verdict (needs-person) reads them; absent for an open PR.
	Merged      bool   `json:"merged,omitempty"`
	MergedBy    string `json:"mergedBy,omitempty"`
	MergedByBot bool   `json:"mergedByBot,omitempty"`
}

// CoauthorTrailer is one co-author trailer line and the commit whose message carries it.
type CoauthorTrailer struct {
	Commit  string `json:"commit"`
	Trailer string `json:"trailer"`
}

// Verdict is provenance's answer.
type Verdict struct {
	AgentPR  bool           `json:"agent_pr"`
	Identity Check          `json:"identity"`
	Scope    Check          `json:"scope"`
	Record   *RecordSummary `json:"record"`
	AuditSeq *int64         `json:"audit_seq,omitempty"`
}

// Check is one verdict. Status "unattested" (agent work outside Clearance, an AI co-author trailer) is OK: a warning,
// and Coauthor names the trailer. Status "needs-person" is OK too and not an approval: the PR's receipt marks it
// human-merge (merge: person) and NeedsPerson names the paths, and no person has merged it yet; "person-merged" is the
// same PR once a person did (MergedBy), and rule AS005 is a bot or an agents' login having merged it.
type Check struct {
	OK         bool             `json:"ok"`
	Status     string           `json:"status"`
	Rule       *string          `json:"rule"`
	Message    string           `json:"message"`
	Hint       string           `json:"hint"`
	Violations *[]Violation     `json:"violations,omitempty"`
	Coauthor   *CoauthorTrailer `json:"coauthor,omitempty"`
	// NeedsPerson are the changed paths that need a person's merge (needs-person, person-merged, AS005).
	NeedsPerson []string `json:"needs_person,omitempty"`
	// MergedBy is who merged the PR (person-merged, AS005).
	MergedBy string `json:"merged_by,omitempty"`
}

// Violation is one path an agent's pull request may not touch.
type Violation struct {
	Path    string `json:"path"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// RecordSummary is the receipt record a verdict rests on; its values are the stored record's, any JSON type.
type RecordSummary struct {
	Seq       any `json:"seq"`
	Hash      any `json:"hash"`
	TS        any `json:"ts"`
	TaskID    any `json:"task_id"`
	Session   any `json:"session"`
	Agent     any `json:"agent"`
	Principal any `json:"principal"`
	Tool      any `json:"tool"`
}

// -- operational ---------------------------------------------------------------------------------------------------

// Health is GET /healthz's answer.
type Health struct {
	OK bool `json:"ok"`
}

// Starting is the 503 GET /readyz answers while the core starts: State is "verifying" while the stored chain is
// re-hashed, with Verified of Of records done, and "starting" for the rest of the start.
type Starting struct {
	State    string `json:"state"`
	Verified *int64 `json:"verified,omitempty"`
	Of       *int64 `json:"of,omitempty"`
}

// Ready is GET /readyz's answer: the policy bundle and the chain's head seq (-1 empty).
type Ready struct {
	OK bool `json:"ok"`
	// Mode is the core's CLEARANCE_MODE: standard or hosted-recorder. A core that predates the mode leaves it out: absent means standard.
	Mode   string    `json:"mode,omitempty"`
	Error  string    `json:"error,omitempty"`
	Policy PolicyRef `json:"policy"`
	Head   int64     `json:"head"`
	// Degraded names the policy bundles whose sources could not be read (the core stays ready).
	Degraded []string `json:"degraded,omitempty"`
	// Attestation is the change attestation signer's status (C-2): whether it runs, with which backend, or why it is off.
	Attestation Attestation `json:"attestation"`
	// TokenSigning is whether the core signs clearance tokens and the thumbprint of its key (SDK-18); absent from a core that predates it.
	TokenSigning *TokenSigning `json:"tokenSigning,omitempty"`
	// Ledger is the evidence ledger's status (C-3); absent when the ledger is off.
	Ledger *LedgerStatus `json:"ledger,omitempty"`
	// Sync is the sync sender's progress and errors (C-26); absent when the sender is off.
	Sync *SyncStatus `json:"sync,omitempty"`
	// SyncReceive is the sync receiver's counters (C-24); absent when the receiver is off.
	SyncReceive *SyncReceiveStatus `json:"sync_receive,omitempty"`
	// Directory is the group directory file in force and why a newer file was refused (OS-13); absent when the directory is not a file.
	Directory *DirectoryStatus `json:"directory,omitempty"`
	// Indexes says whether the revocation and receipt indexes the packet routes rely on have been read; until they have those routes
	// answer 503 with Retry-After while the core stays ready.
	Indexes *IndexStatus `json:"indexes,omitempty"`
	// KeySets is the state of every signing key set the core reads (workload, people-oidc, github-actions, foreign-<cluster>);
	// only the workload set expiring makes the core unready.
	KeySets []KeySetStatus `json:"key_sets,omitempty"`
}

// KeySetStatus is one signing key set's state in /readyz: unfetched, ok, stale (past its refresh, still trusted) or expired (past
// its limit: that issuer's tokens are refused).
type KeySetStatus struct {
	Name            string `json:"name"`
	State           string `json:"state"`
	AgeSeconds      int64  `json:"age_seconds"`
	RefreshSeconds  int64  `json:"refresh_seconds,omitempty"`
	MaxStaleSeconds int64  `json:"max_stale_seconds,omitempty"`
}

// IndexStatus is the state of the indexes the core reads in the background at start.
type IndexStatus struct {
	Warm           bool  `json:"warm"`
	Revocations    bool  `json:"revocations"`
	Receipts       bool  `json:"receipts"`
	FailedAttempts int64 `json:"failed_attempts"`
}

// DirectoryStatus is the group directory file's state in GET /readyz (OS-13): the sha256 of the file in force, and the
// refusal of the file on disk, if any (the last good file stays in force).
type DirectoryStatus struct {
	Source string `json:"source"`
	Hash   string `json:"hash,omitempty"`
	Error  string `json:"error,omitempty"`
}

// SyncReceiveStatus is the sync receiver's counters in GET /readyz (C-24): requests by result, batch sizes and the writer queue,
// never a label of an entry, a key, a principal or a provider.
type SyncReceiveStatus struct {
	Entries SyncReceiveRoute `json:"entries"`
	// Records, Checkpoints and Streams are the mirrored-stream routes' requests by result (C-25).
	Records     SyncReceiveStreamRoute `json:"records"`
	Checkpoints SyncReceiveStreamRoute `json:"checkpoints"`
	Streams     SyncReceiveStreamRoute `json:"streams"`
	Queue       SyncReceiveQueue       `json:"queue"`
	// RefusalRecords is how many sync.refused records this process wrote; RefusalsSuppressed how many refusals it counted into
	// them instead of writing one each.
	RefusalRecords     int64 `json:"refusal_records"`
	RefusalsSuppressed int64 `json:"refusals_suppressed"`
	// Witness is present only when the receiver has witness keys configured (C-25a).
	Witness *SyncReceiveWitness `json:"witness,omitempty"`
}

// SyncReceiveWitness is the witness-cosignature check's counters: the minimum of distinct witnesses, their names, the checkpoint
// notes that satisfied the keys and the ones refused since start, and how many stored notes fail them now.
type SyncReceiveWitness struct {
	Required      int      `json:"required"`
	Witnesses     []string `json:"witnesses"`
	Verified      int64    `json:"verified"`
	Refused       int64    `json:"refused"`
	StoredFailing int64    `json:"stored_failing"`
}

// SyncReceiveStreamRoute is a mirrored-stream route's counters.
type SyncReceiveStreamRoute struct {
	Requests SyncReceiveResults `json:"requests"`
}

// SyncReceiveRoute is POST /v1/sync/entries's counters.
type SyncReceiveRoute struct {
	Requests  SyncReceiveResults   `json:"requests"`
	Acked     int64                `json:"acked"`
	Duplicate int64                `json:"duplicate"`
	BatchSize SyncReceiveBatchSize `json:"batch_size"`
}

// SyncReceiveResults are a route's requests by result.
type SyncReceiveResults struct {
	OK              int64 `json:"ok"`
	Stopped         int64 `json:"stopped"`
	BadRequest      int64 `json:"bad_request"`
	TooLarge        int64 `json:"too_large"`
	Unsupported     int64 `json:"unsupported"`
	Forbidden       int64 `json:"forbidden"`
	Unauthenticated int64 `json:"unauthenticated"`
	RateLimited     int64 `json:"rate_limited"`
	Busy            int64 `json:"busy"`
	Unavailable     int64 `json:"unavailable"`
}

// SyncReceiveBatchSize is the entries per batch of the batches that got as far as a decision.
type SyncReceiveBatchSize struct {
	Batches int64 `json:"batches"`
	Entries int64 `json:"entries"`
	Last    int64 `json:"last"`
	Max     int64 `json:"max"`
}

// SyncReceiveQueue is the receiver's writer queue: the requests in it now, and the most it takes.
type SyncReceiveQueue struct {
	Depth int64 `json:"depth"`
	Limit int   `json:"limit"`
}

// SyncStatus is the sync sender's status in GET /readyz (C-26).
type SyncStatus struct {
	Enabled bool   `json:"enabled"`
	Stream  string `json:"stream"`
	Binding string `json:"binding"`
	// State is current, sending, waiting-for-checkpoint, backoff or stopped.
	State string `json:"state"`
	// Chain is how many records this core's chain holds, Sent how many the receiver holds, Attested how many a verified
	// checkpoint of ours covers, as the receiver last said.
	Chain    int64 `json:"chain"`
	Sent     int64 `json:"sent"`
	Attested int64 `json:"attested"`
	// LagRecords is the records the receiver does not hold yet; LagSeconds how long it has been behind.
	LagRecords int64 `json:"lag_records"`
	LagSeconds int64 `json:"lag_seconds"`
	Batches    int64 `json:"batches"`
	Records    int64 `json:"records"`
	Throttled  int64 `json:"throttled"`
	Halvings   int64 `json:"halvings"`
	Retries    int64 `json:"retries"`
	Refusals   int64 `json:"refusals"`
	// LastSuccess is when the receiver last acknowledged a batch (RFC 3339).
	LastSuccess string `json:"last_success,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	// StoppedCode and StoppedMessage say why the sender stopped.
	StoppedCode    string `json:"stopped_code,omitempty"`
	StoppedMessage string `json:"stopped_message,omitempty"`
}

// LedgerStatus is the evidence ledger's status in GET /readyz (C-3).
type LedgerStatus struct {
	Enabled bool   `json:"enabled"`
	Origin  string `json:"origin,omitempty"`
	// State is current, checkpointing, witness-unavailable, witness-rejected or stalled.
	State  string `json:"state,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Chain is the number of chain records, Ledger how many the log holds, Witnessed how many are under a witnessed
	// checkpoint.
	Chain     int64 `json:"chain"`
	Ledger    int64 `json:"ledger"`
	Witnessed int64 `json:"witnessed"`
	// Tier3Wait is the outage knob; Holding is whether a tier 3 change would wait right now.
	Tier3Wait bool            `json:"tier3_wait"`
	Holding   bool            `json:"holding"`
	Witnesses []LedgerWitness `json:"witnesses,omitempty"`
	// Comparison is how the question to the witnesses at the core's start stands (SC-16); absent from a core that predates it.
	Comparison *LedgerComparison `json:"comparison,omitempty"`
}

// LedgerComparison is the comparison of the chain with the witnesses at the core's start. State is confirmed (every witness
// answered, and none cosigned more than the chain holds), unconfirmed (Unconfirmed names the witnesses that have not answered)
// or not-possible (there is no witnessed checkpoint to ask about).
type LedgerComparison struct {
	State       string   `json:"state"`
	Unconfirmed []string `json:"unconfirmed,omitempty"`
}

// LedgerWitness is the last thing a witness did.
type LedgerWitness struct {
	URL    string `json:"url"`
	State  string `json:"state"` // ok | unavailable | rejected
	Detail string `json:"detail,omitempty"`
	At     string `json:"at,omitempty"`
}

// TokenSigning is /readyz's tokenSigning: KeyID is the RFC 7638 thumbprint of the key the core signs with, the kid GET /v1/keys serves
// for it; empty when Enabled is false.
type TokenSigning struct {
	Enabled bool   `json:"enabled"`
	KeyID   string `json:"keyId,omitempty"`
}

// Attestation is the change attestation signer's status in GET /readyz.
type Attestation struct {
	Enabled bool   `json:"enabled"`
	Backend string `json:"backend,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// errorBody is every refusal's body: {"error"} and, from the gate, rule and hint.
type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	Rule  string `json:"rule"`
	Hint  string `json:"hint"`
	Docs  string `json:"docs"`
}

// -- GET /v1/clearances/{change_id}, GET /v1/keys --------------------------------------------------------------

// ClearanceAnswer is a change's state and its live clearance token (gate.ClearanceAnswer).
type ClearanceAnswer struct {
	ID         string  `json:"id"`
	State      string  `json:"state"`
	App        string  `json:"app"`
	Env        string  `json:"env"`
	Cluster    string  `json:"cluster"`
	Repo       string  `json:"repo"`
	PR         int64   `json:"pr"`
	Head       string  `json:"head"`
	TreeDigest string  `json:"tree_digest"`
	Tier       int     `json:"tier"`
	ClearedBy  *string `json:"cleared_by"`
	TaskID     *string `json:"task_id"`
	ExpiresAt  string  `json:"expires_at"`
	// Outcome is what the deploy reported for the change (null before one did).
	Outcome *ChangeOutcome `json:"outcome"`
	Token   *TokenView     `json:"token"`
	// Granted is true once the cluster's agent has reported that an active grant lists the change's objects (CF-38). nil: the
	// core predates the signal (the wait then does not wait for it).
	Granted *bool `json:"granted,omitempty"`
}

// WaitAnswer is the wait route's answer (server.WaitAnswer): the change and its token, and whether its state
// changed (false: the wait timed out).
type WaitAnswer struct {
	ClearanceAnswer
	Changed bool `json:"changed"`
}

// TokenView is a clearance token: the DSSE envelope, its JWT projection, the nonce, the key and the validity
// (gate.TokenView). Verify it with internal/token (or any DSSE / JWS ES256 verifier) against Keys.
type TokenView struct {
	Nonce     string   `json:"nonce"`
	KeyID     string   `json:"key_id"`
	IssuedAt  string   `json:"issued_at"`
	ExpiresAt string   `json:"expires_at"`
	DSSE      Envelope `json:"dsse"`
	JWT       string   `json:"jwt"`
}

// Envelope is a DSSE envelope (token.Envelope).
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// JWKS is the token verification keys (token.JWKS).
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK is one verification key. The core serves EC P-256 keys (kty EC, crv P-256, alg ES256, use sig), and those have Crv, X
// and Y. A set may also hold a key of another kty: skip an entry whose Kty you do not know, and read nothing else of it. A
// member of such an entry that the core sent as something other than text is here as its JSON.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}
