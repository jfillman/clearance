// Package packet is the evidence packet job (C-5): a date range and scope turned into one canonical JSON document, CSV
// projections of its sections and a PDF presentation of it, plus the originals an offline verifier (C-4) needs.
//
// The packet is built from the evidence chain alone (and the change and attestation rows the chain's records point
// at). It never invents a statement the records do not support: counts are recounted from the records, the
// "no exceptions" sentence is printed only beside a window in which every observation feed was verified healthy, and
// a scope with no collector says blind.
package packet

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/token"
)

// Schema names the packet's JSON shape.
const Schema = "clearance.packet/v1"

// Views.
const (
	ViewPacket   = "packet"   // the whole packet
	ViewFreeze   = "freeze"   // a change freeze: what changed or tried to change inside it
	ViewIncident = "incident" // an incident: the timeline of changes and exceptions in scope
)

// Params is what a packet is asked for.
type Params struct {
	From, To time.Time
	// Scopes are the observed scopes (an account, cluster or workspace) the coverage statement speaks for. Empty:
	// every scope the chain holds an observation or health record for.
	Scopes []string
	View   string
	// Title names a freeze or an incident (free text, printed in the header).
	Title string
	// App, Env and Cluster narrow the gate's records (changes, exceptions, break-glass) to one place; empty is all.
	App, Env, Cluster string
	// Mappings are "framework/version" keys; empty is every mapping the build carries.
	Mappings []string
	// Now is the time the packet is made at (the job's clock); the window never extends past it.
	Now time.Time
	// Version is the build that made it.
	Version string
	// Filtered are the per-rule counts of events the observation pipeline's noise rules dropped in the window
	// (internal/observe/pipeline). A collector reports them in the noise-filtered check of its health records, which
	// are in the chain: when Filtered is nil the packet sums those over its window (builder.filtered); counts the caller
	// supplies are used as they are. Empty: the packet says nothing was reported, not that nothing was filtered.
	Filtered []FilteredRule
	// LogKeys and WitnessPolicy are the ledger's public verification material, when the job was given it: the
	// checkpoint's signatures are checked with them and they are copied into the packet for the offline verifier.
	LogKeys       []string // vkeys, the key in use first
	WitnessPolicy []byte

	// against is the packet this build is compared with (Differs); nil for a build that makes a packet.
	against *carriedRecords
}

// Count is one counted state.
type Count struct {
	State string `json:"state"`
	Count int    `json:"count"`
}

// Packet is the packet's canonical document.
type Packet struct {
	Schema       string        `json:"schema"`
	Header       Header        `json:"header"`
	Coverage     Coverage      `json:"coverage_statement"`
	Assertions   []Control     `json:"control_assertions"`
	Changes      []Change      `json:"changes"`
	HumanCleared []HumanChange `json:"human_cleared_changes"`
	AIIdentities []AIIdentity  `json:"ai_identities"`
	Exceptions   Exceptions    `json:"exceptions"`
	Policy       []PolicyEvent `json:"policy_changes"`
	Verification Verification  `json:"verification"`
	Acceptances  Acceptances   `json:"acceptances"`
	// Timeline is the incident view's chronology of the changes and exceptions in scope (absent in the other views).
	Timeline []TimelineEntry `json:"timeline,omitempty"`
	// Observed is the freeze and incident views' list of every change the observation feeds saw inside the window and
	// scope, cleared or not (absent in the packet view, whose exceptions section lists only what was not cleared).
	Observed *ObservedChanges `json:"observed_changes,omitempty"`
	// NotCounted are the deployment reports that do not count for the change they name: the sender may not speak for the cluster, or
	// the change has another destination or is not known (Reason says which). They are carried records and in the coverage counts.
	// The change they name does not reflect them. Of the second kind, an outcome has a row of its own in Changes ("seq-<n>"), and an
	// exception or outage is in Exceptions, for the report's own destination. Absent when there is none.
	NotCounted []NotCounted `json:"reports_not_counted,omitempty"`
}

// NotCounted is one report that the core recorded and did not take for the change it names.
type NotCounted struct {
	Seq       int64    `json:"seq"`
	TS        string   `json:"ts"`
	Kind      string   `json:"kind"`             // the record's tool: deploy.outcome, deploy.exception or deploy.degraded
	Change    string   `json:"change,omitempty"` // the change the report names; its row does not reflect the report
	App       string   `json:"app,omitempty"`
	Env       string   `json:"env,omitempty"`
	Cluster   string   `json:"cluster,omitempty"`
	Reporter  Reporter `json:"reported_by"`
	Principal string   `json:"principal,omitempty"` // who sent it, as the core authenticated them
	Reason    string   `json:"reason"`

	// Set only on a report that is on no row at all (evidence.ReportNotCounted): what it would have been, for the assertions.
	mayBeApply bool   // an outcome that does not say it applied nothing
	failed     bool   // an outcome that says the deployment failed
	class      string // an exception's or an outage's class
}

// MaxObservedChanges caps the observed-changes section; past it Truncated is set and Count is still the whole count.
const MaxObservedChanges = 2000

// ObservedChanges are the observations in a freeze's or incident's window: one row per observed change.
type ObservedChanges struct {
	Count     int              `json:"count"`
	Truncated bool             `json:"truncated"`
	Rows      []ObservedChange `json:"rows"`
}

// ObservedChange is one observation as a freeze or incident report reads it: what changed, who did it, whether it was
// cleared, how it ended and whether its source was verified.
type ObservedChange struct {
	Seq       int64  `json:"seq"`
	TS        string `json:"ts"`
	Scope     string `json:"scope"`
	Source    string `json:"source"`
	Resource  string `json:"resource"`
	Actor     string `json:"actor"`
	API       string `json:"api,omitempty"`
	Succeeded *bool  `json:"succeeded,omitempty"`
	Diff      string `json:"diff,omitempty"`
	// Coverage is the latest assessment's coverage state ("unassessed" when none arrived).
	Coverage   string `json:"coverage"`
	Resolution string `json:"resolution"`
	Cause      string `json:"cause,omitempty"`
	ResolvedBy string `json:"resolved_by,omitempty"`
	// ResolutionNote is the newest resolution's note, in full (the CSV and PDF cut it to 200 characters).
	ResolutionNote string `json:"resolution_note,omitempty"`
	// SourceVerified and VerifiedBy ("self": the observation's own integrity; "later": a verification record) say
	// whether the delivery was verified unaltered.
	SourceVerified bool   `json:"source_verified"`
	VerifiedBy     string `json:"verified_by,omitempty"`
}

// TimelineEntry is one event of an incident timeline.
type TimelineEntry struct {
	TS     string `json:"ts"`
	Seq    int64  `json:"seq"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// Header says what the packet is, who made it and what it covers.
type Header struct {
	View        string   `json:"view"`
	Title       string   `json:"title,omitempty"`
	GeneratedAt string   `json:"generated_at"`
	Producer    string   `json:"producer"`
	From        string   `json:"from"`
	To          string   `json:"to"`
	Scopes      []string `json:"observation_scopes"`
	// ScopesNamed is true when the packet was asked for explicit scopes: an observed record with no scope is then
	// not in its counts (with none named, every observed record is). The offline verifier recounts by it.
	ScopesNamed bool     `json:"scopes_named,omitempty"`
	Filter      Filter   `json:"filter"`
	Mappings    []string `json:"mappings"`
	Chain       ChainRef `json:"chain"`
	// Sections lists the sections this view carries; a view omits sections that do not answer its question, never
	// the coverage statement.
	Sections []string `json:"sections"`
	// MirroredNotRead are the mirrored streams the chain records as accepted: their records are not in the packet.
	// Absent when the chain records none.
	MirroredNotRead []MirroredStream `json:"mirrored_streams_not_read,omitempty"`
}

// Filter is the gate scoping of a view.
type Filter struct {
	App     string `json:"app,omitempty"`
	Env     string `json:"env,omitempty"`
	Cluster string `json:"cluster,omitempty"`
}

// ChainRef is the chain the packet was read from: it was verified from genesis by the job.
type ChainRef struct {
	Count    int64  `json:"count"`
	Head     string `json:"head"`
	Verified bool   `json:"verified"`
	// FirstSeq and LastSeq bound the records the packet carries in full (every record between them, so the stored
	// prev_hash links can be rechecked); Window is how many of them carry a timestamp inside the window.
	FirstSeq int64 `json:"first_seq"`
	LastSeq  int64 `json:"last_seq"`
	Window   int   `json:"records_in_window"`
	Carried  int   `json:"records_carried"`
	// Stream is set when that chain is a mirrored stream's: another install's, held here.
	Stream *StreamRef `json:"stream,omitempty"`
}

// Coverage is the coverage statement.
type Coverage struct {
	Total       int         `json:"total_records"`
	ByCoverage  []Count     `json:"by_coverage"`
	ByAssurance []Count     `json:"by_assurance"`
	Matrix      []MatrixRow `json:"coverage_by_assurance"`
	Degraded    []Degraded  `json:"degraded_windows"`
	// Integrity sums the scopes' statements: how many of the window's observations had their source verified.
	Integrity observe.SourceIntegrity `json:"source_integrity"`
	Scopes    []ScopeState            `json:"observation_health"`
	// WindowVerified is true only when at least one scope was observed and every observed scope's feeds were healthy
	// for the whole window. Only then may the packet print that no exceptions were detected.
	WindowVerified bool   `json:"window_verified"`
	Text           string `json:"text"`
}

// MatrixRow is one coverage state's records by assurance state.
type MatrixRow struct {
	Coverage    string `json:"coverage"`
	Checkpoint  int    `json:"checkpointed"`
	Recorded    int    `json:"recorded_not_checkpointed"`
	NotRecorded int    `json:"not_recorded"`
	Total       int    `json:"total"`
}

// Degraded is a stretch of the window something could not be seen or decided: the core unreachable (a provider's
// outage report), a feed blind or degraded, or a break-glass window (decisions made outside the gate's view).
type Degraded struct {
	Kind    string `json:"kind"` // core-outage, feed-blind, feed-degraded, break-glass
	Scope   string `json:"scope,omitempty"`
	Source  string `json:"source,omitempty"`
	From    string `json:"from"`
	To      string `json:"to"`
	Seconds int64  `json:"seconds"`
	Reason  string `json:"reason,omitempty"`
	Seq     *int64 `json:"seq"`
}

// ScopeState is one observed scope's statement (O-1's coverage statement, built from the same records).
type ScopeState struct {
	Scope string `json:"scope"`
	// Collector is false when no feed has ever reported health for the scope: the scope is blind.
	Collector bool              `json:"collector"`
	Statement observe.Statement `json:"statement"`
	// Text is what the packet prints for the scope: the statement's words, or "blind" for a scope with no collector.
	Text string `json:"text"`
}

// Control is one framework control and its assertions.
type Control struct {
	Framework  string      `json:"framework"`
	Version    string      `json:"version"`
	Control    string      `json:"control"`
	Title      string      `json:"title"`
	Assertions []Assertion `json:"assertions"`
}

// Assertion is one tested statement. It rests on verified fields only: a record that supports it only through a field
// the writer merely claimed is listed under ClaimedOnly and does not count as support.
type Assertion struct {
	ID        string `json:"id"`
	Statement string `json:"statement"`
	Evaluator string `json:"evaluator"`
	// Status: met (every record in the population supports it), met-with-exceptions, claimed-only (the population rests on claimed fields), not-met, or not-evidenced (an
	// empty population, a window whose feeds could not be verified, or an outcome that does not count, supports nothing).
	Status      string  `json:"status"`
	Population  int     `json:"population"`
	Supported   int     `json:"supported"`
	ClaimedOnly int     `json:"claimed_only"`
	Failed      int     `json:"failed"`
	Seqs        []int64 `json:"seqs,omitempty"` // the records behind the exceptions (first 50)
	Note        string  `json:"note,omitempty"`
}

// Subject is what a change is about: a rendered manifest tree (Argo CD) or a saved Terraform plan, side by side.
type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	GitCommit string `json:"git_commit,omitempty"`
	// VariableSet is a Terraform plan's variable-set hash.
	VariableSet string `json:"variable_set,omitempty"`
}

// Reporter is who reported an outcome: the registered provider's name and conformance, or the core ("clearance")
// when it wrote the record itself.
type Reporter struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Conformance string `json:"conformance,omitempty"`
}

// Rollback is an outcome's claimed rollback.
type Rollback struct {
	Available *bool  `json:"available,omitempty"`
	Used      *bool  `json:"used,omitempty"`
	To        string `json:"to,omitempty"`
}

// Attestation is a change's signed attestation as the chain and the store record it.
type Attestation struct {
	Seq           int64  `json:"seq"`
	Digest        string `json:"digest"`
	Backend       string `json:"backend"`
	RekorLogIndex *int64 `json:"rekor_log_index,omitempty"`
	// Bundle is the file in the packet that holds the Sigstore bundle ("" when it could not be read).
	Bundle string `json:"bundle,omitempty"`
}

// Change is one change as the deploy.* records tell it.
type Change struct {
	ID      string   `json:"id"`
	App     string   `json:"app"`
	Env     string   `json:"env"`
	Place   string   `json:"place"` // the cluster, or a Terraform workspace
	Subject *Subject `json:"subject"`
	Tier    *int64   `json:"tier"`
	// OperationalClass is the I-1 class (availability, privilege, ...), printed only when the records carry it.
	OperationalClass []string `json:"operational_class,omitempty"`
	// ClassMapping is the version of the mapping that computed it (I-1, opclass/1).
	ClassMapping string       `json:"class_mapping,omitempty"`
	State        string       `json:"state"`
	FirstTS      string       `json:"first_ts"`
	Request      *int64       `json:"request_seq"` // the newest registration's deploy.request (evidence.Registers)
	Clear        *int64       `json:"clear_seq"`
	ClearedBy    string       `json:"cleared_by,omitempty"`
	Outcome      *Outcome     `json:"outcome"`
	Failed       bool         `json:"failed"`
	Exceptions   []int64      `json:"exception_seqs,omitempty"`
	Attestation  *Attestation `json:"attestation,omitempty"`
	Seqs         []int64      `json:"seqs"`
	// ClearVerified: the clearing record's decision and tier were fields the core itself established.
	ClearVerified bool `json:"clear_verified"`
	// Agent is the agent that proposed the change, when one did (claimed by the registration).
	Agent string `json:"agent,omitempty"`
	// ApplyPath is the apply path the change's gate declared and what the core found of it (SDK-10), from its
	// records' apply_path; absent when none was declared.
	ApplyPath *ApplyPath `json:"apply_path,omitempty"`
	// Readback is the newest record of what the gate's readback checked, and Values a line for each value of a change that
	// has a description and was applied: at most MaxValueLines, those that differ first. ValuesOmitted counts the rest, and
	// ValuesOmittedNotChecked those of them whose value was not checked. ValuesNote says the other values are not known.
	// All absent for a change without a description.
	Readback                *Readback   `json:"readback,omitempty"`
	Values                  []ValueLine `json:"values,omitempty"`
	ValuesOmitted           int         `json:"values_omitted,omitempty"`
	ValuesOmittedNotChecked int         `json:"values_omitted_not_checked,omitempty"`
	ValuesNote              string      `json:"values_note,omitempty"`

	early     *int64 // the first apply before a clear in the window ended the change's wait; without such a clear it says nothing
	uncleared *int64 // the newest apply after the clearance was withdrawn, with none since
	claimed   string // why the newest apply is claimed only (claimedStart or claimedOrder), "" when it is not
}

// ApplyPathLine is how the packet prints an apply path: "no apply path" for none, else "apply path <declared>
// (<status>)".
func ApplyPathLine(ap *ApplyPath) string {
	if ap.Declared == "none" || ap.Status == "none" {
		return "no apply path"
	}
	return "apply path " + ap.Declared + " (" + ap.Status + ")"
}

// ApplyPath is a change's declared apply path and its status: claimed, failed or none (no apply
// path); verified is reserved.
type ApplyPath struct {
	Declared string `json:"declared"`
	Status   string `json:"status"`
}

// Outcome is what a deployment reported and what was compared.
type Outcome struct {
	Seq      int64     `json:"seq"`
	TS       string    `json:"ts"`
	Applied  *bool     `json:"applied"`
	Matched  *bool     `json:"matched"`
	Verified bool      `json:"matched_verified"` // the core compared the digests itself
	Digest   string    `json:"digest,omitempty"`
	Health   string    `json:"health,omitempty"`
	Error    string    `json:"error,omitempty"`
	Reporter Reporter  `json:"reported_by"`
	Rollback *Rollback `json:"rollback,omitempty"`
}

// Approver is one approval as recorded.
type Approver struct {
	Person string `json:"person"`
	Sub    string `json:"sub"`
	Iss    string `json:"iss"`
	Role   string `json:"role"`
	Via    string `json:"via,omitempty"`
	At     string `json:"at"`
	// Kind is "person" when the approval route checked it (C-14), "" for an approval recorded before that check.
	Kind string `json:"kind"`
	// OwnChangeCheck is the record's own_change_check: compared, not-comparable or no-person, "" for an approval of an older
	// core. compared does not say that the approver and the people behind the change are different people.
	OwnChangeCheck string `json:"own_change_check,omitempty"`
	// ApprovalSeq is the deploy.clear record this approval wrote, which the packet carries; for the approval that ended the
	// change's wait it is the ClearSeq. Absent when that record is before the packet's window or no single record fits; the
	// change's Printed says which.
	ApprovalSeq *int64 `json:"approval_seq,omitempty"`
}

// HumanChange is a change a person cleared.
type HumanChange struct {
	Change    string     `json:"change"`
	App       string     `json:"app"`
	Env       string     `json:"env"`
	Tier      *int64     `json:"tier"`
	ClearSeq  int64      `json:"clear_seq"`
	Approvers []Approver `json:"approvers"`
	// Statement is token.ApproversStatement over the approvals: the line, or "" when the records cannot prove it.
	Statement string `json:"approvers_statement"`
	// Printed is the statement as the packet prints it, and why an approver has no ApprovalSeq when one has none.
	Printed string `json:"printed"`
}

// AIIdentity is one agent seen in the window.
type AIIdentity struct {
	Agent         string   `json:"agent"`
	Principals    []string `json:"principals"`
	ModelVersions []string `json:"model_versions,omitempty"` // claimed by the runtime provider
	Records       int      `json:"records"`
	Allowed       int      `json:"allowed"`
	Denied        int      `json:"denied"`
	Changes       []string `json:"changes_proposed,omitempty"`
	Provenance    []string `json:"provenance_levels,omitempty"`
	FirstTS       string   `json:"first_ts"`
	LastTS        string   `json:"last_ts"`
}

// FilteredRule is one noise rule's count: "filtered: N events under rule X".
type FilteredRule struct {
	Rule    string `json:"rule"`
	RuleSet string `json:"rule_set"` // "<name>@<version>": the versioned allowlist bundle the rule is in
	Count   int    `json:"count"`
	Why     string `json:"why,omitempty"`
}

// Line is the sentence the packet prints for the rule (the same text as pipeline.FilteredCount.Line).
func (f FilteredRule) Line() string {
	return fmt.Sprintf("filtered: %d events under rule %s (%s)", f.Count, f.Rule, f.RuleSet)
}

// Exceptions is the exceptions section: one row per class.
type Exceptions struct {
	Count int `json:"count"`
	// Clean is the one sentence the packet may print for an empty list: set only when the window's feeds were
	// verified healthy, no row exists and no exception or outage is in NotCounted without a row. Otherwise Unverified says why the empty list is not a clean one.
	Clean      string      `json:"clean_statement"`
	Unverified string      `json:"not_clean_reason,omitempty"`
	Rows       []Exception `json:"rows"`
	ByClass    []Count     `json:"by_class"`
	// Filtered is what the noise rules dropped, so an empty list is read beside what was not looked at.
	Filtered []FilteredRule `json:"filtered,omitempty"`
}

// Exception classes, in the order the section prints them.
const (
	ClassOutOfBand   = "out-of-band"
	ClassBreakGlass  = "break-glass"
	ClassRefused     = "attempted-refused"
	ClassMonitoring  = "monitoring-protection"
	ClassDegraded    = "degraded-mode-auto-clear"
	ClassTokens      = "invalidated-token"
	ClassCorrelation = "provider-correlation-failure"
)

// ExceptionClasses are the classes, in print order. Every one is always listed in ByClass, even at zero.
var ExceptionClasses = []string{ClassOutOfBand, ClassBreakGlass, ClassRefused, ClassMonitoring, ClassDegraded, ClassTokens, ClassCorrelation}

// ClassGateExemption is a platform exemption from the gate rule (deploy.exception kind gate-exemption).
const ClassGateExemption = "gate-exemption"

// OptionalExceptionClasses are classes listed in ByClass only when a row has them, after ExceptionClasses: a class
// added after the packet's shape was fixed, so that a packet with none of it reads exactly as before (and a statement
// built from an older packet still verifies). Absent means zero.
var OptionalExceptionClasses = []string{ClassGateExemption}

// Exception is one exception row.
type Exception struct {
	Class   string `json:"class"`
	Seq     int64  `json:"seq"`
	TS      string `json:"ts"`
	Kind    string `json:"kind,omitempty"` // the exception's own kind (drift, untraced-apply, ...)
	Source  string `json:"source"`         // "gate" (a deploy.* record), "observation" (an observed event)
	Scope   string `json:"scope,omitempty"`
	Subject string `json:"subject,omitempty"` // the app and env, the resource or the token's change
	Actor   string `json:"actor,omitempty"`
	// Diff is what differed: expected and observed digests, the objects or addresses, or the operation observed.
	Diff       string `json:"diff,omitempty"`
	Resolution string `json:"resolution"`
	Cause      string `json:"cause,omitempty"`
	// ResolutionSeq and ResolvedBy name the newest resolution record about an observation row and the person (or
	// provider) it names; an edit is a newer record about the same seq and this is its latest.
	ResolutionSeq *int64 `json:"resolution_seq,omitempty"`
	ResolvedBy    string `json:"resolved_by,omitempty"`
	// ResolutionNote is the newest resolution's note, in full (the CSV and PDF cut it to 200 characters).
	ResolutionNote string `json:"resolution_note,omitempty"`
	// SourceVerified and VerifiedBy: see ObservedChange.
	SourceVerified   bool     `json:"source_verified,omitempty"`
	VerifiedBy       string   `json:"verified_by,omitempty"`
	Detail           string   `json:"detail,omitempty"`
	Coverage         string   `json:"coverage,omitempty"`
	Window           string   `json:"break_glass_window,omitempty"`
	OperationalClass []string `json:"operational_class,omitempty"`
	// AlsoSeq are the seqs of other reporters' records of the same change folded into this row: a collector's
	// observation and the Argo CD agent's deploy.exception of one kubectl apply are one exception, not two.
	AlsoSeq []int64 `json:"also_reported_seq,omitempty"`

	// keys are the Kubernetes objects a gate exception names (observe.KubeObjectKey); key is the object an observation
	// is about. Both are only for folding.
	keys []string
	key  string
}

// PolicyEvent is a change in the policy in force or in the definitions a gate holds.
type PolicyEvent struct {
	Seq     int64  `json:"seq"`
	TS      string `json:"ts"`
	Kind    string `json:"kind"` // definition.load, definition.unload, definition.reject, deploy.config, policy-in-force
	Name    string `json:"name,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Acceptances is the signed acceptance receipts assurance recipients returned for earlier packets (package P-1: packet
// id, engagement, framework and mapping versions, checkpoint, verdict, per-control notes). The packet reads them from
// the chain, where the core recorded each one (`packet.receipt`) after checking the signature against the key the
// recipient registered; a later packet carries every prior receipt as signed, with the key it was checked under, and
// `clearance verify` checks each one again offline.
type Acceptances struct {
	// Status is "none-recorded" while the chain holds no receipt, else "recorded".
	Status    string    `json:"status"`
	Statement string    `json:"statement"`
	Receipts  []Receipt `json:"receipts"`
	// KeyRevocations are the revocations (`assurance.key.revoke` records) of the keys the carried receipts were signed with,
	// each with its chain record carried beside the receipts: how an offline verifier learns a key was revoked, and as of when,
	// from signed material and not a live call. Absent when no such key was revoked. A revocation recorded after the packet's
	// chain head is not in it: cut a new packet.
	KeyRevocations []KeyRevocation `json:"key_revocations,omitempty"`
}

// KeyRevocation is one revoked recipient key, from the chain record the core wrote (`assurance.key.revoke`).
type KeyRevocation struct {
	Seq        int64  `json:"seq"`
	RecordHash string `json:"record_hash"`
	Recipient  string `json:"recipient"`
	KeyID      string `json:"key_id"`
	// AsOf is the time the key is revoked as of: a receipt signed at or after it is not trusted. RevokedAt is when the core recorded it.
	AsOf      string `json:"as_of"`
	RevokedAt string `json:"revoked_at"`
}

// Receipt is one recipient's signed acceptance of an earlier packet. The fields printed are the signed payload's own
// (decoded from Envelope), so the presentation cannot differ from what the recipient signed; Envelope is the DSSE
// envelope exactly as the core received it.
type Receipt struct {
	// Seq and RecordHash are the chain record (`packet.receipt`) the core wrote when it accepted the receipt.
	Seq        int64  `json:"seq"`
	RecordHash string `json:"record_hash"`
	PacketID   string `json:"packet_id"`
	// PacketDigest is the SHA-256 of the receipted packet's MANIFEST.json (its id is derived from it).
	PacketDigest string              `json:"packet_digest"`
	Delivery     string              `json:"delivery"`
	Recipient    string              `json:"recipient"`
	Engagement   string              `json:"engagement"`
	Mappings     []string            `json:"framework_mapping_versions"`
	Checkpoint   *receipt.Checkpoint `json:"checkpoint"`
	Verdict      string              `json:"verdict"`
	Notes        map[string]string   `json:"control_notes"`
	SignedAt     string              `json:"signed_at"`
	// KeyID and Key are the recipient's registered key the core checked the signature with when it recorded the receipt
	// (a verifier trusts its own copy of the recipient's key before this one).
	KeyID         string          `json:"key_id"`
	Key           *token.JWK      `json:"key"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Envelope      json.RawMessage `json:"envelope"`
}

// Verification says what an offline verifier (C-4) will find in the packet, and what it will not.
type Verification struct {
	Chain  string `json:"chain"`
	Ledger Ledger `json:"ledger"`
	// Files are the packet's files an offline verifier reads.
	Records             string   `json:"records_file"`
	Proofs              string   `json:"proofs_file,omitempty"`
	AttestationDir      string   `json:"attestations_dir,omitempty"`
	Attestations        int      `json:"attestations_carried"`
	AttestationsMissing []string `json:"attestations_missing,omitempty"`
	Statement           string   `json:"statement"`
	OSCAL               string   `json:"oscal_component_definition,omitempty"`
}

// Ledger is the evidence ledger as the packet found it.
type Ledger struct {
	// State: checkpointed (a witnessed checkpoint covers some of the packet's records), no-checkpoint (the store
	// holds none) or off (the store keeps no ledger).
	State string `json:"state"`
	// CheckpointFile, LogKeysFile and WitnessPolicyFile are the checkpoint note and the public keys it is checked with.
	Origin            string   `json:"origin,omitempty"`
	Size              int64    `json:"size,omitempty"`
	Root              string   `json:"root,omitempty"`
	CheckpointFile    string   `json:"checkpoint_file,omitempty"`
	LogKeysFile       string   `json:"log_keys_file,omitempty"`
	WitnessPolicyFile string   `json:"witness_policy_file,omitempty"`
	SignaturesChecked bool     `json:"signatures_checked"`
	Witnessed         bool     `json:"witnessed"`
	Cosigned          []string `json:"cosigned_by,omitempty"`
	Checkpointed      int      `json:"records_checkpointed"`
	NotCheckpointed   int      `json:"records_not_checkpointed"`
	ProofsCarried     int      `json:"proofs_carried"`
}
