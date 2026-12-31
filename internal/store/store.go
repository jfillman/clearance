// Package store is the core's durable state: the evidence chain and the deployment gate's rows, on one
// Postgres pool (store/pg) or in memory (store/memory, for `clearance core --memory` and tests). Both pass the
// conformance suite in store/storetest.
//
// A change to a table, a column, an index or a jsonb shape is a migration (store/pg/migrate.go), and a released
// migration is never edited.
//
// One writer. Opening a writable Store takes the advisory lock LockKey and fails if another writer holds it, because
// two writers would fork the chain. On open the chain is verified, from the newest signed verified checkpoint or from
// genesis.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
)

// LockKey is the session-level advisory lock of the one writer ("clr0" in ASCII): one Clearance writer per database.
const LockKey int64 = 0x636C7230

// StatementIssueTool is the tool of the record that issues a verification statement: HasCoreStatement looks for it.
const StatementIssueTool = "statement.issue"

// Genesis is the prev_hash of record 0.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// ErrWriterLocked is returned by Open when another writer holds LockKey.
var ErrWriterLocked = errors.New("store: another Clearance writer holds the database")

// ErrChainSuspect is what Atomic returns once a full verification of the chain found a bad record (FS-5): the store
// writes nothing more. A restart keeps the state (CF-7: the Postgres store keeps a marker until an operator clears it).
// The HTTP layers answer 503.
var ErrChainSuspect = errors.New("store: the evidence chain failed a full verification, so nothing is written; a restart does not clear this, clearance chain clear-suspect does")

// Suspect says which record failed a full verification of the chain, and why.
type Suspect struct {
	Seq    int64  // the first bad record's seq
	Reason string // what is wrong with it
}

// ChainSuspecter is a store that can enter the chain-suspect state; /readyz reads it.
type ChainSuspecter interface {
	// ChainSuspect is the record that failed a full verification, or nil while none has.
	ChainSuspect() *Suspect
}

// ErrWritesHeld is what every write returns while a core waits for its witnesses after a start
// (CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START): nothing is written until each has answered. The core then opens by itself.
var ErrWritesHeld = errors.New("store: the core refuses writes until every witness of the ledger has answered after this start")

// WriteHolder is a store that refuses every write with ErrWritesHeld, for as long as it is used; GET /readyz and the write
// routes read it.
type WriteHolder interface {
	// WritesHeld names the witnesses that have not answered.
	WritesHeld() []string
}

// SuspectGuard is a ChainSuspecter that serialises a step that cannot be taken back (signing an attestation and logging
// it to a transparency log) with its entry into chain-suspect (CF-7).
type SuspectGuard interface {
	ChainSuspecter
	// UnlessSuspect runs fn unless the store is in chain-suspect, and then returns an error that wraps ErrChainSuspect
	// without running it. Entering chain-suspect waits for an fn already running, so none runs after the entry returns.
	// fn must not write to the store.
	UnlessSuspect(fn func() error) error
}

// ErrNotFound is returned by single-row reads.
var ErrNotFound = errors.New("store: not found")

// IDTooLongError is an append the database refused because an identifier is too long for the index over it. Nothing
// was written. It names the record's field, "" when the database does not say which, and never holds the value.
type IDTooLongError struct{ Field string }

func (e *IDTooLongError) Error() string {
	if e.Field == "" {
		return "an identifier is too long to index"
	}
	return e.Field + " is too long to index"
}

// ServingObject names one serving object (an InferenceService) of a target across API versions: its API group (the
// part of apiVersion before the "/", "" for the core group), kind, namespace and name. store.Reader.LatestModel
// matches it against a registration record's serving_models entries (CF-43).
type ServingObject struct{ Group, Kind, Namespace, Name string }

// LatestModelWindow bounds store.Reader.LatestModel (CF-43): the read looks only at the target's newest
// LatestModelWindow registration records that carry serving_models (a deploy.request or deploy.recorded of the
// change's app, env and cluster with the member, whatever its object, state, pull request or change), newest first,
// and matches the object among them. The read runs inside the Register transaction, so its work must not grow with
// the chain. An object whose newest naming record is older than the window reads as none (ErrNotFound): the plugin's
// reason then says "model is" as it does for a first registration, which is the fail-safe outcome. The hold does not
// depend on the read, and naming a model from further back would risk naming one long since replaced.
const LatestModelWindow = 500

// StateCleared is the state of a cleared change (gate.StateCleared; the store cannot import the gate).
//
// A change once written in it is ever cleared (CF-45), whatever state follows: cleared to superseded or exception is
// final, so the state alone cannot tell. The store keeps that beside the change (on Postgres the
// clearance_changes.ever_cleared column, set by PutChange and, for rows written before the column existed,
// backfilled in the background from the chain's deploy.clear records whose change state is cleared). Until a row is
// backfilled, and for a change with no row, the same chain records answer. A row whose state is
// cleared counts whatever the column says (a core that does not know the column may have cleared it). LatestModel reads it.
const StateCleared = "cleared"

// APIGroup is the API group of an apiVersion: the part before the "/", or "" when there is none.
func APIGroup(apiVersion string) string {
	g, _, found := strings.Cut(apiVersion, "/")
	if !found {
		return ""
	}
	return g
}

// Names says whether one serving_models entry of a record ({apiVersion, kind, namespace, name, values}) is o.
func (o ServingObject) Names(entry any) bool {
	m, _ := entry.(map[string]any)
	api, _ := m["apiVersion"].(string)
	kind, _ := m["kind"].(string)
	ns, _ := m["namespace"].(string)
	name, _ := m["name"].(string)
	return APIGroup(api) == o.Group && kind == o.Kind && ns == o.Namespace && name == o.Name
}

// Event is what a caller records: its fields, before the envelope (seq, schema, boundary, coverage, provider,
// subject, verified, claimed, prev_hash, hash) is added. An event may set boundary, coverage, subject and intent. Values must be what encoding/json would produce from JSON: string, bool,
// json.Number or float64, []any, map[string]any, nil.
type Event = map[string]any

// Record is a stored chain record: the event plus its envelope, exactly the object that was hashed plus "hash".
type Record = map[string]any

// Change is one row of clearance_changes. Record is the gate's own view of the change (gate.Change), stored as
// jsonb; the other fields are its indexed columns.
type Change struct {
	ID, App, Env, State, Repo, Head string
	PR                              int
	ExpiresAt                       time.Time
	Record                          json.RawMessage
}

// TreePeople is one row of clearance_tree_people: the people behind a tree (the gate's TreeRecord as JSON), keyed by
// the tree key (app, environment, cluster, repository and bound tree digest). It only grows and outlives every
// change on the tree.
type TreePeople struct {
	Key string
	// Target is the tree's target (app, environment, cluster, repository), and UpdatedAt when the record was written
	// or grown (the gate's clock): a target's recent records are read by (Target, UpdatedAt).
	Target    string
	UpdatedAt time.Time
	// HasSource is whether the record holds an author, merger or promoter: only such rows are in a target's window.
	HasSource bool
	Record    json.RawMessage
}

// Definition is one row of clearance_definitions: a cluster-pinned agent definition and its state.
type Definition struct {
	Name, State string
	Record      json.RawMessage
}

// TargetSet is one row of clearance_targets: the declared targets one source published (PUT /v1/targets/{source}),
// as the sorted JSON array the digest is of. Digest is the sha256 hex of Doc.
type TargetSet struct {
	Source, Digest string
	Doc            json.RawMessage
	UpdatedAt      time.Time
}

// ProtectionSet is one row of clearance_protection (G-ARGO-10c): the app/environment pairs one cluster's agent has
// reported as protected (PUT /v1/protection/{cluster}), as the sorted JSON array the digest is of. Digest is the sha256
// hex of Doc. ReportedAt is the newest report received (changed or not: how stale the cluster's agent is); ChangedAt
// is when Doc last changed.
type ProtectionSet struct {
	Cluster, Digest       string
	Doc                   json.RawMessage
	ReportedAt, ChangedAt time.Time
	// Seq is the number of the newest report taken (agents number their reports; it only goes up). WindowStart and
	// WindowCount bound how many reports are recorded per hour: the count of records written since WindowStart.
	Seq         int64
	WindowStart time.Time
	WindowCount int
	// AddCount counts, in the same window, the records of reports that only ADD pairs (their own, larger bound).
	AddCount int
}

// Token is one row of clearance_tokens: the clearance token issued for a cleared change (C-1), in both its
// encodings. One per change: a refresh replaces the row and keeps its nonce; a new clearance of the change replaces
// the nonce. A revoked token (a new head superseded it, or it lapsed) keeps its row with RevokedAt set.
type Token struct {
	ChangeID, Cluster, Nonce, KeyID string
	IssuedAt, ExpiresAt             time.Time
	RevokedAt                       *time.Time
	Envelope                        json.RawMessage // the DSSE envelope
	JWT                             string
}

// SigningKey is one row of clearance_signing_keys: a token verification key the core has signed with (GET
// /v1/keys). RetiredAt is set when the core started with another key. RevokedAt is set when an admin revoked the
// key: a revoked key verifies no clearance token, packet credential or grant feed (GET /v1/keys stops serving it), and
// UseSigningKey refuses it for good. Only a retired key can be revoked. The statement keys (GET /v1/statement-keys) are read from the same
// rows and a revoked key is left out of them too (a revoked key is revoked for statements); otherwise they are a separate set with their own rules.
type SigningKey struct {
	KeyID     string
	JWK       json.RawMessage
	CreatedAt time.Time
	RetiredAt *time.Time
	RevokedAt *time.Time
}

// ErrKeyRevoked is returned by UseSigningKey for a key that was revoked: a revoked key is never used again.
var ErrKeyRevoked = errors.New("store: the signing key was revoked")

// ErrKeyInUse is returned by RevokeSigningKey for the key in use: rotate first.
var ErrKeyInUse = errors.New("store: the signing key is the one in use")

// Attestation is one row of clearance_attestations (C-2): the signed change attestation of a change whose deploy
// reported an outcome. One per change. Digest is "sha256:<hex>" of the DSSE envelope (attest.EnvelopeDigest); Bundle
// is the Sigstore bundle (DSSE envelope plus verification material) GET /v1/clearances/{id}/attestation serves.
// RekorLogIndex is nil when the backend logged nothing (a lab key with no Rekor).
type Attestation struct {
	ChangeID, Digest, Backend, KeyID string
	RekorLogIndex                    *int64
	RekorUUID                        string
	OutcomeSeq, RecordSeq            int64 // the deploy.outcome it attests; the deploy.attestation record that carries its digest
	CreatedAt                        time.Time
	Bundle                           json.RawMessage
}

// Packet is one row of clearance_packets (P-1): an evidence packet published to the core so a recipient can be given
// it. ID is "pk-" and the first 32 hex digits of Digest, the SHA-256 of the packet's MANIFEST.json (the packet's
// content address: the manifest lists the SHA-256 of every other file). Bundle is the packet directory as one JSON
// document (packet.Bundle), exactly as it was published and as it is served; Meta is what the core read of the
// packet's packet.json to place it. A packet is immutable: the same id is the same bytes.
type Packet struct {
	ID, Digest string
	Size       int64
	Meta       json.RawMessage
	Bundle     []byte
	CreatedAt  time.Time
}

// Breakglass is one row of clearance_breakglass (C-6): a break-glass window an admin opened. Record is the gate's
// view of it (gate.Breakglass) as jsonb; the other fields are its indexed columns. State is open or closed.
type Breakglass struct {
	ID, Cluster, Env, State string
	ExpiresAt               time.Time
	Record                  json.RawMessage
}

// Feed is one row of clearance_feeds: a cluster's signed grant feed (C-10), the latest only. Envelope is the DSSE
// envelope of a token.Feed; Tokens are the tokens it lists as clearance-api serves them beside it (a JSON array),
// kept in the same row so a reader never pairs a feed with tokens re-issued after it was signed.
type Feed struct {
	Cluster             string
	Seq                 int64
	KeyID               string
	IssuedAt, ExpiresAt time.Time
	Envelope            json.RawMessage
	Tokens              json.RawMessage
}

// Store is a writable core store.
type Store interface {
	Reader
	// Atomic runs fn in one transaction: every record appended and every row written through tx commits together,
	// or none does (fn's error, or a failed commit, rolls all of it back and the chain head with it).
	Atomic(ctx context.Context, fn func(tx Tx) error) error
	Close()
}

// Tx is the write side, valid only inside Atomic.
type Tx interface {
	Reader
	// Append writes event as the next chain record, sealed by w (evidence.Seal: the v1 envelope with w's provider,
	// intent capture and verified set), and returns the stored record (seq, envelope and hash added).
	Append(ctx context.Context, event Event, w evidence.Writer) (Record, error)
	PutChange(ctx context.Context, c Change) error
	// PutLastApplied writes the target's last applied change (an upsert by cluster, env and app).
	PutLastApplied(ctx context.Context, l LastApplied) error
	// PutGrantUse writes what the core knows about the use of a superseded change (an upsert by change id), and DeleteGrantUse
	// removes it (no error when there is none).
	PutGrantUse(ctx context.Context, u GrantUse) error
	DeleteGrantUse(ctx context.Context, changeID string) error
	// PutGrantAnswers writes whether the cluster's agent says which grants are in use (an upsert by cluster).
	PutGrantAnswers(ctx context.Context, cluster string, answers bool) error
	// PutCommitChange writes which change answered a commit's registration (an upsert by repo, head, env, app, cluster and target).
	PutCommitChange(ctx context.Context, c CommitChange) error
	// PutDeploymentRequest writes a deployment GitHub asked about. A second write of the same request replaces only the change that
	// keeps its entry; its commit and time stay.
	PutDeploymentRequest(ctx context.Context, d DeploymentRequest) error
	// PutTreePeople writes the tree's people (an upsert by key; the gate only ever writes a superset).
	PutTreePeople(ctx context.Context, t TreePeople) error
	ReplaceDefinitions(ctx context.Context, defs []Definition) error
	// PutTargets replaces the source's declared targets (an upsert by source).
	PutTargets(ctx context.Context, t TargetSet) error
	// PutProtection replaces the cluster's reported protected pairs (an upsert by cluster). ReportedAt is set to the
	// store's clock on every call; ChangedAt only when the digest differs from the row's.
	PutProtection(ctx context.Context, p ProtectionSet) error
	// PutToken writes the change's token (an upsert by change id).
	PutToken(ctx context.Context, t Token) error
	// PutFeed writes the cluster's signed grant feed (an upsert by cluster).
	PutFeed(ctx context.Context, f Feed) error
	// UseSigningKey records k as the key in use (inserted, or un-retired) and retires every other key at now.
	// It returns ErrKeyRevoked for a key that was revoked.
	UseSigningKey(ctx context.Context, k SigningKey, now time.Time) error
	// RevokeSigningKey marks the key revoked at now. It returns the row as it stands (already revoked: unchanged and
	// changed is false), ErrNotFound for a key the core never signed with and ErrKeyInUse for the key in use.
	RevokeSigningKey(ctx context.Context, keyID string, now time.Time) (key SigningKey, changed bool, err error)
	// PutBreakglass writes a break-glass window (an upsert by id).
	PutBreakglass(ctx context.Context, b Breakglass) error
	// PutAttestation writes the change's attestation (an upsert by change id).
	PutAttestation(ctx context.Context, a Attestation) error
	// PutPacket keeps a published packet (an insert by id: the id is the content's address, so a second put of the
	// same id leaves the first row).
	PutPacket(ctx context.Context, p Packet) error
}

// Reader is what both a Tx and the store outside a transaction can read.
type Reader interface {
	// Head is the last record's seq and hash (-1 and Genesis on an empty chain).
	Head(ctx context.Context) (seq int64, hash string, err error)
	// Records returns up to limit records with seq >= from, in seq order.
	Records(ctx context.Context, from int64, limit int) ([]Record, error)
	// Receipts are the records whose tool is in tools and whose effect names repo and pr (provenance).
	Receipts(ctx context.Context, repo string, pr int, tools []string) ([]Record, error)
	// EventRecord is the first record a provider wrote of kind (its tool) for the event the provider itself names
	// (source.name, source.event_id): the idempotency key of POST /v1/records. A record with no source.name matches an
	// event_id with source "". outside picks which records are looked at: false, those that count; true, the reports from a
	// sender that may not speak for their cluster (evidence.FromAnotherCluster). So such a report never stands in for the real
	// one, nor the real one for it. ErrNotFound when there is none.
	EventRecord(ctx context.Context, provider, kind, source, eventID string, outside bool) (Record, error)
	// LatestHealth is the newest observation.health record of the scope and source, from any writer (the core writes
	// one when an operation on monitoring flips a scope). ErrNotFound when there is none.
	LatestHealth(ctx context.Context, scope, source string) (Record, error)
	// LatestConfig is the newest deploy.config record the principal wrote (the last enforcement mode recorded for it).
	// ErrNotFound when there is none.
	LatestConfig(ctx context.Context, principal string) (Record, error)
	// LatestModel is the newest registration record of a pushed commit (pr 0) of the target (its change's app, env and
	// cluster) whose serving_models names object and whose model ran: a deploy.request whose change was ever cleared
	// (see StateCleared), or a record-only deploy.recorded (record-only is never refused). A change held and then denied,
	// expired or superseded never ran, so its registration is skipped (CF-45); one cleared and then superseded ran,
	// and counts. A pull request's check registration and a registration denied at once are skipped, and so are the
	// records of change except (a re-registration of a change, or a refresh of the same commit, does not read itself).
	// Only the target's newest LatestModelWindow records with serving_models are looked at: an object named only
	// further back reads as ErrNotFound. ErrNotFound when there is none.
	LatestModel(ctx context.Context, app, env, cluster string, object ServingObject, except string) (Record, error)
	// HasOutcome is whether any record names the decision at seq as its outcome_of.seq: the one-outcome-per-decision
	// check, answered by the outcome index on a Postgres store and by a scan in memory.
	HasOutcome(ctx context.Context, seq int64) (bool, error)
	// HasCoreStatement is whether a statement.issue record the core wrote itself is on the chain: its provider is
	// evidence.CoreProviderName, its boundary is deployment, and both tool and statement are among its verified fields.
	// A record with the same tool name written by a registered provider is not one.
	HasCoreStatement(ctx context.Context) (bool, error)
	// Assurance is the record's assurance state, kept beside it, never inside the hash.
	Assurance(ctx context.Context, seq int64) (string, error)

	Change(ctx context.Context, id string) (Change, error)
	ChangesForPR(ctx context.Context, repo string, pr int) ([]Change, error)
	ChangesForHead(ctx context.Context, repo, head string) ([]Change, error)
	// ChangesCleared are the app's changes to env in state cleared (G-ARGO-4: the Argo CD plugin finds a cleared
	// change by app, environment and tree digest, since Argo syncs the merge commit, not the PR head).
	ChangesCleared(ctx context.Context, app, env string) ([]Change, error)
	ChangesHolding(ctx context.Context) ([]Change, error)
	// ChangesApplied are the changes to cluster (a description's target.scope) and env whose outcome says applied, with
	// the outcome's time (outcome.at, RFC 3339 to the second) at or after since and before until, in the order of
	// their outcome records (outcome.seq), at most limit (SDK-11's readback fold, D-12). Which rows a window with more
	// than limit gives is the store's choice: the caller only learns that there are more.
	ChangesApplied(ctx context.Context, cluster, env string, since, until time.Time, limit int) ([]Change, error)
	// LastApplied is the change last applied on the target (ErrNotFound when no outcome said applied): one primary-key read.
	LastApplied(ctx context.Context, cluster, env, app string) (LastApplied, error)
	// LapsedRunning are the ids of the changes that are their target's last applied one, in time (LastApplied.InTime), still
	// in state cleared, and whose token is revoked: the ones whose token lapsed at the horizon in a core that did not
	// except the running version. By id, at most limit.
	LapsedRunning(ctx context.Context, limit int) ([]string, error)
	// GrantUse is the change's row of PutGrantUse (ErrNotFound when it has none).
	GrantUse(ctx context.Context, changeID string) (GrantUse, error)
	// GrantUsesOpen are the cluster's rows of PutGrantUse without an answer (InUse false), and GrantUsesOf all of one target's.
	// Both by change id.
	GrantUsesOpen(ctx context.Context, cluster string) ([]GrantUse, error)
	GrantUsesOf(ctx context.Context, cluster, env, app string) ([]GrantUse, error)
	// GrantAnswers is what PutGrantAnswers wrote for the cluster last (false when nothing did).
	GrantAnswers(ctx context.Context, cluster string) (bool, error)
	// CommitChanges are the commit's rows of PutCommitChange, by env, app, cluster and target.
	CommitChanges(ctx context.Context, repo, head string) ([]CommitChange, error)
	// HoldingLinkedTo are the commits with a row of PutCommitChange that names the change and with a change of their own that
	// holds in the row's environment: the ones whose deployments may wait. Each once, by repo, head and env.
	HoldingLinkedTo(ctx context.Context, changeID string) ([]CommitEnv, error)
	// DeploymentRequests are what GitHub asked about one run and environment, oldest first.
	DeploymentRequests(ctx context.Context, repo string, runID int64, environment string) ([]DeploymentRequest, error)
	// CountHolding is how many changes in state holding name cluster in their record (CF-38's grant report): a count, not
	// the records, so a report every few seconds costs one indexed read.
	CountHolding(ctx context.Context, cluster string) (int, error)
	// TreePeople is the people behind the tree key (ErrNotFound when none is recorded): one primary-key read.
	TreePeople(ctx context.Context, key string) (TreePeople, error)
	// TreePeopleForTarget are the target's records that hold an author, merger or promoter (HasSource), written or grown at or after since, newest first, at most limit
	// (the caller asks for one more than it will use, to know it was cut): one indexed read.
	TreePeopleForTarget(ctx context.Context, target string, since time.Time, limit int) ([]TreePeople, error)
	// ChangesUndelivered are the changes with a deployment whose delivered is false (the GitHub App retries them).
	ChangesUndelivered(ctx context.Context) ([]Change, error)
	Definitions(ctx context.Context) ([]Definition, error)
	// Targets are the declared target sets, one per source, by source.
	Targets(ctx context.Context) ([]TargetSet, error)
	// Protections are the protected pairs each cluster's agent reported, by cluster.
	Protections(ctx context.Context) ([]ProtectionSet, error)
	// Token is the change's token (ErrNotFound when it has none).
	Token(ctx context.Context, changeID string) (Token, error)
	// TokensDue are the tokens not revoked that expire before due or are signed by a key other than keyID: the
	// ones a refresh re-issues (or revokes), oldest expiry first, at most limit.
	TokensDue(ctx context.Context, due time.Time, keyID string, limit int) ([]Token, error)
	// SigningKeys are the keys in use or retired after since, newest first.
	SigningKeys(ctx context.Context, since time.Time) ([]SigningKey, error)
	// LiveTokens are cluster's tokens not revoked and not expired at now, by change id, at most limit.
	LiveTokens(ctx context.Context, cluster string, now time.Time, limit int) ([]Token, error)
	// Feed is the cluster's signed grant feed (ErrNotFound when none was signed).
	Feed(ctx context.Context, cluster string) (Feed, error)
	// Attestation is the change's attestation (ErrNotFound when it has none).
	Attestation(ctx context.Context, changeID string) (Attestation, error)
	// Packet is a published packet (ErrNotFound when there is none).
	Packet(ctx context.Context, id string) (Packet, error)
	// Breakglass is one break-glass window (ErrNotFound when there is none).
	Breakglass(ctx context.Context, id string) (Breakglass, error)
	// BreakglassOpen are the windows still open (not yet reconciled), soonest expiry first.
	BreakglassOpen(ctx context.Context) ([]Breakglass, error)
	// FeedClusters are the clusters with a token (live or revoked) or a feed: the ones whose feed the core signs.
	FeedClusters(ctx context.Context) ([]string, error)
}
