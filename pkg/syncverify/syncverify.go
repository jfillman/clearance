// Package syncverify is the shared verifier of the sync protocol (docs/sync.md, C-23): what a receiver, and anything
// that sits in front of one, runs on a batch before it is stored.
//
// It is an exported package, not internal/, because a program in another module imports the core by tag and Go
// refuses an internal/ path across modules. The same code is therefore the core's receive path and a front's early
// check, and the two cannot drift. It reuses what the core already has and adds no dependency:
//
//   - the hash chain is internal/evidence's Verifier (seq, prev_hash and the recomputed record hash);
//   - the Merkle tree is github.com/transparency-dev/merkle (rfc6962 hashing, compact ranges, proof): the code the
//     ledger already imports;
//   - the signed note is golang.org/x/mod/sumdb/note with github.com/transparency-dev/formats/log (the C2SP
//     tlog-checkpoint text): also the ledger's.
//
// Nothing here touches a store, the network or a clock. Every function answers from its arguments, so a refusal is
// the same wherever it is computed. A refusal is a *Failure: a stable Code (the error vocabulary of
// contract/sync.schema.json), the index of the record or entry it is about, and whether resending the same request
// could ever succeed.
//
// Stability: Stable (docs/consumers.md): the exported API changes only under the version policy and the deprecation rule.
package syncverify

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/jfillman/clearance/internal/evidence"
)

// Genesis is the prev_hash of record 0: the hash a stream's head has before it holds anything.
const Genesis = evidence.Genesis

// The error vocabulary. Each is a value of the "code" of a refusal in docs/sync.md and of the error schema
// (contract/sync.schema.json, $defs.errorCode); a test holds the two lists equal.
const (
	// The entries route (producer A).
	CodeInvalidEntry      = "invalid-entry"       // the entry fails the kind's schema or a size limit
	CodeKeyReused         = "key-reused"          // the key is held, for a different body
	CodeKindNotAllowed    = "kind-not-allowed"    // a kind other than the entries route's
	CodeStoreUnavailable  = "store-unavailable"   // the database refused or timed out
	CodeInvalidRequest    = "invalid-request"     // the envelope is not what the route takes (a batch-level 400)
	CodeTooLarge          = "too-large"           // over a size limit (a batch-level 413)
	CodeUnknownStream     = "unknown-stream"      // the stream id is not registered (404)
	CodeChainBroken       = "chain-broken"        // a record's seq, prev_hash or hash is wrong
	CodeInvalidRecord     = "invalid-record"      // a record's schema, size or storability is wrong
	CodeGap               = "gap"                 // the batch starts above what is held (409)
	CodeFork              = "fork"                // the batch disagrees with a record already held (409)
	CodeBadProof          = "bad-proof"           // the consistency proof does not link the batch to the signed root
	CodeBadCheckpoint     = "bad-checkpoint"      // the note does not parse, is of another origin or is not signed by a stream key
	CodeRootMismatch      = "root-mismatch"       // the checkpoint's root is not the root of the held hashes
	CodeAheadOfRecords    = "ahead-of-records"    // the checkpoint covers records the receiver does not hold (409)
	CodeBeforeAnchor      = "before-anchor"       // the checkpoint is smaller than the stream's anchor (409)
	CodeCheckpointNeeded  = "checkpoint-required" // a checkpoint stream's batch carries no checkpoint
	CodeCheckpointStale   = "checkpoint-stale"    // a checkpoint smaller than, or in conflict with, one already accepted
	CodeDiverged          = "diverged"            // a stream with no binding whose later checkpoint contradicted what it held (409)
	CodeWitnessUnverified = "witness-unverified"  // the receiver is configured with witness keys and the checkpoint's cosignatures do not satisfy them (409)
)

// Codes lists every code of the vocabulary, in the order docs/sync.md and the schema give them.
var Codes = []string{CodeInvalidEntry, CodeKeyReused, CodeKindNotAllowed, CodeStoreUnavailable, CodeInvalidRequest,
	CodeTooLarge, CodeUnknownStream, CodeChainBroken, CodeInvalidRecord, CodeGap, CodeFork, CodeBadProof,
	CodeBadCheckpoint, CodeRootMismatch, CodeAheadOfRecords, CodeBeforeAnchor, CodeCheckpointNeeded, CodeCheckpointStale,
	CodeDiverged, CodeWitnessUnverified}

// Failure is one refusal: which record or entry, which code, in words, and whether the same request can succeed on
// a retry. Message names an index and a reason from the verifier, never a field's content.
type Failure struct {
	// Index is the position in the request of the record or entry the refusal is about (0 for a refusal of the
	// whole request).
	Index int
	// Seq is the chain sequence the refusal is about, or -1 when it is about no one record.
	Seq       int64
	Code      string
	Message   string
	Retryable bool
}

func (f *Failure) Error() string {
	if f.Seq >= 0 {
		return fmt.Sprintf("syncverify: %s at index %d (seq %d): %s", f.Code, f.Index, f.Seq, f.Message)
	}
	return fmt.Sprintf("syncverify: %s at index %d: %s", f.Code, f.Index, f.Message)
}

func fail(index int, seq int64, code string, retryable bool, format string, a ...any) *Failure {
	return &Failure{Index: index, Seq: seq, Code: code, Retryable: retryable, Message: fmt.Sprintf(format, a...)}
}

// Head is a stream's held head: how many records it holds and the hash of the last (Genesis when it holds none).
type Head struct {
	Count int64  `json:"count"`
	Hash  string `json:"hash"`
}

// Start is the head of an empty stream.
func Start() Head { return Head{Count: 0, Hash: Genesis} }

// Limits are the size limits of the sync routes (docs/sync.md, Limits): the defaults, and the ceilings a setting can
// never raise past. A zero field means its default; a field over its ceiling is refused by Validate.
type Limits struct {
	MaxEntries     int // entries per entries batch
	MaxEntryBytes  int // one entry's canonical record
	MaxRecords     int // records per mirror batch
	MaxRecordBytes int // one mirrored record, canonical
	MaxNoteBytes   int // one checkpoint note
}

// The defaults and ceilings of docs/sync.md. The body limits of a request (1 MiB and 4 MiB by default) are the
// route's, not the verifier's: it is given parsed values.
const (
	DefaultMaxEntries     = 100
	CeilingMaxEntries     = 500
	DefaultMaxEntryBytes  = 16 << 10
	CeilingMaxEntryBytes  = 64 << 10
	DefaultMaxRecords     = 500
	CeilingMaxRecords     = 2000
	DefaultMaxRecordBytes = 64 << 10
	CeilingMaxRecordBytes = 256 << 10
	DefaultMaxNoteBytes   = 8 << 10
	CeilingMaxNoteBytes   = 16 << 10
	// MaxFieldText is the cap of any string field: the same number POST /v1/records holds a provider record to.
	MaxFieldText = 4 << 10
	// MaxKeyLength is the longest idempotency key.
	MaxKeyLength = 200
)

// Defaulted returns l with every zero field replaced by its default.
func (l Limits) Defaulted() Limits {
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	def(&l.MaxEntries, DefaultMaxEntries)
	def(&l.MaxEntryBytes, DefaultMaxEntryBytes)
	def(&l.MaxRecords, DefaultMaxRecords)
	def(&l.MaxRecordBytes, DefaultMaxRecordBytes)
	def(&l.MaxNoteBytes, DefaultMaxNoteBytes)
	return l
}

// Validate refuses a limit that is negative or over its ceiling (after Defaulted).
func (l Limits) Validate() error {
	l = l.Defaulted()
	for _, c := range []struct {
		name    string
		v, ceil int
	}{{"entries per batch", l.MaxEntries, CeilingMaxEntries}, {"one entry", l.MaxEntryBytes, CeilingMaxEntryBytes},
		{"records per batch", l.MaxRecords, CeilingMaxRecords}, {"one record", l.MaxRecordBytes, CeilingMaxRecordBytes},
		{"a checkpoint note", l.MaxNoteBytes, CeilingMaxNoteBytes}} {
		if c.v < 1 || c.v > c.ceil {
			return fmt.Errorf("syncverify: the limit on %s is 1 to %d, got %d", c.name, c.ceil, c.v)
		}
	}
	return nil
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsHash says whether s is a lowercase hex SHA-256, as the chain writes its hashes.
func IsHash(s string) bool { return hex64.MatchString(s) }

// ErrBadSizes is returned by VerifyConsistency for tree sizes that cannot have a consistency proof.
var ErrBadSizes = errors.New("syncverify: the sizes cannot have a consistency proof")

// ErrBadProof is returned by VerifyConsistency for a proof that does not link the two roots.
var ErrBadProof = errors.New("syncverify: the consistency proof does not link the two roots")
