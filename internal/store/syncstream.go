package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// A mirrored stream (docs/sync.md, C-25) is a verified, verbatim copy of another chain, kept beside the instance's own
// chain: a registered stream row, the sender's sealed records byte for byte, the checkpoints the sender signed and one
// attestation row per partial attestation. Record, checkpoint and attestation rows are immutable: this interface has no
// update or delete of them. The stream row's head, frontier and attested count move forward only, in the
// transaction that writes the rows they describe. Registration fields change only through ReplaceSyncRegistration (the
// keys, the principals and the readers); nothing deletes a stream.

// Bindings of a stream (docs/sync.md, Binding a continuation to its sender).
const (
	SyncBindingCheckpoint = "checkpoint"
	SyncBindingNone       = "none"
)

// SyncStream is a stream's row. Hashes are lowercase hex SHA-256 as the chain writes them; Frontier and
// AnchorFrontier are RFC 6962 compact-range node hashes in hex, largest subtree first.
type SyncStream struct {
	ID string
	// Origin and VKeys pin the sender's checkpoints (C2SP signed-note verifier keys, public).
	Origin     string
	VKeys      []string
	Principals []string // globs of the callers that may write and read the stream
	// Readers are globs of the callers that may read the stream and never write it; nil is none.
	Readers []string
	Binding string

	// The anchor is the head the stream starts at (count 0 and the genesis hash: from the sender's first record) and the
	// frontier of its first AnchorCount leaves.
	AnchorCount    int64
	AnchorHash     string
	AnchorFrontier []string

	// The head: how many records the stream holds (the anchor's included) and the hash of the last, and the frontier of
	// the tree over them, which is all that is needed to extend the tree.
	HeadCount int64
	HeadHash  string
	Frontier  []string
	// AttestedCount is the cached largest of every attestation's n and every checkpoint's size.
	AttestedCount int64
	// Diverged marks a stream with no binding whose checkpoint contradicted what it held: it accepts no more writes.
	Diverged  bool
	CreatedAt time.Time
}

// SyncRecord is one mirrored record: the sender's canonical bytes, verbatim.
type SyncRecord struct {
	Seq        int64
	Hash       string
	Tool       string
	Raw        []byte
	ReceivedAt time.Time
}

// SyncCheckpoint is a verified checkpoint of the sender's, with the signed note as it was sent.
type SyncCheckpoint struct {
	Stream     string
	Size       int64
	Root       string
	Note       string
	ReceivedAt time.Time
}

// SyncAttestation is one partial attestation: a batch of a checkpoint stream that ended at N below the signed size,
// with the signed note it was bound to and the consistency proof from N to that note's size. It is kept for good.
type SyncAttestation struct {
	Stream     string
	N          int64
	Note       string
	Proof      []string
	ReceivedAt time.Time
}

// The stream refusals.
var (
	// ErrSyncStreamExists is a stream id that is registered already.
	ErrSyncStreamExists = errors.New("store: the stream is registered already")
	// ErrSyncStale is a batch verified against a head the stream no longer has.
	ErrSyncStale = errors.New("store: the stream's head moved since the batch was verified")
	// ErrSyncBackward is a write that would move a stream's head or attested count back, or that does not fit the rows it
	// describes.
	ErrSyncBackward = errors.New("store: a stream moves forward only")
	// ErrSyncDiverged is a write to a stream that diverged.
	ErrSyncDiverged = errors.New("store: the stream diverged and takes no more writes")
)

// SyncBatch is what one accepted batch writes, in one transaction: the new records, the head they make, and the
// attestation or checkpoint that covers them.
type SyncBatch struct {
	Stream string
	// WasCount and WasHash are the head the batch was verified against: the write is conditional on it.
	WasCount int64
	WasHash  string
	// Records are the new records only, seq WasCount, WasCount+1, ...
	Records []SyncRecord
	// HeadCount, HeadHash and Frontier are the stream's after the batch.
	HeadCount int64
	HeadHash  string
	Frontier  []string
	// AttestedCount is the stream's attested count after the batch (never below the one it had).
	AttestedCount int64
	// Attestation, when set, is the partial attestation row of the batch; Checkpoint a checkpoint row (the batch ended at
	// the signed size). A row already held for the same n or size is left as it is.
	Attestation *SyncAttestation
	Checkpoint  *SyncCheckpoint
}

// CheckSyncBatch is the rule every implementation applies before it writes a batch to cur: the head is the one the batch
// was verified against, the records are the contiguous continuation, and nothing moves backward.
func CheckSyncBatch(cur SyncStream, b SyncBatch) error {
	switch {
	case cur.Diverged:
		return ErrSyncDiverged
	case b.WasCount != cur.HeadCount || b.WasHash != cur.HeadHash:
		return ErrSyncStale
	case b.HeadCount != b.WasCount+int64(len(b.Records)):
		return fmt.Errorf("%w: the head is not the held head plus the new records", ErrSyncBackward)
	case len(b.Records) == 0 && b.HeadHash != b.WasHash, len(b.Records) > 0 && b.HeadHash != b.Records[len(b.Records)-1].Hash:
		return fmt.Errorf("%w: the head hash is not the last record's", ErrSyncBackward)
	case b.AttestedCount < cur.AttestedCount || b.AttestedCount > b.HeadCount:
		return fmt.Errorf("%w: the attested count is %d, held %d, head %d", ErrSyncBackward, b.AttestedCount, cur.AttestedCount, b.HeadCount)
	}
	for i, r := range b.Records {
		if r.Seq != b.WasCount+int64(i) {
			return fmt.Errorf("%w: record %d is not the next position", ErrSyncBackward, r.Seq)
		}
	}
	return nil
}

// SyncReader reads the mirrored streams. The in-memory store and Postgres implement it, on a store, a read-only reader
// and a transaction alike.
type SyncReader interface {
	// SyncStream is the stream's row (ErrNotFound when it is not registered).
	SyncStream(ctx context.Context, id string) (SyncStream, error)
	// SyncHashes are the hashes of the records with seq in [from, to), in order: fewer when the stream holds fewer.
	SyncHashes(ctx context.Context, id string, from, to int64) ([]string, error)
	// SyncRecords are up to limit records with seq at or above from, in order.
	SyncRecords(ctx context.Context, id string, from int64, limit int) ([]SyncRecord, error)
	// SyncCheckpoints are up to limit of the verified checkpoints held with a size above after, by size: one page by key
	// (after is -1 for the first).
	SyncCheckpoints(ctx context.Context, id string, after int64, limit int) ([]SyncCheckpoint, error)
	// LatestSyncCheckpoint is the verified checkpoint of the largest size (ErrNotFound when none is held).
	LatestSyncCheckpoint(ctx context.Context, id string) (SyncCheckpoint, error)
	// SyncAttestations are up to limit of the partial attestations held with an n above after, by n: one page by key.
	SyncAttestations(ctx context.Context, id string, after int64, limit int) ([]SyncAttestation, error)
	// SyncNoteCounts are how many checkpoints and attestations the stream holds: an index-only count, no row is returned.
	SyncNoteCounts(ctx context.Context, id string) (checkpoints, attestations int64, err error)
	// SyncNotes are up to limit notes of the kind (SyncNoteCheckpoint or SyncNoteAttestation) whose size (a checkpoint's
	// size, an attestation's n) lies in [lo, hi], newest (largest) first. It reads the (stream, size) primary key, so the
	// work is bounded by limit, not by the stream's age.
	SyncNotes(ctx context.Context, id, kind string, lo, hi int64, limit int) ([]SyncNote, error)
}

// SyncPrincipals is a store that can list the write principals of all registered streams: the globs, in no order, a repeat
// included. The stores in this repository do.
type SyncPrincipals interface {
	SyncPrincipals(ctx context.Context) ([]string, error)
}

// The kinds of SyncNote.
const (
	SyncNoteCheckpoint  = "checkpoint"
	SyncNoteAttestation = "attestation"
)

// SyncNote is the part of a checkpoint or an attestation the witness re-check needs: its place and its signed note.
type SyncNote struct {
	Size int64 // a checkpoint's size, an attestation's n
	Note string
}

// SyncWriter writes the mirrored streams; a Tx implements it.
type SyncWriter interface {
	// RegisterSyncStream records a new stream (ErrSyncStreamExists when the id is taken). Head fields are set from the anchor.
	RegisterSyncStream(ctx context.Context, s SyncStream) error
	// ReplaceSyncRegistration replaces a registered stream's keys, principals and readers (a key rotation), the only
	// registration fields that change; no readers clears them. ErrNotFound for a stream that is not registered.
	ReplaceSyncRegistration(ctx context.Context, id string, vkeys, principals, readers []string) error
	// AppendSyncBatch writes a batch (CheckSyncBatch). It is the only way a stream's head moves.
	AppendSyncBatch(ctx context.Context, b SyncBatch) error
	// AddSyncCheckpoint stores a verified checkpoint and raises the attested count to attested (never lowers it), and
	// reports whether the row is new (a checkpoint of that size already held is left as it is).
	AddSyncCheckpoint(ctx context.Context, c SyncCheckpoint, attested int64) (added bool, err error)
	// MarkSyncDiverged marks a stream with no binding as diverged; it takes no more writes.
	MarkSyncDiverged(ctx context.Context, id string) error
}
