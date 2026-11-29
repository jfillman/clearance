package syncverify

import (
	"bytes"
	"errors"
	"fmt"

	f_log "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
)

// Checkpoint is a signed checkpoint of a sender's log that verified: the origin it names, the number of records it
// covers and the RFC 6962 root over them, with the note as it was sent.
type Checkpoint struct {
	Origin string
	Size   int64
	Root   []byte
	Note   []byte
}

// VerifyCheckpointNote checks a checkpoint note (C2SP tlog-checkpoint inside a signed note) the way a receiver does
// before it stores or uses one:
//
//   - the note is at most lim.MaxNoteBytes (CodeTooLarge otherwise);
//   - every key in vkeys is a signed-note verifier key named origin (several, for the sender's own key rotation: a
//     rotation keeps the log's name). A key of another name is a registration error, refused here, not skipped;
//   - the note parses, and at least one signature on it verifies under one of vkeys: a note signed only by an unknown
//     key, or by a key of another name, verifies as nothing (CodeBadCheckpoint);
//   - the origin line of the checkpoint equals origin (CodeBadCheckpoint): a note correctly signed for one log
//     cannot be passed off as another's.
//
// Witness cosignatures on the note are not required and are ignored here; the receiver verifies them separately
// against the witness keys it is configured with, if any. A failure carries no part of the note.
func VerifyCheckpointNote(raw []byte, origin string, vkeys []string, lim Limits) (Checkpoint, *Failure) {
	lim = lim.Defaulted()
	if len(raw) > lim.MaxNoteBytes {
		return Checkpoint{}, fail(0, -1, CodeTooLarge, false, "the checkpoint note is over %d bytes", lim.MaxNoteBytes)
	}
	if origin == "" || len(vkeys) == 0 {
		return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "the stream has no origin or no key to verify a checkpoint with")
	}
	vs := make([]note.Verifier, 0, len(vkeys))
	for i, k := range vkeys {
		v, err := note.NewVerifier(k)
		if err != nil {
			return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "registered key %d is not a signed-note verifier key", i)
		}
		if v.Name() != origin {
			return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "registered key %d is not named for the stream's origin", i)
		}
		vs = append(vs, v)
	}
	n, err := note.Open(raw, note.VerifierList(vs...))
	if err != nil {
		var unverified *note.UnverifiedNoteError
		if errors.As(err, &unverified) {
			return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "no signature on the note verifies under the stream's keys")
		}
		return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "the checkpoint is not a signed note")
	}
	var cp f_log.Checkpoint
	if _, err := cp.Unmarshal([]byte(n.Text)); err != nil {
		return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "the signed text is not a checkpoint")
	}
	if cp.Origin != origin {
		return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "the checkpoint is of another origin than the stream's")
	}
	if len(cp.Hash) != hasher.Size() || cp.Size > 1<<62 {
		return Checkpoint{}, fail(0, -1, CodeBadCheckpoint, false, "the checkpoint's root or size is malformed")
	}
	return Checkpoint{Origin: cp.Origin, Size: int64(cp.Size), Root: cp.Hash, Note: bytes.Clone(raw)}, nil
}

// CheckAgainstHeld holds a verified checkpoint to what the receiver holds (docs/sync.md, Checkpoints, steps 4 and 5),
// for a checkpoint that arrives alone: size is within what is held and not before the anchor, and the root is the
// one recomputed over the held hashes, not trusted. anchorCount is the stream's anchor (0 for a stream from
// genesis), headCount the records held, and heldRoot the RFC 6962 root over the first cp.Size leaves, computed by
// the caller with Root (a frontier plus the held hashes from the anchor on) or kept by an Accumulator.
func CheckAgainstHeld(cp Checkpoint, anchorCount, headCount int64, heldRoot []byte) *Failure {
	switch {
	case cp.Size < anchorCount:
		return fail(0, -1, CodeBeforeAnchor, false, "the checkpoint covers %d records, the stream starts at %d", cp.Size, anchorCount)
	case cp.Size > headCount:
		return fail(0, -1, CodeAheadOfRecords, true, "the checkpoint covers %d records, the stream holds %d: send the records first", cp.Size, headCount)
	case !bytes.Equal(cp.Root, heldRoot):
		return fail(0, -1, CodeRootMismatch, false, "the checkpoint's root is not the root of the %d records held", cp.Size)
	}
	return nil
}

// CheckMonotonic holds a checkpoint to the last one accepted (docs/sync.md, Checkpoints, step 6): never smaller
// (but a smaller one that is consistent is stored as evidence by the caller and does not lower the count, so this
// reports CodeCheckpointStale and leaves that decision to it), and the same size must carry the same root.
func CheckMonotonic(cp, last Checkpoint) *Failure {
	switch {
	case cp.Size == last.Size && !bytes.Equal(cp.Root, last.Root):
		return fail(0, -1, CodeCheckpointStale, false, "a checkpoint of size %d with another root is held", cp.Size)
	case cp.Size < last.Size:
		return fail(0, -1, CodeCheckpointStale, false, "a checkpoint of size %d is held, this is %d", last.Size, cp.Size)
	}
	return nil
}

// String names a checkpoint for a log line: origin and size, never the note.
func (c Checkpoint) String() string { return fmt.Sprintf("%s@%d", c.Origin, c.Size) }
