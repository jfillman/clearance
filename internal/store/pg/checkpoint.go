package pg

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// verifiedCheckpointsDDL is migration 5: the signed verified checkpoints (FS-4). The table is not part of the evidence
// chain and `clearance chain verify` never reads it. It is an expand migration: a core of the release before neither reads
// nor writes it.
const verifiedCheckpointsDDL = `
CREATE TABLE IF NOT EXISTS clearance_verified_checkpoints (
  count  bigint      PRIMARY KEY,
  head   text        NOT NULL,
  origin text        NOT NULL,
  key_id text        NOT NULL,
  sig    bytea       NOT NULL,
  at     timestamptz NOT NULL
);
`

// CheckpointMagic is the first line of the signed bytes of a verified checkpoint. It names the encoding and its version, so
// a signature made for this purpose is never valid for another.
const CheckpointMagic = "clearance verified checkpoint v1"

// maxCheckpointsRead bounds how many checkpoint rows one start looks at, newest first.
const maxCheckpointsRead = 64

// CheckpointMessage is the exact byte string a verified checkpoint signs: four lines, each ending in "\n".
//
//	clearance verified checkpoint v1
//	<origin>
//	<count, decimal, no sign or padding>
//	<head, the hash of record count-1>
//
// origin is the ledger's origin or the signing key's id. It holds no control character. The signature over the bytes is
// Ed25519 (the ledger log key) or ECDSA P-256 over their SHA-256, ASN.1 DER (the signing key), by the key named in key_id.
// testdata/checkpoint-v1.json pins the bytes of one example.
func CheckpointMessage(count int64, head, origin string) ([]byte, error) {
	if count <= 0 {
		return nil, errors.New("pg: a checkpoint covers at least one record")
	}
	if origin == "" || strings.IndexFunc(origin, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return nil, errors.New("pg: a checkpoint's origin is not empty and holds no control character")
	}
	if len(head) != 64 || strings.Trim(head, "0123456789abcdef") != "" {
		return nil, errors.New("pg: a checkpoint's head is a record hash (64 lowercase hex)")
	}
	return []byte(CheckpointMagic + "\n" + origin + "\n" + strconv.FormatInt(count, 10) + "\n" + head + "\n"), nil
}

// CheckpointVerifier is a key the core holds, to check a checkpoint's signature.
type CheckpointVerifier struct {
	KeyID  string
	Origin string
	// Verify reports whether sig is the key's signature of msg (a CheckpointMessage).
	Verify func(msg, sig []byte) bool
}

// CheckpointSigner signs a checkpoint with the key in use.
type CheckpointSigner interface {
	// Origin is the ledger's origin or the signing key's id.
	Origin() string
	// Sign signs msg and returns the id of the key that signed.
	Sign(ctx context.Context, msg []byte) (keyID string, sig []byte, err error)
}

// The refusals of a start from a checkpoint. Open returns an error that wraps one of them (errors.Is).
var (
	// ErrCheckpointChainShort: a checkpoint with a valid signature covers more records than the chain holds, so the chain was
	// truncated or restored from an older copy.
	ErrCheckpointChainShort = errors.New("pg: the chain is shorter than a signed verified checkpoint: it was truncated or restored from an older copy")
	// ErrCheckpointHeadMismatch: the hash of the record a valid checkpoint ends at is not the checkpoint's head, so the chain
	// was rewritten from some record at or before it.
	ErrCheckpointHeadMismatch = errors.New("pg: the chain disagrees with a signed verified checkpoint: a record it covers was changed")
	// ErrCheckpointExists: WriteCheckpoint stored nothing because a row already exists for that count. It is never replaced,
	// whoever signed it: after a key rotation that row may be one the core can no longer verify, and the next checkpoint is
	// then the first one written at a higher count.
	ErrCheckpointExists = errors.New("pg: a checkpoint is already stored for this count and was not replaced")
)

// Why a checkpoint was not used (StartInfo.Skipped).
const (
	SkipUnknownKey   = "unknown-key"
	SkipBadSignature = "bad-signature"
	SkipBadOrigin    = "origin-mismatch"
	SkipMalformed    = "malformed"
)

// StartInfo says where the open's verification began.
type StartInfo struct {
	// FromCheckpoint is true when it began at a checkpoint; Count and At are that checkpoint's.
	FromCheckpoint bool
	Count          int64
	At             time.Time
	// Why, when it began at genesis, is why no checkpoint was used.
	Why string
	// Skipped are the checkpoints newer than the one used (or all of them) that did not verify: "count=N reason".
	Skipped []string
}

// StartedFrom is where Open began verifying.
func (s *Store) StartedFrom() StartInfo { return s.start }

type storedCheckpoint struct {
	count             int64
	head, origin, key string
	sig               []byte
	at                time.Time
	// atFinite is false when the stored time is 'infinity' or '-infinity': the row is malformed.
	atFinite bool
}

// chooseStart picks the checkpoint Open verifies from: the newest whose signature verifies with a key the core holds. A
// checkpoint that does not verify is skipped and named in the log; the chain is verified from genesis if none is left. A
// checkpoint that does verify but disagrees with the chain is a refusal, not a skip.
func (s *Store) chooseStart(ctx context.Context) (evidence.Checkpoint, StartInfo, error) {
	info := StartInfo{}
	genesis := func(why string) (evidence.Checkpoint, StartInfo, error) {
		info.Why = why
		return evidence.Start, info, nil
	}
	if s.opt.CheckpointKeys == nil {
		return genesis("the core holds no checkpoint key")
	}
	held, err := s.opt.CheckpointKeys(ctx)
	if err != nil {
		s.opt.Logger.Warn("clearance store: the checkpoint keys could not be read; verifying from genesis", "error", err)
		return genesis("the checkpoint keys could not be read")
	}
	byID := map[string]CheckpointVerifier{}
	for _, v := range held {
		byID[v.KeyID] = v
	}
	cctx, cancel := deadline(ctx, s.opt)
	rows, err := s.conn.Query(cctx, `SELECT count, head, origin, key_id, sig, at FROM clearance_verified_checkpoints ORDER BY count DESC LIMIT $1`, maxCheckpointsRead)
	if err != nil {
		cancel()
		return evidence.Start, info, fmt.Errorf("pg: read verified checkpoints: %w", err)
	}
	var cps []storedCheckpoint
	for rows.Next() {
		var c storedCheckpoint
		var at pgtype.Timestamptz // scans 'infinity' too, where a time.Time would fail the whole start
		if err := rows.Scan(&c.count, &c.head, &c.origin, &c.key, &c.sig, &at); err != nil {
			rows.Close()
			cancel()
			return evidence.Start, info, fmt.Errorf("pg: read verified checkpoints: %w", err)
		}
		c.at, c.atFinite = at.Time, at.Valid && at.InfinityModifier == pgtype.Finite
		cps = append(cps, c)
	}
	rows.Close()
	err = rows.Err()
	cancel()
	if err != nil {
		return evidence.Start, info, fmt.Errorf("pg: read verified checkpoints: %w", err)
	}
	if len(cps) == 0 {
		return genesis("no verified checkpoint is stored yet")
	}
	for _, c := range cps {
		skip := func(reason string) {
			info.Skipped = append(info.Skipped, fmt.Sprintf("count=%d %s", c.count, reason))
			s.opt.Logger.Warn("clearance store: a verified checkpoint was not used", "count", c.count, "key_id", c.key, "reason", reason)
		}
		msg, err := CheckpointMessage(c.count, c.head, c.origin)
		if err != nil || !c.atFinite {
			skip(SkipMalformed)
			continue
		}
		v, ok := byID[c.key]
		switch {
		case !ok:
			skip(SkipUnknownKey)
			continue
		case v.Origin != c.origin:
			skip(SkipBadOrigin)
			continue
		case !v.Verify(msg, c.sig):
			skip(SkipBadSignature)
			continue
		}
		// The signature is good: the chain must hold this checkpoint's record, with this checkpoint's hash.
		qctx, qcancel := deadline(ctx, s.opt)
		var hash string
		err = s.conn.QueryRow(qctx, `SELECT hash FROM clearance_evidence WHERE seq = $1`, c.count-1).Scan(&hash)
		qcancel()
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return evidence.Start, info, fmt.Errorf("%w (checkpoint count=%d)", ErrCheckpointChainShort, c.count)
		case err != nil:
			return evidence.Start, info, fmt.Errorf("pg: read the checkpoint's record: %w", err)
		case hash != c.head:
			return evidence.Start, info, fmt.Errorf("%w (checkpoint count=%d: record %d)", ErrCheckpointHeadMismatch, c.count, c.count-1)
		}
		info.FromCheckpoint, info.Count, info.At = true, c.count, c.at.UTC()
		return evidence.Checkpoint{Count: c.count, Head: c.head}, info, nil
	}
	return genesis("no stored checkpoint verifies with a key the core holds")
}

// WriteCheckpoint signs cp (a prefix of the chain that was verified) and stores it. Nothing is read from the chain: the
// caller vouches that cp came out of a verification. A checkpoint already stored for the count is left alone and
// ErrCheckpointExists is returned. In chain-suspect it returns an error that wraps store.ErrChainSuspect and signs nothing:
// the signing runs under UnlessSuspect, whose guard is released before mu is taken (the two locks never nest).
func (s *Store) WriteCheckpoint(ctx context.Context, cp evidence.Checkpoint, sg CheckpointSigner) error {
	msg, err := CheckpointMessage(cp.Count, cp.Head, sg.Origin())
	if err != nil {
		return err
	}
	var keyID string
	var sig []byte
	if err := s.UnlessSuspect(func() error {
		var serr error
		if keyID, sig, serr = sg.Sign(ctx, msg); serr != nil {
			return fmt.Errorf("pg: signing a verified checkpoint: %w", serr)
		}
		return nil
	}); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("pg: store closed")
	}
	if sp := s.suspect.Load(); sp != nil {
		return suspectError(sp) // no checkpoint is signed over a chain that failed a verification
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.opt.WriteTimeout)
	defer cancel()
	if err := s.ensureWriter(ctx); err != nil {
		return err
	}
	tag, err := s.conn.Exec(ctx, `INSERT INTO clearance_verified_checkpoints (count, head, origin, key_id, sig, at) VALUES ($1, $2, $3, $4, $5, now())
ON CONFLICT (count) DO NOTHING`, cp.Count, cp.Head, sg.Origin(), keyID, sig)
	if err != nil {
		return fmt.Errorf("pg: store a verified checkpoint: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w (count=%d)", ErrCheckpointExists, cp.Count)
	}
	return nil
}

// WriteStartCheckpoint writes the checkpoint of the full verification Open made from genesis. After a start from a
// checkpoint it writes nothing (false, nil): only a pass over the whole chain makes a new one. When a row already exists for
// the count it returns false and an error that wraps ErrCheckpointExists.
func (s *Store) WriteStartCheckpoint(ctx context.Context, sg CheckpointSigner) (bool, error) {
	if s.fullyVerified.Count == 0 {
		return false, nil
	}
	if err := s.WriteCheckpoint(ctx, s.fullyVerified, sg); err != nil {
		return false, err
	}
	return true, nil
}

// suspectError is what Atomic and WriteCheckpoint return in the chain-suspect state: it wraps store.ErrChainSuspect and
// names the first bad record.
func suspectError(sp *store.Suspect) error {
	return fmt.Errorf("%w (record %d: %s)", store.ErrChainSuspect, sp.Seq, sp.Reason)
}

// ChainSuspect is the record that failed a full verification (EnterChainSuspect), or nil.
func (s *Store) ChainSuspect() *store.Suspect { return s.suspect.Load() }

// EnterChainSuspect puts the store in the chain-suspect state (FS-5): every Atomic from now on returns an error that wraps
// store.ErrChainSuspect, and nothing clears it in a running store. The first call wins, so the state names the first bad
// record found. A write already in flight finishes, and so does an UnlessSuspect fn (a signing); neither starts after this
// returns. The first call also writes a durable marker (CF-7), so the next open starts in chain-suspect until an operator
// clears it; a marker that cannot be written is logged at error level, and the in-memory state holds all the same.
func (s *Store) EnterChainSuspect(bad *evidence.BadRecord) {
	sp := &store.Suspect{Seq: bad.Seq, Reason: bad.Reason}
	won := s.suspect.CompareAndSwap(nil, sp)
	s.mu.Lock() // taken once an Atomic that started before the swap has finished
	if won {
		s.writeMarker(sp)
	}
	s.mu.Unlock()
	// Taken once an UnlessSuspect fn that saw the store clean has finished (a signing in flight may take a while); every
	// later one sees the swap and refuses. Taken after mu is released, so the marker is written without waiting on a signing.
	s.guard.Lock()
	s.guard.Unlock() // a barrier: the lock is held only to wait for the readers
}

// UnlessSuspect runs fn unless the store is in chain-suspect (store.SuspectGuard): then it returns an error that wraps
// store.ErrChainSuspect and does not run fn. EnterChainSuspect waits for an fn already running, so none runs after it
// returns. fn must not write to the store.
func (s *Store) UnlessSuspect(fn func() error) error {
	s.guard.RLock()
	defer s.guard.RUnlock()
	if sp := s.suspect.Load(); sp != nil {
		return suspectError(sp)
	}
	return fn()
}

var _ store.SuspectGuard = (*Store)(nil)

// VerifyChain verifies the chain from genesis up to the count this store has committed when the pass begins, on the read
// pool: it never takes the writer lock, appends during the pass are neither blocked nor part of it, and a record edited in
// place anywhere below the snapshot is found. The snapshot is the store's own committed head, not the database's last row,
// so a chain cut short under the store is a finding: a table that now ends (or is empty) below the committed count is a
// bad record at the first missing seq, and a chain that reaches the count with another head is a bad record at its last
// seq. The committed count is never below the checkpoint the store started from or any checkpoint it wrote. It returns
// the checkpoint of that prefix, or a *evidence.BadRecord. Any other error is a failed read, not a finding.
func (s *Store) VerifyChain(ctx context.Context) (evidence.Checkpoint, error) {
	want := s.committedHead()
	n := want.Count
	if n <= 0 {
		return evidence.Start, nil // nothing committed: there is nothing to compare
	}
	opt := s.Reader.opt
	opt.Progress = nil
	opt.verifyTo = n
	cp, err := verifyStream(ctx, s.Reader.pool, evidence.Start, opt, nil)
	if err != nil {
		return cp, err
	}
	if cp.Count < n {
		return cp, &evidence.BadRecord{Seq: cp.Count, Reason: fmt.Sprintf("the store has committed %d records and the chain now ends at %d (a record was removed)", n, cp.Count)}
	}
	if cp.Head != want.Head {
		return cp, &evidence.BadRecord{Seq: n - 1, Reason: fmt.Sprintf("record %d's hash is not the head the store committed (the chain's tail was replaced)", n-1)}
	}
	return cp, nil
}
