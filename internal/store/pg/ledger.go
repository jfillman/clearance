package pg

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
)

var _ store.Ledger = (*Store)(nil)

const ledgerCols = "SELECT origin, size, root, note, at FROM clearance_ledger_checkpoints"

func scanLedger(row pgx.Row) (store.LedgerCheckpoint, error) {
	var cp store.LedgerCheckpoint
	err := row.Scan(&cp.Origin, &cp.Size, &cp.Root, &cp.Note, &cp.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return cp, store.ErrNotFound
	}
	if err != nil {
		return cp, fmt.Errorf("pg: %w", err)
	}
	cp.At = cp.At.UTC()
	return cp, nil
}

// LedgerCheckpoint is the latest witnessed checkpoint of the evidence ledger (store.ErrNotFound when none).
func (r *Reader) LedgerCheckpoint(ctx context.Context) (store.LedgerCheckpoint, error) {
	ctx, cancel := deadline(ctx, r.opt)
	defer cancel()
	return scanLedger(r.pool.QueryRow(ctx, ledgerCols+" ORDER BY size DESC LIMIT 1"))
}

// PutLedgerCheckpoint records cp, in one short transaction. It does not mark the records under it: a checkpoint over
// a large backlog made that one UPDATE overrun statement_timeout, roll back with the checkpoint, and fail again on every
// attempt while the backlog grew. MarkCheckpointed marks them afterwards, in batches. It writes through the pool, not the
// writer connection: it touches the checkpoint table, never the chain's rows, so it does not need the chain lock the
// writer connection holds (the writer holds it for the life of the process, and this is that process).
func (s *Store) PutLedgerCheckpoint(ctx context.Context, cp store.LedgerCheckpoint) error {
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // a no-op after Commit
	var chain int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(max(seq) + 1, 0) FROM clearance_evidence").Scan(&chain); err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	var held *store.LedgerCheckpoint
	if h, err := scanLedger(tx.QueryRow(ctx, ledgerCols+" ORDER BY size DESC LIMIT 1 FOR UPDATE")); err == nil {
		held = &h
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := store.CheckLedgerCheckpoint(held, cp, chain); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO clearance_ledger_checkpoints (size, origin, root, note, at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (size) DO NOTHING`, cp.Size, cp.Origin, cp.Root, cp.Note, cp.At); err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("pg: commit: %w", err)
	}
	return nil
}

// markCursor is where MarkCheckpointed resumes: every record below from is marked (or was never
// recorded-not-checkpointed). known is false until the first call finds it.
type markCursor struct {
	mu    sync.Mutex
	known bool
	from  int64
}

// MarkCheckpointed marks the next batch (at most batch records; store.MarkBatch when batch <= 0) of
// recorded-not-checkpointed records below below checkpointed, in one short statement and transaction, and returns how
// many it marked. Records are marked in seq order, so the marked ones are always a prefix of the chain: the first call
// finds the end of that prefix by a binary search over primary-key lookups, and each call after it resumes where the last
// one stopped. Each batch is a primary-key range, never a scan of the unindexed assurance column. It is idempotent: a record
// already marked is not counted again.
func (s *Store) MarkCheckpointed(ctx context.Context, below int64, batch int) (int, error) {
	if batch <= 0 {
		batch = store.MarkBatch
	}
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	s.mark.mu.Lock()
	defer s.mark.mu.Unlock()
	if !s.mark.known {
		from, err := s.firstUnmarked(ctx, below)
		if err != nil {
			return 0, err
		}
		s.mark.from, s.mark.known = from, true
	}
	lo := s.mark.from
	if lo >= below {
		return 0, nil
	}
	hi := min(below, lo+int64(batch))
	tag, err := s.pool.Exec(ctx, `UPDATE clearance_evidence SET assurance = 'checkpointed'
		WHERE seq >= $1 AND seq < $2 AND assurance = 'recorded-not-checkpointed'`, lo, hi)
	if err != nil {
		return 0, fmt.Errorf("pg: %w", err)
	}
	s.mark.from = hi
	return int(tag.RowsAffected()), nil
}

// firstUnmarked is the lowest seq below below whose record is still recorded-not-checkpointed (below when there is none),
// found by binary search: the marked records are a prefix of the chain (MarkCheckpointed).
func (s *Store) firstUnmarked(ctx context.Context, below int64) (int64, error) {
	lo, hi := int64(0), below // every record below lo is marked; hi is unmarked or the end
	for lo < hi {
		mid := lo + (hi-lo)/2
		var a string
		err := s.pool.QueryRow(ctx, "SELECT assurance FROM clearance_evidence WHERE seq = $1", mid).Scan(&a)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, fmt.Errorf("pg: no record %d below a checkpoint of %d", mid, below)
		}
		if err != nil {
			return 0, fmt.Errorf("pg: %w", err)
		}
		if a == store.AssuranceRecorded {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo, nil
}
