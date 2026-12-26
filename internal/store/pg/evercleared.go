package pg

// CF-45: whether a change was ever cleared. store.Reader.LatestModel names the model a held model change replaces, and it
// must name only a model that ran: a registration whose change was held and then denied, expired or superseded never ran.
// A change's state cannot tell (cleared to superseded is final), so clearance_changes keeps ever_cleared beside it.
//
// PutChange sets it: true when the change is written cleared (or the stored row already is), and never unset after. A row a core before this migration
// wrote has NULL there; the core backfills those rows in the background after it starts, in bounded batches, from the
// chain's deploy.clear records whose change state is cleared (a clear by one of several people leaves the change holding
// and does not count). Until a row is backfilled, LatestModel reads the same records for it, so the answer does not
// depend on how far the backfill has got.

import (
	"context"
	"errors"
	"time"
)

// everClearedMigration is the name of the migration that adds clearance_changes.ever_cleared. PutChange, LatestModel and the
// backfill use the column only when the store's migration list has it, so a list of the release before (the
// previous-release tests) runs as that release did.
const everClearedMigration = "change-ever-cleared"

// everClearedDDL is migration 8, an expand migration: a nullable column (a core of the release before inserts rows
// without it, and they stay NULL until the next backfill) and a partial index of the rows still NULL, which the
// backfill reads its batches from and which is empty once the backfill is done. The index is built by the migration,
// before the core serves; it holds every existing change once, which is why it is on the narrow id alone.
const everClearedDDL = `
ALTER TABLE clearance_changes ADD COLUMN IF NOT EXISTS ever_cleared boolean;
CREATE INDEX IF NOT EXISTS clearance_changes_ever_cleared_unset ON clearance_changes (id) WHERE ever_cleared IS NULL;
`

// clearedOnChainSQL is true when the chain holds a deploy.clear record that left change <id> cleared. It uses
// clearance_evidence_change (the change id and seq of deploy.* records), whose predicate it repeats for the planner.
// <id> is a SQL expression for the change id.
func clearedOnChainSQL(id string) string {
	return "EXISTS (SELECT 1 FROM clearance_evidence e WHERE e.record->>'tool' LIKE 'deploy.%' AND (e.record->'change'->>'id') = " + id +
		" AND e.record->>'tool' = 'deploy.clear' AND (e.record->'change'->>'state') = 'cleared')"
}

// backfillEverClearedSQL sets ever_cleared on at most $1 rows still NULL, in id order, from clearance_changes_ever_cleared_unset.
// A row the writer holds is skipped (SKIP LOCKED: the backfill never waits on a write), and the writer's own PutChange
// sets it. A row's state cleared is enough; otherwise the chain answers.
var backfillEverClearedSQL = "WITH batch AS (SELECT id FROM clearance_changes WHERE ever_cleared IS NULL ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED) " +
	"UPDATE clearance_changes c SET ever_cleared = (c.state = 'cleared' OR " + clearedOnChainSQL("c.id") + ") " +
	"FROM batch WHERE c.id = batch.id AND c.ever_cleared IS NULL"

// defaultBackfillBatch is the rows one backfill statement sets: each costs one index lookup in clearance_evidence_change, so
// a batch runs in a small part of the statement timeout however many changes the table holds.
const defaultBackfillBatch = 500

// backfillPause is the wait between two batches, so the backfill leaves the database to the core's own work.
var backfillPause = 20 * time.Millisecond

type backfill struct {
	cancel  context.CancelFunc
	done    chan struct{} // closed when the backfills of the start have ended
	stopped chan struct{} // closed when the goroutine has ended
	// wake asks for clearance_last_applied again; Open makes it. due, held by s.mu, is a wake not yet given.
	wake chan struct{}
	due  bool
}

// startBackfill backfills ever_cleared, then clearance_last_applied (lastapplied.go), in the background, from Begin. Nothing
// waits for it: until a row is done LatestModel reads the chain for it. The goroutine then sleeps until the core has taken
// the writer lock again (refill), or until Close.
func (s *Store) startBackfill() {
	if s.opt.everClearedOff && s.opt.lastAppliedOff {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.fill.cancel, s.fill.done, s.fill.stopped = cancel, make(chan struct{}), make(chan struct{})
	go func() {
		defer close(s.fill.stopped)
		_, _ = s.BackfillEverCleared(ctx) // logged; never fatal
		s.fillLastApplied(ctx)
		close(s.fill.done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.fill.wake:
				s.fillLastApplied(ctx)
			}
		}
	}()
}

// refill fills clearance_last_applied again, in the background, when the core has taken the writer lock again: the core that
// held it meanwhile may have been one that does not write the table. ensureWriter calls it, with s.mu held, only once the
// chain has verified, so a core that finds it damaged writes nothing more. It never blocks.
func (s *Store) refill() {
	if !s.fill.due {
		return
	}
	s.fill.due = false
	select {
	case s.fill.wake <- struct{}{}:
	default: // one is waiting already
	}
}

// stopBackfill cancels a backfill in progress (the batch in flight rolls back; the next start goes on from there) and
// waits for it.
func (s *Store) stopBackfill() {
	if s.fill.cancel == nil {
		return
	}
	s.fill.cancel()
	select {
	case <-s.fill.stopped:
	case <-time.After(5 * time.Second):
	}
}

// BackfillEverCleared sets clearance_changes.ever_cleared on every row that has none, one batch per statement, each under
// the statement timeout, until no row is left. A batch that fails (a statement timeout on a slow database) is retried at
// half the size; a batch of one that fails stops the backfill, which the next start resumes. It returns the rows set.
func (s *Store) BackfillEverCleared(ctx context.Context) (int64, error) {
	if s.opt.everClearedOff {
		return 0, nil
	}
	batch := s.opt.backfillBatch
	if batch <= 0 {
		batch = defaultBackfillBatch
	}
	var total int64
	start, started := time.Now(), false
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := s.backfillBatch(ctx, batch)
		if err != nil {
			if ctx.Err() != nil {
				s.opt.Logger.Info("clearance ever_cleared backfill interrupted (the core is stopping); it goes on at the next start", "rows", total)
				return total, err
			}
			if batch > 1 {
				batch /= 2
				s.opt.Logger.Warn("clearance ever_cleared backfill batch failed; retrying with a smaller batch", "batch", batch, "error", err)
				continue
			}
			s.opt.Logger.Error("clearance ever_cleared backfill failed; it goes on at the next start", "rows", total, "error", err)
			return total, err
		}
		if n == 0 {
			if started {
				s.opt.Logger.Info("clearance ever_cleared backfill finished", "rows", total, "duration", time.Since(start).String())
			}
			return total, nil
		}
		if !started {
			s.opt.Logger.Info("clearance ever_cleared backfill started")
			started = true
		}
		total += n
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(backfillPause):
		}
	}
}

// backfillBatch runs one batch on the pool, under the statement timeout and the call deadline.
func (s *Store) backfillBatch(ctx context.Context, n int) (int64, error) {
	if s.pool == nil {
		return 0, errors.New("pg: store is not open")
	}
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	if s.opt.backfillHook != nil {
		if err := s.opt.backfillHook(n); err != nil {
			return 0, err
		}
	}
	tag, err := s.pool.Exec(ctx, backfillEverClearedSQL, n)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
