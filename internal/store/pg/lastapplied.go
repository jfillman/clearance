package pg

// The change each target runs (store.LastApplied): one row per cluster, environment and application, written in the
// transaction of the deploy.outcome that moves it. It is a table of its own and not a field of the change's record, which
// clearance-api serves as it is stored.
//
// A core before this migration wrote no rows. The core fills them in the background after each start, and after it has taken
// the writer lock again, from the changes' outcomes and the chain's deploy.outcome records; the scan also finds what a core of
// an earlier release recorded meanwhile, or after a rollback. Until a target has its row, its running version is treated as before: its token ends at the horizon, and
// gate.Service.RecoverLapsed gives it back once the row says that it was applied in time.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
)

// lastAppliedMigration is the name of the migration that adds clearance_last_applied. The store uses the table only when
// its migration list has it, so a list of the release before (the previous-release tests) runs as that release did.
const lastAppliedMigration = "last-applied"

// lastAppliedDDL is migration 10, an expand migration: a new table and nothing else, so it takes no lock on a table that
// holds rows, however large they are.
const lastAppliedDDL = `
CREATE TABLE IF NOT EXISTS clearance_last_applied (
  cluster   text        NOT NULL,
  env       text        NOT NULL,
  app       text        NOT NULL,
  change_id text        NOT NULL,
  seq       bigint      NOT NULL,
  at        timestamptz NOT NULL,
  in_time   boolean,
  PRIMARY KEY (cluster, env, app)
);
`

func (t *tx) PutLastApplied(ctx context.Context, l store.LastApplied) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if t.s.opt.lastAppliedOff {
		return nil
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_last_applied (cluster, env, app, change_id, seq, at, in_time) VALUES ($1, $2, $3, $4, $5, $6, $7) "+
		"ON CONFLICT (cluster, env, app) DO UPDATE SET change_id = EXCLUDED.change_id, seq = EXCLUDED.seq, at = EXCLUDED.at, in_time = EXCLUDED.in_time",
		l.Cluster, l.Env, l.App, l.ChangeID, l.Seq, l.At, l.InTime)
	if err != nil {
		return fmt.Errorf("pg: put last applied change: %w", err)
	}
	return nil
}

func (r *Reader) LastApplied(ctx context.Context, cluster, env, app string) (store.LastApplied, error) {
	return lastApplied(ctx, r.pool, r.opt, cluster, env, app)
}

func (t *tx) LastApplied(ctx context.Context, cluster, env, app string) (store.LastApplied, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.LastApplied{}, err
	}
	defer done()
	return lastApplied(ctx, q, t.s.opt, cluster, env, app)
}

func lastApplied(ctx context.Context, q querier, opt Options, cluster, env, app string) (store.LastApplied, error) {
	l := store.LastApplied{Cluster: cluster, Env: env, App: app}
	if opt.lastAppliedOff {
		return store.LastApplied{}, store.ErrNotFound
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	err := q.QueryRow(ctx, "SELECT change_id, seq, at, in_time FROM clearance_last_applied WHERE cluster = $1 AND env = $2 AND app = $3",
		cluster, env, app).Scan(&l.ChangeID, &l.Seq, &l.At, &l.InTime)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.LastApplied{}, store.ErrNotFound
	}
	if err != nil {
		return store.LastApplied{}, fmt.Errorf("pg: %w", err)
	}
	l.At = l.At.UTC()
	return l, nil
}

func (r *Reader) LapsedRunning(ctx context.Context, limit int) ([]string, error) {
	return lapsedRunning(ctx, r.pool, r.opt, limit)
}

func (t *tx) LapsedRunning(ctx context.Context, limit int) ([]string, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return lapsedRunning(ctx, q, t.s.opt, limit)
}

// lapsedRunningSQL starts at clearance_last_applied, which has one row per target, and reads the token and the change by
// their primary keys.
const lapsedRunningSQL = `SELECT l.change_id FROM clearance_last_applied l
  JOIN clearance_tokens k ON k.change_id = l.change_id AND k.revoked_at IS NOT NULL
  JOIN clearance_changes c ON c.id = l.change_id AND c.state = 'cleared'
  WHERE l.in_time ORDER BY l.change_id COLLATE "C" LIMIT $1`

func lapsedRunning(ctx context.Context, q querier, opt Options, limit int) ([]string, error) {
	if opt.lastAppliedOff {
		return []string{}, nil
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, lapsedRunningSQL, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	ids, err := pgx.AppendRows([]string{}, rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	return ids, nil
}

// appliedRecord is true for a deploy.outcome record e that said applied and was attached to its change. The first line is
// clearance_evidence_change's predicate, which holds the change id and seq of every deploy.* record.
const appliedRecord = `e.record->>'tool' LIKE 'deploy.%' AND e.record->>'tool' = 'deploy.outcome'
  AND e.record->'outcome'->>'applied' = 'true' AND NOT (e.record ? 'unattached')`

// treeChange is true for a change c of a manifest tree (gate.Change: no subject is a tree from before the field existed).
const treeChange = `COALESCE(c.record->>'description', '') = '' AND COALESCE(c.record->'subject'->>'kind', 'manifest-tree') = 'manifest-tree'`

// fillScanSQL reads the changes after id $1, at most $2, each with the seq of the last outcome that applied it (null: none).
// The change's own outcome answers when it says applied; a later one that failed has replaced it, and then the chain does.
const fillScanSQL = `SELECT c.id, c.app, c.env, COALESCE(c.record->>'cluster', ''),
  CASE WHEN ` + treeChange + ` AND COALESCE(jsonb_typeof(c.record->'outcome'), '') = 'object' THEN
    CASE WHEN c.record->'outcome'->>'applied' = 'true' THEN (c.record->'outcome'->>'seq')::bigint
    ELSE (SELECT max(e.seq) FROM clearance_evidence e WHERE ` + appliedRecord + ` AND e.record->'change'->>'id' = c.id) END
  END
FROM clearance_changes c WHERE c.id > $1 ORDER BY c.id LIMIT $2`

// inTimeSQL is whether change $4 has been the last applied one of its target ($1 cluster, $2 env, $3 app) since before its
// horizon: the first outcome that applied it after any other change of the target was applied, by the database's clock when
// it was written, against decided_at plus the hold the change was given (gate's horizon). $5 is its last applied seq.
const inTimeSQL = `WITH other AS (
  SELECT max(x.seq) AS seq FROM clearance_changes c CROSS JOIN LATERAL (
    SELECT max(e.seq) AS seq FROM clearance_evidence e WHERE ` + appliedRecord + ` AND e.record->'change'->>'id' = c.id AND e.seq < $5) x
  WHERE c.app = $3 AND c.env = $2 AND c.record->>'cluster' = $1 AND c.id <> $4 AND ` + treeChange + `
), first AS (
  SELECT e.written_at FROM clearance_evidence e WHERE ` + appliedRecord + ` AND e.record->'change'->>'id' = $4
    AND e.seq > COALESCE((SELECT seq FROM other), -1) ORDER BY e.seq LIMIT 1
)
SELECT EXISTS (SELECT 1 FROM first f, clearance_changes c WHERE c.id = $4 AND f.written_at <=
  (c.record->>'decided_at')::timestamptz + ((c.record->>'expires_at')::timestamptz - (c.record->>'created_at')::timestamptz))`

// fillPutSQL writes a target's row unless an outcome recorded meanwhile has a newer one. A row the core wrote without
// knowing in_time gets only that, and only while it is still the run that was judged ($5): the target can have been synced
// again since, and the next start then judges that one.
const fillPutSQL = `INSERT INTO clearance_last_applied AS l (cluster, env, app, change_id, seq, at, in_time)
SELECT $1::text, $2::text, $3::text, $4::text, $5::bigint, e.written_at, $6::boolean FROM clearance_evidence e WHERE e.seq = $5
ON CONFLICT (cluster, env, app) DO UPDATE SET change_id = EXCLUDED.change_id, seq = EXCLUDED.seq,
  at = GREATEST(l.at, EXCLUDED.at), in_time = EXCLUDED.in_time
WHERE EXCLUDED.seq > l.seq OR (EXCLUDED.seq = l.seq AND l.change_id = EXCLUDED.change_id AND l.in_time IS NULL)`

// FillLastApplied writes clearance_last_applied for every target whose row is missing, older than its changes' outcomes, or
// has no in_time. It reads the changes in batches outside any transaction of the core's, waits between them, and holds no
// lock the gate needs. Running it again changes nothing. It returns the rows written.
func (s *Store) FillLastApplied(ctx context.Context) (int, error) {
	if s.opt.lastAppliedOff {
		return 0, nil
	}
	if s.pool == nil {
		return 0, errors.New("pg: store is not open")
	}
	batch := s.opt.backfillBatch
	if batch <= 0 {
		batch = defaultBackfillBatch
	}
	newest := map[[3]string]store.LastApplied{}
	for after := ""; ; {
		n, last, err := s.fillScan(ctx, after, batch, newest)
		if err != nil {
			if ctx.Err() == nil && batch > 1 {
				batch /= 2
				s.opt.Logger.Warn("clearance last-applied fill batch failed; retrying with a smaller batch", "batch", batch, "error", err)
				continue
			}
			return 0, err
		}
		if n == 0 {
			break
		}
		after = last
		if err := pause(ctx); err != nil {
			return 0, err
		}
	}
	keys := make([][3]string, 0, len(newest))
	for k := range newest {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return newest[keys[i]].Seq < newest[keys[j]].Seq })
	written := 0
	for _, k := range keys {
		wrote, err := s.fillTarget(ctx, newest[k])
		if err != nil {
			return written, err
		}
		if wrote {
			written++
			if err := pause(ctx); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(backfillPause):
		return nil
	}
}

// fillScan reads one batch into newest and returns how many changes it read and the last one's id.
func (s *Store) fillScan(ctx context.Context, after string, limit int, newest map[[3]string]store.LastApplied) (int, string, error) {
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	rows, err := s.pool.Query(ctx, fillScanSQL, after, limit)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	n, last := 0, ""
	for rows.Next() {
		var l store.LastApplied
		var seq *int64
		if err := rows.Scan(&l.ChangeID, &l.App, &l.Env, &l.Cluster, &seq); err != nil {
			return 0, "", err
		}
		n, last = n+1, l.ChangeID
		if seq == nil {
			continue
		}
		l.Seq = *seq
		k := [3]string{l.Cluster, l.Env, l.App}
		if have, ok := newest[k]; !ok || l.Seq > have.Seq {
			newest[k] = l
		}
	}
	return n, last, rows.Err()
}

// fillTarget writes l's row when the one there is missing, older or has no in_time.
func (s *Store) fillTarget(ctx context.Context, l store.LastApplied) (bool, error) {
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	have, err := lastApplied(ctx, s.pool, s.opt, l.Cluster, l.Env, l.App)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if err == nil && have.Seq >= l.Seq && (have.InTime != nil || have.ChangeID != l.ChangeID) {
		return false, nil
	}
	if err == nil && have.ChangeID == l.ChangeID && have.Seq > l.Seq {
		l.Seq = have.Seq // synced again since the scan: judge the run that is in the row
	}
	var in bool
	if err := s.pool.QueryRow(ctx, inTimeSQL, l.Cluster, l.Env, l.App, l.ChangeID, l.Seq).Scan(&in); err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, fillPutSQL, l.Cluster, l.Env, l.App, l.ChangeID, l.Seq, in)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// fillLastApplied is FillLastApplied in the background, logged and never fatal: the next start does it again.
func (s *Store) fillLastApplied(ctx context.Context) {
	start := time.Now()
	n, err := s.FillLastApplied(ctx)
	switch {
	case ctx.Err() != nil:
	case err != nil:
		s.opt.Logger.Error("clearance last-applied fill failed; it runs again at the next start", "rows", n, "error", err)
	case n > 0:
		s.opt.Logger.Info("clearance last-applied fill finished", "rows", n, "duration", time.Since(start).String())
	}
}
