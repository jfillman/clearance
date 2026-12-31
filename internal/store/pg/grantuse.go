package pg

// What the core asks a cluster's agent about its grants (store.GrantUse), and which agents answer. Both are tables of their
// own and not fields of a change's record, which clearance-api serves as it is stored. A core before this migration ignores
// them: it keeps the token of a superseded change only when an outcome says that the change was applied, so its next refresh
// revokes the token of a change that has only a row here. The row stays behind then, and counts for nothing (the token is revoked).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
)

// grantUseMigration is the name of the migration that adds both tables. The store uses them only when its migration list has
// it, as with lastAppliedMigration.
const grantUseMigration = "grant-use"

// grantUseDDL is migration 12, an expand migration: two new tables and an index on one of them, so it takes no lock on a
// table that holds rows.
const grantUseDDL = `
-- A superseded change whose token was kept while the core asks the cluster's agent whether it is in use.
CREATE TABLE IF NOT EXISTS clearance_grant_uses (
  change_id   text        NOT NULL PRIMARY KEY,
  cluster     text        NOT NULL,
  env         text        NOT NULL,
  app         text        NOT NULL,
  horizon     timestamptz NOT NULL,
  in_use      boolean     NOT NULL,
  waited_ms   bigint      NOT NULL,
  reported_at timestamptz
);
CREATE INDEX IF NOT EXISTS clearance_grant_uses_target ON clearance_grant_uses (cluster, env, app);
-- Whether the agent of a cluster answers that question.
CREATE TABLE IF NOT EXISTS clearance_grant_answers (
  cluster text    NOT NULL PRIMARY KEY,
  answers boolean NOT NULL
);
`

func (t *tx) PutGrantUse(ctx context.Context, u store.GrantUse) error {
	return t.execGrantUse("put a grant's use", "INSERT INTO clearance_grant_uses (change_id, cluster, env, app, horizon, in_use, waited_ms, reported_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) "+
		"ON CONFLICT (change_id) DO UPDATE SET cluster = EXCLUDED.cluster, env = EXCLUDED.env, app = EXCLUDED.app, horizon = EXCLUDED.horizon, "+
		"in_use = EXCLUDED.in_use, waited_ms = EXCLUDED.waited_ms, reported_at = EXCLUDED.reported_at",
		u.ChangeID, u.Cluster, u.Env, u.App, u.Horizon, u.InUse, u.Waited.Milliseconds(), u.ReportedAt)
}

func (t *tx) DeleteGrantUse(ctx context.Context, changeID string) error {
	return t.execGrantUse("delete a grant's use", "DELETE FROM clearance_grant_uses WHERE change_id = $1", changeID)
}

func (t *tx) PutGrantAnswers(ctx context.Context, cluster string, answers bool) error {
	return t.execGrantUse("put whether an agent answers", "INSERT INTO clearance_grant_answers (cluster, answers) VALUES ($1, $2) "+
		"ON CONFLICT (cluster) DO UPDATE SET answers = EXCLUDED.answers", cluster, answers)
}

func (t *tx) execGrantUse(what, sql string, args ...any) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if t.s.opt.grantUseOff {
		return nil
	}
	ctx, cancel := deadline(t.ctx, t.s.opt) // detached and bounded: see Store.Atomic
	defer cancel()
	if _, err := t.tx.Exec(ctx, sql, args...); err != nil {
		return fmt.Errorf("pg: %s: %w", what, err)
	}
	return nil
}

func (r *Reader) GrantUse(ctx context.Context, changeID string) (store.GrantUse, error) {
	return grantUse(ctx, r.pool, r.opt, changeID)
}

func (t *tx) GrantUse(ctx context.Context, changeID string) (store.GrantUse, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.GrantUse{}, err
	}
	defer done()
	return grantUse(ctx, q, t.s.opt, changeID)
}

func grantUse(ctx context.Context, q querier, opt Options, changeID string) (store.GrantUse, error) {
	us, err := grantUses(ctx, q, opt, "change_id = $1", changeID)
	if err != nil {
		return store.GrantUse{}, err
	}
	if len(us) == 0 {
		return store.GrantUse{}, store.ErrNotFound
	}
	return us[0], nil
}

func (r *Reader) GrantUsesOpen(ctx context.Context, cluster string) ([]store.GrantUse, error) {
	return grantUses(ctx, r.pool, r.opt, "cluster = $1 AND NOT in_use", cluster)
}

func (t *tx) GrantUsesOpen(ctx context.Context, cluster string) ([]store.GrantUse, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return grantUses(ctx, q, t.s.opt, "cluster = $1 AND NOT in_use", cluster)
}

func (r *Reader) GrantUsesOf(ctx context.Context, cluster, env, app string) ([]store.GrantUse, error) {
	return grantUses(ctx, r.pool, r.opt, "cluster = $1 AND env = $2 AND app = $3", cluster, env, app)
}

func (t *tx) GrantUsesOf(ctx context.Context, cluster, env, app string) ([]store.GrantUse, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return grantUses(ctx, q, t.s.opt, "cluster = $1 AND env = $2 AND app = $3", cluster, env, app)
}

// grantUses reads the rows that where picks, by change id. where is one of this file's own texts.
func grantUses(ctx context.Context, q querier, opt Options, where string, args ...any) ([]store.GrantUse, error) {
	out := []store.GrantUse{}
	if opt.grantUseOff {
		return out, nil
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT change_id, cluster, env, app, horizon, in_use, waited_ms, reported_at FROM clearance_grant_uses WHERE "+
		where+` ORDER BY change_id COLLATE "C"`, args...)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	out, err = pgx.AppendRows(out, rows, func(row pgx.CollectableRow) (store.GrantUse, error) {
		var u store.GrantUse
		var ms int64
		err := row.Scan(&u.ChangeID, &u.Cluster, &u.Env, &u.App, &u.Horizon, &u.InUse, &ms, &u.ReportedAt)
		u.Horizon, u.Waited = u.Horizon.UTC(), time.Duration(ms)*time.Millisecond
		if u.ReportedAt != nil {
			at := u.ReportedAt.UTC()
			u.ReportedAt = &at
		}
		return u, err
	})
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	return out, nil
}

func (r *Reader) GrantAnswers(ctx context.Context, cluster string) (bool, error) {
	return grantAnswers(ctx, r.pool, r.opt, cluster)
}

func (t *tx) GrantAnswers(ctx context.Context, cluster string) (bool, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return false, err
	}
	defer done()
	return grantAnswers(ctx, q, t.s.opt, cluster)
}

func grantAnswers(ctx context.Context, q querier, opt Options, cluster string) (bool, error) {
	if opt.grantUseOff {
		return false, nil
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var answers bool
	err := q.QueryRow(ctx, "SELECT answers FROM clearance_grant_answers WHERE cluster = $1", cluster).Scan(&answers)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("pg: %w", err)
	}
	return answers, nil
}
