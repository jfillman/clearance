package pg

// What the deployment protection rule keeps beside the changes (store.CommitChange, store.DeploymentRequest). Both are tables
// of their own and not fields of a change's record, which clearance-api serves as it is stored. A core before this migration
// ignores them.

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"clearancehq.dev/clearance/internal/store"
)

// commitChangesMigration is the name of the migration that adds both tables. The store uses them only when its migration
// list has it, as with lastAppliedMigration.
const commitChangesMigration = "commit-changes"

// commitChangesDDL is migration 11, an expand migration: two new tables and nothing else, so it takes no lock on a table
// that holds rows.
const commitChangesDDL = `
-- A commit whose registration was answered with a change that is not its own (the tree was already cleared, or the plan already registered): that change. It says nothing else. The state is the change's own.
CREATE TABLE IF NOT EXISTS clearance_commit_changes (
  repo       text        NOT NULL,
  head       text        NOT NULL,
  env        text        NOT NULL,
  app        text        NOT NULL,
  cluster    text        NOT NULL,
  target     text        NOT NULL,
  change_id  text        NOT NULL,
  at         timestamptz NOT NULL,
  PRIMARY KEY (repo, head, env, app, cluster, target)
);
-- A deployment GitHub asked about: which commit it is of and which change keeps its entry.
CREATE TABLE IF NOT EXISTS clearance_deployment_requests (
  repo          text        NOT NULL,
  run_id        bigint      NOT NULL,
  environment   text        NOT NULL,
  deployment_id bigint      NOT NULL,
  head          text        NOT NULL,
  change_id     text        NOT NULL,
  at            timestamptz NOT NULL,
  PRIMARY KEY (repo, run_id, environment, deployment_id)
);
`

func (t *tx) PutCommitChange(ctx context.Context, c store.CommitChange) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if t.s.opt.commitChangesOff {
		return nil
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_commit_changes (repo, head, env, app, cluster, target, change_id, at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) "+
		"ON CONFLICT (repo, head, env, app, cluster, target) DO UPDATE SET change_id = EXCLUDED.change_id, at = EXCLUDED.at",
		c.Repo, c.Head, c.Env, c.App, c.Cluster, c.Target, c.ChangeID, c.At)
	if err != nil {
		return fmt.Errorf("pg: put a commit's change: %w", err)
	}
	return nil
}

func (t *tx) PutDeploymentRequest(ctx context.Context, d store.DeploymentRequest) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if t.s.opt.commitChangesOff {
		return nil
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_deployment_requests (repo, run_id, environment, deployment_id, head, change_id, at) VALUES ($1, $2, $3, $4, $5, $6, $7) "+
		"ON CONFLICT (repo, run_id, environment, deployment_id) DO UPDATE SET change_id = EXCLUDED.change_id",
		d.Repo, d.RunID, d.Environment, d.DeploymentID, d.Head, d.ChangeID, d.At)
	if err != nil {
		return fmt.Errorf("pg: put a deployment request: %w", err)
	}
	return nil
}

func (r *Reader) CommitChanges(ctx context.Context, repo, head string) ([]store.CommitChange, error) {
	return commitChanges(ctx, r.pool, r.opt, repo, head)
}

func (t *tx) CommitChanges(ctx context.Context, repo, head string) ([]store.CommitChange, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return commitChanges(ctx, q, t.s.opt, repo, head)
}

func commitChanges(ctx context.Context, q querier, opt Options, repo, head string) ([]store.CommitChange, error) {
	out := []store.CommitChange{}
	if opt.commitChangesOff {
		return out, nil
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT env, app, cluster, target, change_id, at FROM clearance_commit_changes WHERE repo = $1 AND head = $2 "+
		`ORDER BY env COLLATE "C", app COLLATE "C", cluster COLLATE "C", target COLLATE "C"`, repo, head)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	out, err = pgx.AppendRows(out, rows, func(row pgx.CollectableRow) (store.CommitChange, error) {
		c := store.CommitChange{Repo: repo, Head: head}
		err := row.Scan(&c.Env, &c.App, &c.Cluster, &c.Target, &c.ChangeID, &c.At)
		c.At = c.At.UTC()
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	return out, nil
}

func (r *Reader) HoldingLinkedTo(ctx context.Context, changeID string) ([]store.CommitEnv, error) {
	return holdingLinkedTo(ctx, r.pool, r.opt, changeID)
}

func (t *tx) HoldingLinkedTo(ctx context.Context, changeID string) ([]store.CommitEnv, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return holdingLinkedTo(ctx, q, t.s.opt, changeID)
}

// holdingLinkedTo reads the links by clearance_commit_changes_change (MapIndexes).
func holdingLinkedTo(ctx context.Context, q querier, opt Options, changeID string) ([]store.CommitEnv, error) {
	out := []store.CommitEnv{}
	if opt.commitChangesOff {
		return out, nil
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT DISTINCT l.repo COLLATE \"C\", l.head COLLATE \"C\", l.env COLLATE \"C\" FROM clearance_commit_changes l "+
		"JOIN clearance_changes c ON c.repo = l.repo AND c.head = l.head AND c.env = l.env AND c.state = 'holding' "+
		"WHERE l.change_id = $1 ORDER BY 1, 2, 3", changeID)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	out, err = pgx.AppendRows(out, rows, func(row pgx.CollectableRow) (store.CommitEnv, error) {
		var k store.CommitEnv
		err := row.Scan(&k.Repo, &k.Head, &k.Env)
		return k, err
	})
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	return out, nil
}

func (r *Reader) DeploymentRequests(ctx context.Context, repo string, runID int64, environment string) ([]store.DeploymentRequest, error) {
	return deploymentRequests(ctx, r.pool, r.opt, repo, runID, environment)
}

func (t *tx) DeploymentRequests(ctx context.Context, repo string, runID int64, environment string) ([]store.DeploymentRequest, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return deploymentRequests(ctx, q, t.s.opt, repo, runID, environment)
}

func deploymentRequests(ctx context.Context, q querier, opt Options, repo string, runID int64, environment string) ([]store.DeploymentRequest, error) {
	out := []store.DeploymentRequest{}
	if opt.commitChangesOff {
		return out, nil
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT deployment_id, head, change_id, at FROM clearance_deployment_requests "+
		"WHERE repo = $1 AND run_id = $2 AND environment = $3 ORDER BY at, deployment_id", repo, runID, environment)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	out, err = pgx.AppendRows(out, rows, func(row pgx.CollectableRow) (store.DeploymentRequest, error) {
		d := store.DeploymentRequest{Repo: repo, RunID: runID, Environment: environment}
		err := row.Scan(&d.DeploymentID, &d.Head, &d.ChangeID, &d.At)
		d.At = d.At.UTC()
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	return out, nil
}
