package pg

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Query runs one statement on the read-only pool, under the store's deadline (Options.CallTimeout when ctx has
// none) and the server's statement_timeout: clearance-api's own reads (internal/api). The caller closes rows and
// then calls done. Every session of an OpenReader pool is default_transaction_read_only, so a write is refused by
// Postgres whatever the role allows.
func (r *Reader) Query(ctx context.Context, sql string, args ...any) (rows pgx.Rows, done func(), err error) {
	ctx, cancel := deadline(ctx, r.opt)
	rows, err = r.pool.Query(ctx, sql, args...)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("pg: %w", err)
	}
	return rows, cancel, nil
}

// inOrderSQL makes the planner take rows from an index in the order asked for, and choose between two such indexes by the
// rows it reads. Its estimates of a record's fields are poor, and its other choices (a sort of every match, a bitmap, a
// parallel worker that reads ahead) read all of a source where a LIMIT needs a few rows. With the cost of a page at 0,
// what is left of a cost is the rows: otherwise the primary key, whose rows lie together, can look cheaper than a smaller
// index and be read a long way for one match.
const inOrderSQL = `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off; SET LOCAL enable_sort = off; ` +
	`SET LOCAL max_parallel_workers_per_gather = 0; SET LOCAL seq_page_cost = 0; SET LOCAL random_page_cost = 0; SET LOCAL jit = off`

// anyPlanSQL takes inOrderSQL back.
const anyPlanSQL = `SET LOCAL enable_seqscan TO DEFAULT; SET LOCAL enable_bitmapscan TO DEFAULT; SET LOCAL enable_sort TO DEFAULT; ` +
	`SET LOCAL max_parallel_workers_per_gather TO DEFAULT; SET LOCAL seq_page_cost TO DEFAULT; SET LOCAL random_page_cost TO DEFAULT; ` +
	`SET LOCAL jit TO DEFAULT`

// Snapshot is several statements that read the same state of the database.
type Snapshot struct {
	ctx context.Context
	tx  pgx.Tx
}

// Snapshot runs fn's statements in one read-only transaction on one snapshot, with Query's deadline for all of them
// together.
func (r *Reader) Snapshot(ctx context.Context, fn func(*Snapshot) error) error {
	ctx, cancel := deadline(ctx, r.opt)
	defer cancel()
	t, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	defer func() {
		rctx, rcancel := context.WithTimeout(context.Background(), r.opt.StatementTimeout)
		defer rcancel()
		_ = t.Rollback(rctx)
	}()
	return fn(&Snapshot{ctx: ctx, tx: t})
}

// InOrder sets whether the next statements are planned under inOrderSQL. A new Snapshot is not.
func (s *Snapshot) InOrder(on bool) error {
	sql := anyPlanSQL
	if on {
		sql = inOrderSQL
	}
	if _, err := s.tx.Exec(s.ctx, sql); err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	return nil
}

// Query runs one statement. The caller closes rows before the next one. It is not kept prepared: a statement may be long,
// with a text of its own on each call, and every connection would hold the plans.
func (s *Snapshot) Query(sql string, args ...any) (pgx.Rows, error) {
	rows, err := s.tx.Query(s.ctx, sql, append([]any{pgx.QueryExecModeDescribeExec}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	return rows, nil
}
