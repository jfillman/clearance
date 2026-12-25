package pg

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
)

// syncIndexMigration is the name of the migration that creates the stream index: the store writes and fills it only when
// its migration list has it, so a list of the release before (the previous-release tests) runs as that release did.
const syncIndexMigration = "sync-index"

// syncIndexDDL is the index of the mirrored streams (SC-10, docs/sync.md): two derived tables, which can be emptied and are
// then filled again. They have no foreign key, so creating them takes no lock on a table that exists.
//
// Text is compared bytewise (COLLATE "C"), as the records' RFC 3339 times and the cursor are. Every index is led by stream
// and ends with (ts, seq), the order of a page. Most are partial, to keep the cost of a batch down. The predicates on seq
// hold for every row (clearance_sync_records refuses a negative one). They are there for the planner: a statement can only
// use one of those two indexes when it states the predicate, so a read by task cannot turn into a walk of the whole
// stream in ts order (syncSearchSQL).
const syncIndexDDL = `
CREATE TABLE IF NOT EXISTS clearance_sync_index (
  stream         text    COLLATE "C" NOT NULL,
  seq            bigint  NOT NULL,
  ts             text    COLLATE "C" NOT NULL,
  tool           text    COLLATE "C",
  scope          text    COLLATE "C",
  source         text    COLLATE "C",
  session        text    COLLATE "C",
  task_id        text    COLLATE "C",
  agent          text    COLLATE "C",
  app            text    COLLATE "C",
  principal      text    COLLATE "C",
  decision       text    COLLATE "C",
  rule           text    COLLATE "C",
  coverage       text    COLLATE "C",
  trace_id       text    COLLATE "C",
  change_id      text    COLLATE "C",
  exception_kind text    COLLATE "C",
  is_exception   boolean NOT NULL,
  health_anchor  boolean NOT NULL,
  PRIMARY KEY (stream, seq)
);
CREATE INDEX IF NOT EXISTS clearance_sync_index_ts ON clearance_sync_index (stream, ts, seq) WHERE seq >= 0;
CREATE INDEX IF NOT EXISTS clearance_sync_index_tool ON clearance_sync_index (stream, tool, ts, seq) WHERE seq >= -1;
CREATE INDEX IF NOT EXISTS clearance_sync_index_scope_tool ON clearance_sync_index (stream, scope, tool, ts, seq) WHERE scope IS NOT NULL;
CREATE INDEX IF NOT EXISTS clearance_sync_index_task ON clearance_sync_index (stream, task_id, ts, seq) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS clearance_sync_index_session ON clearance_sync_index (stream, session, ts, seq) WHERE session IS NOT NULL;
CREATE INDEX IF NOT EXISTS clearance_sync_index_trace ON clearance_sync_index (stream, trace_id, ts, seq) WHERE trace_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS clearance_sync_index_change ON clearance_sync_index (stream, change_id, ts, seq) WHERE change_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS clearance_sync_index_exception ON clearance_sync_index (stream, ts, seq) WHERE is_exception;
CREATE INDEX IF NOT EXISTS clearance_sync_index_health ON clearance_sync_index (stream, scope, source, ts, seq) WHERE tool = 'observation.health';
CREATE INDEX IF NOT EXISTS clearance_sync_index_health_ok ON clearance_sync_index (stream, scope, source, ts, seq) WHERE health_anchor;
CREATE TABLE IF NOT EXISTS clearance_sync_index_state (
  stream     text        PRIMARY KEY,
  indexed    bigint      NOT NULL CHECK (indexed >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);
`

var _ store.SyncSearcher = (*Reader)(nil)

// ---- writing it

// A row held already (rows left behind when an operator emptied only the state table) is the same row: it is derived.
const syncIndexInsertSQL = `INSERT INTO clearance_sync_index (stream, seq, ts, tool, scope, source, session, task_id, agent, app,
  principal, decision, rule, coverage, trace_id, change_id, exception_kind, is_exception, health_anchor)
SELECT $1::text, u.* FROM unnest($2::bigint[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[],
  $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::boolean[], $19::boolean[]) AS u
ON CONFLICT (stream, seq) DO NOTHING`

// The move is conditional on where the rows started, so two writers cannot both move it, nor one skip a record.
const syncIndexMoveSQL = `INSERT INTO clearance_sync_index_state AS x (stream, indexed) VALUES ($1, $3)
ON CONFLICT (stream) DO UPDATE SET indexed = EXCLUDED.indexed, updated_at = now() WHERE x.indexed = $2`

// putSyncIndex writes rows, the contiguous index rows from seq from on, and moves the stream's state past them.
func putSyncIndex(ctx context.Context, q querier, id string, from int64, rows []store.SyncIndexRow) error {
	n := len(rows)
	seqs, ts, exc, anchor := make([]int64, n), make([]string, n), make([]bool, n), make([]bool, n)
	var text [14][]*string
	for i := range text {
		text[i] = make([]*string, n)
	}
	for i, r := range rows {
		seqs[i], ts[i], exc[i], anchor[i] = r.Seq, r.TS, r.Exception, r.HealthAnchor
		for c, v := range [14]*string{r.Tool, r.Scope, r.Source, r.Session, r.TaskID, r.Agent, r.App, r.Principal, r.Decision, r.Rule,
			r.Coverage, r.TraceID, r.ChangeID, r.ExceptionKind} {
			text[c][i] = v
		}
	}
	args := []any{id, seqs, ts}
	for _, c := range text {
		args = append(args, c)
	}
	if _, err := q.Exec(ctx, syncIndexInsertSQL, append(args, exc, anchor)...); err != nil {
		return fmt.Errorf("pg: sync index: %w", err)
	}
	tag, err := q.Exec(ctx, syncIndexMoveSQL, id, from, from+int64(n))
	if err != nil {
		return fmt.Errorf("pg: sync index state: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("pg: sync index of %s: %w", id, store.ErrSyncStale)
	}
	return nil
}

// indexSyncBatch writes the index rows of a batch in the batch's own transaction, when the index is level with the head the
// batch extends. When it is not (records held before the index existed, or taken by an older core after a rollback) the
// background fill has them to index first, and the batch's records after them. Called with t.mu held.
func (t *tx) indexSyncBatch(ctx context.Context, cur store.SyncStream, recs []store.SyncRecord) error {
	if !t.s.syncFill.on {
		return nil
	}
	at, err := syncIndexed(ctx, t.tx, t.s.opt, cur)
	if err != nil {
		return err
	}
	if at != cur.HeadCount {
		t.s.syncFill.nudge()
		return nil
	}
	rows := make([]store.SyncIndexRow, len(recs))
	for i, r := range recs {
		rows[i] = store.IndexSyncRecord(r)
	}
	return putSyncIndex(ctx, t.tx, cur.ID, cur.HeadCount, rows)
}

// ---- filling it

const (
	// syncFillBatch is the most records one transaction of the fill indexes.
	syncFillBatch = 1000
	// syncFillRetry is the longest wait before the fill tries again after a failure.
	syncFillRetry = time.Minute
)

// syncFill is the background fill of the stream index: one goroutine, from Open to Close, asleep while every stream is
// level.
type syncFill struct {
	on     bool // the migration list has the index
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{}
}

// nudge wakes the fill; it never blocks.
func (f *syncFill) nudge() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// startSyncFill starts the fill, from Open, after the core holds the writer lock. It delays neither the start nor a write by
// more than one transaction of at most syncFillBatch records.
func (s *Store) startSyncFill() {
	if !s.syncFill.on {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.syncFill.cancel, s.syncFill.done = cancel, make(chan struct{})
	go func() {
		defer close(s.syncFill.done)
		s.runSyncFill(ctx)
	}()
}

// stopSyncFill stops the fill and waits for the transaction it may be in. It must not be called with s.mu held, which that
// transaction needs.
func (s *Store) stopSyncFill() {
	if s.syncFill.cancel == nil {
		return
	}
	s.syncFill.cancel()
	select {
	case <-s.syncFill.done:
	case <-time.After(s.opt.WriteTimeout + time.Second):
	}
}

func (s *Store) runSyncFill(ctx context.Context) {
	var wait time.Duration
	for {
		err := s.fillSyncIndex(ctx)
		if ctx.Err() != nil {
			return
		}
		if s.suspect.Load() != nil { // FS-5: this core writes nothing more until it is restarted
			s.opt.Logger.Warn("clearance sync index: the core is in chain-suspect, so the index of the mirrored streams is not filled until it restarts clear")
			return
		}
		var retry <-chan time.Time
		if err != nil {
			wait = min(max(2*wait, time.Second), syncFillRetry)
			s.opt.Logger.Error("clearance sync index: a mirrored stream's index is not level; its search and coverage answer 503 until it is", "retry_in", wait.String(), "error", err)
			retry = time.After(wait)
		} else {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-s.syncFill.wake:
		case <-retry:
		}
	}
}

// fillSyncIndex brings every stream's index level with its head, going on past a stream that fails.
func (s *Store) fillSyncIndex(ctx context.Context) error {
	ids, err := s.syncBehind(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.fillSyncStream(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("stream %s: %w", id, err))
		}
		if ctx.Err() != nil || s.suspect.Load() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// syncBehind are the streams whose index is not level.
func (s *Store) syncBehind(ctx context.Context) ([]string, error) {
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT s.id FROM clearance_sync_streams s LEFT JOIN clearance_sync_index_state x ON x.stream = s.id
WHERE COALESCE(x.indexed, s.anchor_count) < s.head_count ORDER BY s.id`)
	if err != nil {
		return nil, fmt.Errorf("pg: sync index: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("pg: sync index: %w", err)
	}
	return ids, nil
}

// fillSyncStream indexes one stream up to its head. Between transactions it leaves the writer free for as long as the last
// one took. A step that fails is tried again smaller, so one that only took too long gets through.
func (s *Store) fillSyncStream(ctx context.Context, id string) error {
	s.opt.Logger.Info("clearance sync index: filling the index of a mirrored stream", "stream", id)
	began, total, size := time.Now(), 0, syncFillBatch
	for {
		start := time.Now()
		n, err := s.fillSyncStep(ctx, id, size)
		switch {
		case err != nil && (size == 1 || ctx.Err() != nil || s.suspect.Load() != nil):
			return err
		case err != nil:
			size = max(1, size/10)
		case n == 0:
			s.opt.Logger.Info("clearance sync index: the index of a mirrored stream is level", "stream", id, "records", total, "duration", time.Since(began).String())
			return nil
		default:
			total, size = total+n, min(2*size, syncFillBatch)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Since(start)):
		}
	}
}

// fillSyncStep indexes the stream's next records, at most limit, in one transaction, and says how many. The records are read
// and mapped before the writer is taken: they never change, so only the insert needs it.
func (s *Store) fillSyncStep(ctx context.Context, id string, limit int) (int, error) {
	st, err := s.SyncStream(ctx, id)
	if err != nil {
		return 0, err
	}
	from, err := s.SyncIndexed(ctx, st)
	if err != nil {
		return 0, err
	}
	if from >= st.HeadCount {
		return 0, nil
	}
	rows, err := s.syncIndexRows(ctx, id, from, int(min(int64(limit), st.HeadCount-from)))
	if err != nil {
		return 0, err
	}
	err = s.atomic(ctx, func(t *tx) error {
		if err := t.lock(); err != nil {
			return err
		}
		defer t.mu.Unlock()
		ctx, cancel := deadline(t.ctx, s.opt)
		defer cancel()
		return putSyncIndex(ctx, t.tx, id, from, rows)
	})
	if err != nil {
		return 0, err
	}
	return len(rows), nil
}

// syncIndexRows maps the n records from seq from on to their rows, holding one record at a time.
func (s *Store) syncIndexRows(ctx context.Context, id string, from int64, n int) ([]store.SyncIndexRow, error) {
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT seq, record FROM clearance_sync_records WHERE stream = $1 AND seq >= $2 AND seq < $3 ORDER BY seq`,
		id, from, from+int64(n))
	if err != nil {
		return nil, fmt.Errorf("pg: sync index: %w", err)
	}
	defer rows.Close()
	out := make([]store.SyncIndexRow, 0, n)
	for rows.Next() {
		var r store.SyncRecord
		if err := rows.Scan(&r.Seq, &r.Raw); err != nil {
			return nil, fmt.Errorf("pg: sync index: %w", err)
		}
		if r.Seq != from+int64(len(out)) {
			break
		}
		out = append(out, store.IndexSyncRecord(r))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pg: sync index: %w", err)
	}
	if len(out) != n {
		return nil, fmt.Errorf("pg: sync index: record %d is not held", from+int64(len(out)))
	}
	return out, nil
}

// ---- reading it

const pgUndefinedTable = "42P01"

// syncIndexed reads a stream with no state row, and a database older than the index, as indexed up to its anchor.
func syncIndexed(ctx context.Context, q querier, opt Options, st store.SyncStream) (int64, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var n int64
	err := q.QueryRow(ctx, `SELECT indexed FROM clearance_sync_index_state WHERE stream = $1`, st.ID).Scan(&n)
	var pe *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pe) && pe.Code == pgUndefinedTable {
		return st.AnchorCount, nil
	}
	if err != nil {
		return 0, fmt.Errorf("pg: sync index state: %w", err)
	}
	return n, nil
}

func (r *Reader) SyncIndexed(ctx context.Context, st store.SyncStream) (int64, error) {
	return syncIndexed(ctx, r.pool, r.opt, st)
}

// syncPlannerSQL pins the plans of the index's reads to walks of one index in the page's order. The planner's estimates of a
// stream it has no statistics for (a fresh one, or one that just grew) can favour a sequential scan or a sort of every match,
// and then the LIMIT bounds nothing.
const syncPlannerSQL = `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off; SET LOCAL enable_sort = off; SET LOCAL jit = off`

// syncQuery runs one statement on the index under syncPlannerSQL, in a read-only transaction of its own.
func (r *Reader) syncQuery(ctx context.Context, sql string, args []any, scan func(pgx.Rows) error) error {
	ctx, cancel := deadline(ctx, r.opt)
	defer cancel()
	t, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("pg: sync index: %w", err)
	}
	defer func() {
		rctx, rcancel := context.WithTimeout(context.Background(), r.opt.StatementTimeout)
		defer rcancel()
		_ = t.Rollback(rctx)
	}()
	if _, err := t.Exec(ctx, syncPlannerSQL); err != nil {
		return fmt.Errorf("pg: sync index: %w", err)
	}
	rows, err := t.Query(ctx, sql, args...)
	if err != nil {
		return fmt.Errorf("pg: sync index: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return fmt.Errorf("pg: sync index: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pg: sync index: %w", err)
	}
	return nil
}

// sqlArgs collects a statement's arguments; add returns the placeholder.
type sqlArgs []any

func (a *sqlArgs) add(v any) string {
	*a = append(*a, v)
	return "$" + strconv.Itoa(len(*a))
}

// syncSearchSQL is one page of a search. The inner select walks one index backwards, at most Window rows of it, and says for
// each whether the other filters match; the outer one keeps the matches, and the Window'th row whether it matches or not, so
// a page that stopped there knows where to read on. Both are in the index's order, so nothing is sorted and the walk ends
// with the page.
func syncSearchSQL(st store.SyncStream, q store.SyncQuery) (string, []any) {
	var a sqlArgs
	kind, lead, rest := q.Lead()
	where := []string{"i.stream = " + a.add(st.ID), "i.seq < " + a.add(st.HeadCount)}
	switch {
	case kind == store.SyncLeadTS:
		where = append(where, "i.seq >= 0") // clearance_sync_index_ts's predicate
	case kind == store.SyncLeadExceptions:
		where = append(where, "i.is_exception")
	case len(lead) == 1 && lead[0].Col == store.SyncColTool:
		where = append(where, "i.seq >= -1") // clearance_sync_index_tool's predicate
	}
	for _, c := range lead {
		where = append(where, "i."+c.Col+" = "+a.add(c.Value)) // Col is a SyncCol constant, never request text
	}
	if q.Since != "" {
		where = append(where, "i.ts >= "+a.add(q.Since))
	}
	if q.Until != "" {
		where = append(where, "i.ts < "+a.add(q.Until), "i.ts > ''")
	}
	if q.After != nil {
		where = append(where, "(i.ts, i.seq) < ("+a.add(q.After.TS)+"::text, "+a.add(q.After.Seq)+"::bigint)")
	}
	hit := []string{"TRUE"}
	for _, c := range rest {
		hit = append(hit, "i."+c.Col+" = "+a.add(c.Value))
	}
	if len(q.Coverage) > 0 {
		hit = append(hit, "i.coverage = ANY("+a.add(q.Coverage)+"::text[])")
	}
	if q.Exceptions && kind != store.SyncLeadExceptions {
		hit = append(hit, "i.is_exception")
	}
	window := a.add(int64(q.Window)) + "::bigint"
	sql := "SELECT w.ts, w.seq, w.hit, w.n FROM (SELECT i.ts, i.seq, (" + strings.Join(hit, " AND ") + ") IS TRUE AS hit, " +
		"row_number() OVER (ORDER BY i.ts DESC, i.seq DESC) AS n FROM clearance_sync_index i WHERE " + strings.Join(where, " AND ") +
		" ORDER BY i.ts DESC, i.seq DESC LIMIT " + window + ") w WHERE w.hit OR w.n = " + window +
		" ORDER BY w.ts DESC, w.seq DESC LIMIT " + a.add(int64(q.Limit))
	return sql, a
}

// emptyStream is a stream that holds no record. Its reads say nothing without a statement: it is level on a database older
// than the index too (syncIndexed), which has no table to read.
func emptyStream(st store.SyncStream) bool { return st.HeadCount <= st.AnchorCount }

func (r *Reader) SyncSearch(ctx context.Context, st store.SyncStream, q store.SyncQuery) (store.SyncHits, error) {
	if emptyStream(st) {
		return store.SyncHits{}, nil
	}
	sql, args := syncSearchSQL(st, q)
	var out store.SyncHits
	var last store.SyncCursor
	stopped := false // the page read its whole window: there may be more below its last row
	err := r.syncQuery(ctx, sql, args, func(rows pgx.Rows) error {
		var hit bool
		var n int64
		if err := rows.Scan(&last.TS, &last.Seq, &hit, &n); err != nil {
			return err
		}
		if hit {
			out.Seqs = append(out.Seqs, last.Seq)
		}
		stopped = n == int64(q.Window)
		return nil
	})
	if err != nil {
		return store.SyncHits{}, err
	}
	if stopped || len(out.Seqs) == q.Limit {
		out.Next = &last
	}
	return out, nil
}

func (r *Reader) SyncRecordsAt(ctx context.Context, id string, seqs []int64) ([]store.SyncRecord, error) {
	if len(seqs) == 0 {
		return nil, nil
	}
	ctx, cancel := deadline(ctx, r.opt)
	defer cancel()
	rows, err := r.pool.Query(ctx, `SELECT seq, hash, tool, record, received_at FROM clearance_sync_records WHERE stream = $1 AND seq = ANY($2::bigint[])`, id, seqs)
	if err != nil {
		return nil, fmt.Errorf("pg: sync records: %w", err)
	}
	defer rows.Close()
	held := make(map[int64]store.SyncRecord, len(seqs))
	for rows.Next() {
		var x store.SyncRecord
		if err := rows.Scan(&x.Seq, &x.Hash, &x.Tool, &x.Raw, &x.ReceivedAt); err != nil {
			return nil, fmt.Errorf("pg: sync records: %w", err)
		}
		x.ReceivedAt = x.ReceivedAt.UTC()
		held[x.Seq] = x
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pg: sync records: %w", err)
	}
	out := make([]store.SyncRecord, len(seqs))
	for i, n := range seqs {
		x, ok := held[n]
		if !ok {
			return nil, fmt.Errorf("pg: sync records: record %d is indexed and not held", n)
		}
		out[i] = x
	}
	return out, nil
}

// syncWalkSteps bounds the names one skip scan visits.
const syncWalkSteps = 20_000

// syncScopesSQL is a skip scan of the stream's scopes over clearance_sync_index_scope_tool, one probe a name, each kept by up
// to three probes that stop at their first row. The last name of a walk that reached its bound is returned kept or not, so
// the caller sees that it was cut.
func syncScopesSQL(st store.SyncStream, since, until string, limit int) (string, []any) {
	var a sqlArgs
	id, head := a.add(st.ID), a.add(st.HeadCount)
	sn, un, steps := a.add(since), a.add(until), a.add(int64(syncWalkSteps))+"::bigint"
	probe := func(tool, cond string) string {
		return "(SELECT true FROM clearance_sync_index i WHERE i.stream = " + id + " AND i.scope = c.scope AND i.tool = '" + tool +
			"' AND i.seq < " + head + " AND i.ts > '' AND i.ts < " + un + cond + " ORDER BY i.ts DESC, i.seq DESC LIMIT 1)"
	}
	inWindow := " AND i.ts >= " + sn
	sql := "WITH RECURSIVE c(scope, n) AS ((SELECT i.scope, 1::bigint FROM clearance_sync_index i WHERE i.stream = " + id +
		" AND i.scope IS NOT NULL ORDER BY i.scope LIMIT 1) UNION ALL SELECT (SELECT i.scope FROM clearance_sync_index i WHERE i.stream = " + id +
		" AND i.scope > c.scope ORDER BY i.scope LIMIT 1), c.n + 1 FROM c WHERE c.scope IS NOT NULL AND c.n < " + steps + ") " +
		"SELECT w.scope, w.kept, w.n FROM (SELECT c.scope, c.n, COALESCE(" + probe("observation.health", "") + ", " +
		probe("observation", inWindow) + ", " + probe("observation.audit-gap", inWindow) + ", false) AS kept FROM c WHERE c.scope IS NOT NULL) w " +
		"WHERE w.kept OR w.n = " + steps + " LIMIT " + a.add(int64(limit)+1)
	return sql, a
}

func (r *Reader) SyncScopes(ctx context.Context, st store.SyncStream, since, until string, limit int) ([]string, bool, error) {
	out, cut := []string{}, false
	if emptyStream(st) {
		return out, cut, nil
	}
	sql, args := syncScopesSQL(st, since, until, limit)
	err := r.syncQuery(ctx, sql, args, func(rows pgx.Rows) error {
		var scope string
		var kept bool
		var n int64
		if err := rows.Scan(&scope, &kept, &n); err != nil {
			return err
		}
		if kept {
			out = append(out, scope)
		}
		cut = cut || n == syncWalkSteps
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		out, cut = out[:limit], true
	}
	return out, cut, nil
}

// syncHealthSourcesSQL is the scope's health sources, a skip scan over clearance_sync_index_health, each with the ts of its
// newest anchor before `before`, one probe of clearance_sync_index_health_ok. A record with no source name decides nothing in
// a statement, so it is not a source here.
func syncHealthSourcesSQL(st store.SyncStream, scope, before string, limit int) (string, []any) {
	var a sqlArgs
	id, head, sc, bf := a.add(st.ID), a.add(st.HeadCount), a.add(scope), a.add(before)
	from := " FROM clearance_sync_index i WHERE i.stream = " + id + " AND i.scope = " + sc + " AND i.tool = 'observation.health' AND i.source > "
	sql := "WITH RECURSIVE c(source, n) AS ((SELECT i.source, 1::bigint" + from + "'' ORDER BY i.source LIMIT 1) UNION ALL SELECT (SELECT i.source" + from +
		"c.source ORDER BY i.source LIMIT 1), c.n + 1 FROM c WHERE c.source IS NOT NULL AND c.n < " + a.add(int64(limit)) + "::bigint) " +
		"SELECT c.source, COALESCE((SELECT i.ts FROM clearance_sync_index i WHERE i.stream = " + id + " AND i.scope = " + sc +
		" AND i.source = c.source AND i.health_anchor AND i.seq < " + head + " AND i.ts > '' AND i.ts < " + bf +
		" ORDER BY i.ts DESC, i.seq DESC LIMIT 1), '') FROM c WHERE c.source IS NOT NULL"
	return sql, a
}

// syncHealthRowsSQL is each source's health records from its floor to `before`, newest first, limit in all. The ORDER BY and
// LIMIT inside the lateral keep it one range of clearance_sync_index_health per source.
func syncHealthRowsSQL(st store.SyncStream, scope, before string, sources, floors []string, limit int) (string, []any) {
	var a sqlArgs
	id, head, sc, bf := a.add(st.ID), a.add(st.HeadCount), a.add(scope), a.add(before)
	names, from, n := a.add(sources), a.add(floors), a.add(int64(limit))+"::bigint"
	sql := "SELECT r.seq FROM unnest(" + names + "::text[], " + from + "::text[]) AS s(source, floor) CROSS JOIN LATERAL (" +
		"SELECT i.seq FROM clearance_sync_index i WHERE i.stream = " + id + " AND i.scope = " + sc + " AND i.tool = 'observation.health' AND i.source = s.source" +
		" AND i.ts >= s.floor AND i.ts > '' AND i.ts < " + bf + " AND i.seq < " + head + " ORDER BY i.ts DESC, i.seq DESC LIMIT " + n + ") r LIMIT " + n
	return sql, a
}

func (r *Reader) SyncHealthBefore(ctx context.Context, st store.SyncStream, scope, before string, limit int) ([]int64, bool, error) {
	if emptyStream(st) {
		return nil, false, nil
	}
	var sources, floors []string
	// One source past limit is enough to know the answer is cut: each has a record, before `before` or not.
	sql, args := syncHealthSourcesSQL(st, scope, before, limit+1)
	if err := r.syncQuery(ctx, sql, args, func(rows pgx.Rows) error {
		var source, anchor string
		if err := rows.Scan(&source, &anchor); err != nil {
			return err
		}
		sources, floors = append(sources, source), append(floors, store.SyncHealthFloor(anchor))
		return nil
	}); err != nil {
		return nil, false, err
	}
	cut := len(sources) > limit
	if len(sources) == 0 {
		return nil, false, nil
	}
	var out []int64
	sql, args = syncHealthRowsSQL(st, scope, before, sources, floors, limit+1)
	if err := r.syncQuery(ctx, sql, args, func(rows pgx.Rows) error {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return err
		}
		out = append(out, seq)
		return nil
	}); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		out, cut = out[:limit], true
	}
	return out, cut, nil
}
