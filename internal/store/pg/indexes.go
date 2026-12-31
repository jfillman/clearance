package pg

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"

	"clearancehq.dev/clearance/internal/store/pg/dbauth"
)

// MapIndexes are the partial indexes behind clearance-api's GET /v1/map (api/mapstore.go spells each predicate as its
// index does), its coverage reads, and its evidence reads by session or task. A record's jsonb is TOASTed (about 2 KB compressed), so every record a statement has to look at costs a
// fetch and a decompress: each index holds only the rows its statement wants, in the order it wants them.
//
// They are not in Schema. On a chain of millions of records an index takes minutes to build, and the core must not be
// down for that (it is the deploy gate's only writer), nor may the build block its writes. So the core builds them
// after it has started, in the background, with CREATE INDEX CONCURRENTLY (which takes no lock that stops a write). Until an
// index exists the Map is as slow as it was without it.
var MapIndexes = []struct{ Name, DDL string }{
	{"clearance_evidence_gate", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_gate ON clearance_evidence ((record->>'ts'))
  WHERE record->>'tool' IN ('deploy.request', 'deploy.clear', 'deploy.deny', 'deploy.expire', 'deploy.outcome', 'deploy.exception', 'deploy.degraded')
     OR (record->>'boundary' = 'runtime' AND record ? 'policy' AND NOT (record ? 'outcome_of'))`},
	{"clearance_evidence_health", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_health ON clearance_evidence ((record->>'scope'), seq)
  WHERE record->>'tool' = 'observation.health'`},
	{"clearance_evidence_health_core", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_health_core ON clearance_evidence ((record->>'scope'), seq)
  WHERE record->>'tool' = 'observation.health' AND record->'provider'->>'name' = 'clearance'`},
	{"clearance_evidence_health_ok", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_health_ok ON clearance_evidence ((record->>'scope'), (COALESCE(record->'source'->>'name', '')), seq)
  WHERE record->>'tool' = 'observation.health' AND COALESCE(record->'provider'->>'name', '') <> 'clearance' AND record->'health'->>'state' = 'healthy'`},
	{"clearance_evidence_obs_ts", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_obs_ts ON clearance_evidence ((record->>'scope'), (record->>'ts'))
  WHERE record->>'tool' IN ('observation', 'assessment')`},
	// The coverage statement's pages (api.PG.Evidence with Slim: scope, one tool, ts window, ORDER BY seq DESC, seq < cursor).
	// (scope, tool, seq, ts): the equalities lead, seq is the order and the cursor (unique, so no tie-break is needed), and
	// ts is a filter on the index tuple, so a page is a backward range scan of its own rows with no Sort and no record fetched
	// that the page does not return. obs_ts holds both kinds together by ts, so a page read every row of the window and sorted.
	{"clearance_evidence_obs_page", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_obs_page ON clearance_evidence ((record->>'scope'), (record->>'tool'), seq, (record->>'ts'))
  WHERE record->>'tool' IN ('observation', 'assessment', 'resolution', 'observation.verification', 'observation.audit-gap')`},
	// The coverage statement's health pages (api.PG.Evidence with Slim, tool observation.health): obs_page's shape for the
	// health kind. clearance_evidence_health is (scope, seq) with ts in the record, so a window's page walked the scope's
	// whole health history backwards, fetching and decompressing every record to test its ts; here ts is on the index tuple.
	{"clearance_evidence_health_page", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_health_page ON clearance_evidence ((record->>'scope'), seq, (record->>'ts'))
  WHERE record->>'tool' = 'observation.health'`},
	// api.PG.HealthBefore: a scope's health sources (a skip scan over (scope, source)) and each source's records from its
	// anchor on (a range on seq, ts filtered on the index tuple), with no record read that the answer does not return.
	// store.Reader.LatestConfig: a principal's newest deploy.config record. Built here, not in Schema, so a database from an
	// earlier core adopts migration 1 with no DDL change and the build never holds a write.
	{"clearance_evidence_config", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_config ON clearance_evidence ((record->>'principal'), seq)
  WHERE record->>'tool' = 'deploy.config'`},
	// store.Reader.LatestModel (CF-43): a target's newest registration records that name its serving objects' models,
	// read newest first and cut at store.LatestModelWindow rows. Beside clearance_evidence_config, for the same reason.
	{"clearance_evidence_serving_models", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_serving_models ON clearance_evidence ((record->'change'->>'app'), (record->'change'->>'env'), (record->'change'->>'cluster'), seq)
  WHERE record->>'tool' IN ('deploy.request', 'deploy.recorded') AND record ? 'serving_models'`},
	{"clearance_evidence_health_src", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_health_src ON clearance_evidence ((record->>'scope'), (COALESCE(record->'source'->>'name', '')), seq, (record->>'ts'))
  WHERE record->>'tool' = 'observation.health'`},
	// api.PG.Evidence and its counts for one session or one task, newest first. Few records of a chain belong to a session
	// (collectors write the most), so without these the read walked the chain backwards, decompressing every record.
	{"clearance_evidence_session", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_session ON clearance_evidence ((record->>'session'), seq)
  WHERE record->>'session' IS NOT NULL`},
	{"clearance_evidence_task", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_task ON clearance_evidence ((record->>'task_id'), seq)
  WHERE record->>'task_id' IS NOT NULL`},
	// store.Reader.ChangesApplied (SDK-11's readback fold, D-12): a target's changes whose outcome says applied, by the
	// outcome's time. Few changes of an environment are applied on one scope in a window, so the index holds only applied
	// changes, with the equalities leading and the time last for the range.
	{"clearance_changes_applied", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_changes_applied ON clearance_changes (env, (record->>'cluster'), ((record->'outcome'->>'at') COLLATE "C"))
  WHERE record->'outcome'->>'applied' = 'true'`},
	// The read by trace id (GET /v1/evidence?trace=, OC-1): few records carry one, so the index holds only those.
	{"clearance_evidence_trace", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_trace ON clearance_evidence ((record->>'trace_id'), seq)
  WHERE record->>'trace_id' IS NOT NULL`},
	// The read by business value (GET /v1/evidence?business=, OC-3), on the recorded ref.
	{"clearance_evidence_business", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_business ON clearance_evidence ((record->>'business_ref'), seq)
  WHERE record->>'business_ref' IS NOT NULL`},
	// Who opened each task (api's `opened`, part of every read by a person who is not an auditor): the first session.open
	// record of every task, in the order its DISTINCT ON wants. Without it each such read scanned the whole chain.
	{"clearance_evidence_session_open", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_session_open ON clearance_evidence ((record->>'task_id'), seq)
  WHERE record->>'tool' = 'session.open' AND record->>'task_id' IS NOT NULL`},
	// The same for a session reader, whose tasks are keyed on (verified caller, task_id): api's `openedByCaller` in the
	// order its DISTINCT ON wants, and its per-task probe, which must not walk other callers' opens of the same id.
	{"clearance_evidence_session_open_caller", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_session_open_caller ON clearance_evidence ((record->'caller'->>'principal'), (record->>'task_id'), seq)
  WHERE record->>'tool' = 'session.open' AND record->>'task_id' IS NOT NULL`},
	// A page of evidence that starts from the person (api's personPageSQL): the person's own opens, whose tasks are the
	// candidates, and one index for each other way to see a record. They hold the first 200 characters of a name, not all
	// of it: a B-tree entry has a size limit, and a longer name would make the database refuse the record. The opens are in
	// the order of their tasks, so the read steps from task to task and passes over the other opens of each.
	{"clearance_evidence_open_person", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_open_person ON clearance_evidence ((left(record->>'principal', 200)), (record->>'task_id'), seq)
  WHERE record->>'tool' = 'session.open' AND record->>'task_id' IS NOT NULL`},
	// Only a person's page reads it, so it leaves out the records of machines, which are most of those with no session.
	{"clearance_evidence_person", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_person ON clearance_evidence ((left(record->>'principal', 200)), seq)
  WHERE record->>'session' IS NULL AND record->>'principal' LIKE 'user:%'`},
	{"clearance_evidence_agent", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_agent ON clearance_evidence ((left(record->>'agent', 200)), seq)
  WHERE record->>'agent' IS NOT NULL`},
	{"clearance_evidence_app_name", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_evidence_app_name ON clearance_evidence ((left(record->>'app', 200)), seq)
  WHERE record->>'app' IS NOT NULL`},
	// store.Reader.HoldingLinkedTo: the commits a change answers for, read each time a change ends.
	{"clearance_commit_changes_change", `CREATE INDEX CONCURRENTLY IF NOT EXISTS clearance_commit_changes_change ON clearance_commit_changes (change_id)`},
}

// indexBuildTimeout bounds one index build (its own bound, not the statement timeout).
const indexBuildTimeout = 2 * time.Hour

type indexBuild struct {
	mu     sync.Mutex // one build at a time: a build in progress looks INVALID to another
	cancel context.CancelFunc
	done   chan struct{}
}

// startIndexBuild builds MapIndexes in the background, once, from Open. A failure is logged and retried at the next start.
func (s *Store) startIndexBuild() {
	ctx, cancel := context.WithCancel(context.Background())
	s.build.cancel, s.build.done = cancel, make(chan struct{})
	go func() {
		defer close(s.build.done)
		_ = s.BuildIndexes(ctx) // logged per index; never fatal
	}()
}

// stopIndexBuild cancels a build in progress (leaving an INVALID index for the next start to drop) and waits for it.
func (s *Store) stopIndexBuild() {
	if s.build.cancel == nil {
		return
	}
	s.build.cancel()
	select {
	case <-s.build.done:
	case <-time.After(5 * time.Second):
	}
}

// BuildIndexes builds the MapIndexes one at a time, each on its own connection with no statement timeout. An index
// a build interrupted left INVALID (pg_index.indisvalid false: IF NOT EXISTS would skip it for ever) is dropped
// and rebuilt. It logs each index's start, finish and duration, goes on past a failure and returns the failures.
func (s *Store) BuildIndexes(ctx context.Context) error {
	s.build.mu.Lock()
	defer s.build.mu.Unlock()
	var errs []error
	for _, ix := range MapIndexes {
		if ctx.Err() != nil {
			return errors.Join(append(errs, ctx.Err())...)
		}
		if err := s.buildIndex(ctx, ix.Name, ix.DDL); err != nil {
			if ctx.Err() != nil {
				s.opt.Logger.Info("clearance index build interrupted (the core is stopping); it is checked at the next start", "index", ix.Name)
				return errors.Join(append(errs, err)...)
			}
			s.opt.Logger.Error("clearance index build failed; retried at the next start", "index", ix.Name, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", ix.Name, err))
		}
	}
	return errors.Join(errs...)
}

// indexPoll is how often a build waits for another backend's build of the same index to finish.
var indexPoll = 5 * time.Second

func (s *Store) buildIndex(ctx context.Context, name, ddl string) error {
	cctx, cancel := context.WithTimeout(ctx, indexBuildTimeout)
	defer cancel()
	cc := s.cfg.Copy()
	// A cancelled context must stop the build on the server, not only on our side. pgx's default handler only sets a past
	// deadline on the socket and closes it, which leaves the backend building as a ghost until it next looks at the
	// socket (for CREATE INDEX CONCURRENTLY, possibly minutes); this one also sends a CancelRequest, which aborts the
	// build at once and leaves an INVALID index for the next start.
	cc.Config.BuildContextWatcherHandler = func(c *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.CancelRequestContextWatcherHandler{Conn: c, DeadlineDelay: 3 * time.Second}
	}
	conn, err := dbauth.Connect(cctx, cc, s.hook)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(cctx, "SET statement_timeout = 0; SET lock_timeout = 0; SET idle_in_transaction_session_timeout = 0"); err != nil {
		return err
	}
	warned := false
	for {
		var valid *bool
		if err := conn.QueryRow(cctx, "SELECT i.indisvalid FROM pg_index i WHERE i.indexrelid = to_regclass($1)", name).Scan(&valid); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if valid != nil && *valid {
			return nil
		}
		if valid == nil {
			break
		}
		// INVALID: an interrupted build, or one still running in a backend that outlived its core (a killed pod's
		// connection is noticed late). Dropping an index a live backend is building throws its work away, so wait for it.
		var live int
		if err := conn.QueryRow(cctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()
			AND state = 'active' AND query LIKE '%CREATE INDEX CONCURRENTLY%' AND query LIKE '%EXISTS ' || $1::text || ' ON %'`, name).Scan(&live); err != nil {
			return err
		}
		if live == 0 {
			s.opt.Logger.Warn("clearance index rebuilt from zero; previous build did not finish (a start loop shorter than a build never completes it)", "index", name)
			if _, err := conn.Exec(cctx, "DROP INDEX CONCURRENTLY IF EXISTS "+name); err != nil {
				return err
			}
			break
		}
		if !warned {
			s.opt.Logger.Warn("clearance index is being built by another backend (an earlier core's build still running); waiting for it", "index", name)
			warned = true
		}
		select {
		case <-cctx.Done():
			return cctx.Err()
		case <-time.After(indexPoll):
		}
	}
	start := time.Now()
	s.opt.Logger.Info("clearance index build started", "index", name)
	if _, err := conn.Exec(cctx, ddl); err != nil {
		return err
	}
	s.opt.Logger.Info("clearance index build finished", "index", name, "duration", time.Since(start).String())
	return nil
}
