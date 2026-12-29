// Package pg is store.Store on Postgres (pgx/v5), ported from clearance pg.py for the tables the core keeps:
// clearance_evidence, clearance_changes and clearance_definitions. The others in pg.py's SCHEMA belong to the
// gateway (sessions, artifacts, inbox, events, holds, results) and are left alone.
//
// One writer. Open takes the session-level advisory lock store.LockKey on a dedicated connection and keeps it for
// the life of the Store; every write transaction runs on that connection, so a write cannot happen without the
// lock. Reads outside a transaction go through one pgxpool per process. On open the chain is verified from genesis,
// streamed in batches (pg.py's PgAuditLog loaded the whole chain at once), and its head read back: a row edited,
// deleted or reordered stops the core from starting instead of being extended.
//
// OpenReader is the read-only mode for clearance-api and `clearance chain verify --dsn`: no lock, no migration,
// every session default_transaction_read_only.
//
// Every statement runs under the server's statement_timeout and a context deadline (Options.CallTimeout when
// the caller's context has none).
package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jfillman/clearance/internal/store/pg/dbauth"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Schema is pg.py's SCHEMA for the core's tables, verbatim, plus the Go core's own (clearance_tokens and
// clearance_signing_keys, C-1; clearance_feeds and the App installations' index, C-10; clearance_breakglass and the
// exceptions index behind clearance-api's GET /v1/exceptions, C-6; clearance_ledger_checkpoints, C-3: the witnessed checkpoints of the evidence ledger; clearance_evidence_cost, A-4: the records
// clearance-api's counts by=cost sums, model-call outcomes with usage and run.finish with cost): CREATE ... IF NOT
// EXISTS only (and one ADD COLUMN IF NOT EXISTS, clearance_signing_keys.revoked_at: a nullable column no other reader selects),
// so migrate never drops or rewrites what is there.
const Schema = `
CREATE TABLE IF NOT EXISTS clearance_evidence (
  seq        bigint PRIMARY KEY,
  hash       text   NOT NULL UNIQUE,
  prev_hash  text   NOT NULL,
  record     jsonb  NOT NULL,
  assurance  text   NOT NULL DEFAULT 'recorded-not-checkpointed'
             CHECK (assurance IN ('checkpointed', 'recorded-not-checkpointed', 'not-recorded')),
  written_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS clearance_evidence_receipt ON clearance_evidence
  ((record->'effect'->>'repo'), (record->'effect'->>'pr')) WHERE record ? 'effect';
CREATE INDEX IF NOT EXISTS clearance_evidence_cost ON clearance_evidence (seq)
  WHERE record ? 'usage' OR record ? 'cost';
CREATE TABLE IF NOT EXISTS clearance_changes (
  id         text        PRIMARY KEY,
  app        text        NOT NULL,
  env        text        NOT NULL,
  state      text        NOT NULL,
  repo       text        NOT NULL,
  pr         integer     NOT NULL,
  head       text        NOT NULL,
  expires_at timestamptz NOT NULL,
  record     jsonb       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS clearance_changes_pr ON clearance_changes (repo, pr);
CREATE INDEX IF NOT EXISTS clearance_changes_state ON clearance_changes (state, expires_at);
CREATE INDEX IF NOT EXISTS clearance_changes_app ON clearance_changes (app, env, updated_at DESC);
CREATE TABLE IF NOT EXISTS clearance_definitions (
  name       text        NOT NULL,
  state      text        NOT NULL,
  record     jsonb       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (name, state)
);
CREATE TABLE IF NOT EXISTS clearance_targets (
  source     text        PRIMARY KEY,
  digest     text        NOT NULL,
  doc        jsonb       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS clearance_protection (
  cluster     text        PRIMARY KEY,
  digest      text        NOT NULL,
  doc         jsonb       NOT NULL,
  reported_at timestamptz NOT NULL DEFAULT now(),
  changed_at  timestamptz NOT NULL DEFAULT now(),
  seq          bigint      NOT NULL DEFAULT 0,
  window_start timestamptz NOT NULL DEFAULT 'epoch',
  window_count integer     NOT NULL DEFAULT 0,
  add_count    integer     NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS clearance_tokens (
  change_id  text        PRIMARY KEY,
  cluster    text        NOT NULL,
  nonce      text        NOT NULL,
  key_id     text        NOT NULL,
  issued_at  timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  envelope   jsonb       NOT NULL,
  jwt        text        NOT NULL
);
CREATE INDEX IF NOT EXISTS clearance_tokens_feed ON clearance_tokens (cluster, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS clearance_tokens_due ON clearance_tokens (expires_at) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS clearance_signing_keys (
  key_id     text        PRIMARY KEY,
  jwk        jsonb       NOT NULL,
  created_at timestamptz NOT NULL,
  retired_at timestamptz
);
ALTER TABLE clearance_signing_keys ADD COLUMN IF NOT EXISTS revoked_at timestamptz;
CREATE TABLE IF NOT EXISTS clearance_attestations (
  change_id       text        PRIMARY KEY,
  digest          text        NOT NULL,
  backend         text        NOT NULL,
  key_id          text        NOT NULL,
  rekor_log_index bigint,
  rekor_uuid      text        NOT NULL,
  outcome_seq     bigint      NOT NULL,
  record_seq      bigint      NOT NULL,
  created_at      timestamptz NOT NULL,
  bundle          jsonb       NOT NULL
);
CREATE TABLE IF NOT EXISTS clearance_feeds (
  cluster    text        PRIMARY KEY,
  seq        bigint      NOT NULL,
  key_id     text        NOT NULL,
  issued_at  timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  envelope   jsonb       NOT NULL,
  tokens     jsonb       NOT NULL
);
CREATE INDEX IF NOT EXISTS clearance_evidence_app ON clearance_evidence ((record->>'principal'), seq)
  WHERE record->>'principal' LIKE 'app:%';
CREATE TABLE IF NOT EXISTS clearance_tree_people (
  key        text        PRIMARY KEY,
  target     text        NOT NULL DEFAULT '',
  has_source boolean     NOT NULL DEFAULT false,
  record     jsonb       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS clearance_tree_people_window ON clearance_tree_people (target, updated_at) WHERE has_source;
CREATE TABLE IF NOT EXISTS clearance_breakglass (
  id         text        PRIMARY KEY,
  cluster    text        NOT NULL,
  env        text        NOT NULL,
  state      text        NOT NULL CHECK (state IN ('open', 'closed')),
  expires_at timestamptz NOT NULL,
  record     jsonb       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS clearance_breakglass_open ON clearance_breakglass (expires_at) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS clearance_evidence_exceptions ON clearance_evidence (seq)
  WHERE record->>'tool' IN ('deploy.exception', 'deploy.degraded', 'breakglass.open', 'breakglass.close')
     OR record->>'coverage' = 'coverage-unavailable';
CREATE INDEX IF NOT EXISTS clearance_evidence_event ON clearance_evidence
  ((record->'provider'->>'name'), (record->>'tool'), (record->'source'->>'event_id'))
  WHERE record->'source' ? 'event_id';
CREATE INDEX IF NOT EXISTS clearance_evidence_observed ON clearance_evidence ((record->>'scope'), seq)
  WHERE record->>'tool' IN ('observation', 'assessment', 'resolution', 'observation.health', 'observation.audit-gap');
CREATE INDEX IF NOT EXISTS clearance_evidence_verification ON clearance_evidence ((record->>'scope'), seq)
  WHERE record->>'tool' = 'observation.verification';
CREATE INDEX IF NOT EXISTS clearance_evidence_written ON clearance_evidence (written_at);
CREATE TABLE IF NOT EXISTS clearance_ledger_checkpoints (
  size   bigint      PRIMARY KEY,
  origin text        NOT NULL,
  root   text        NOT NULL,
  note   bytea       NOT NULL,
  at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS clearance_evidence_change ON clearance_evidence ((record->'change'->>'id'), seq)
  WHERE record->>'tool' LIKE 'deploy.%';
CREATE INDEX IF NOT EXISTS clearance_attestations_seq ON clearance_attestations (record_seq DESC);
CREATE TABLE IF NOT EXISTS clearance_packets (
  id         text        PRIMARY KEY,
  digest     text        NOT NULL,
  size       bigint      NOT NULL,
  meta       jsonb       NOT NULL,
  bundle     bytea       NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
`

// Options tune a store; the zero value is the defaults.
type Options struct {
	StatementTimeout time.Duration // server-side statement_timeout on every connection (default 5s)
	CallTimeout      time.Duration // deadline for a call whose context has none (default 10s)
	WriteTimeout     time.Duration // bound on one Atomic write, which runs detached from its caller's cancellation (default 5s)
	VerifyBatch      int           // records per batch when verifying the chain (default 1000)
	// Progress, when set, is called by Open while it verifies the chain from genesis: once at the start and after every
	// batch, with the records verified so far and the chain's length when the read began. It runs on the verifying
	// goroutine, so it must not block. Later verifications (Reader.Verify, a re-verify) never call it.
	Progress func(verified, of int64)
	// CheckpointKeys returns the keys the core holds, to verify the signed verified checkpoints Open may start from (FS-4).
	// nil, or an error: Open verifies from genesis and says why.
	CheckpointKeys func(ctx context.Context) ([]CheckpointVerifier, error)
	// BeforeWrites, when set, runs in Open once the chain is verified and before anything but the migrations is written. When
	// it returns false Open leaves out what an open store writes on its own (Begin); an error fails the open.
	BeforeWrites     func(ctx context.Context, s *Store) (begin bool, err error)
	rowRead          func()            // test hook: called for every chain row the verification reads
	verifyTo         int64             // when > 0, verifyStream stops once this many records are verified (a snapshot's count)
	backfillBatch    int               // rows per ever_cleared backfill statement (default defaultBackfillBatch)
	backfillHook     func(n int) error // test hook: called before every ever_cleared backfill statement with its batch size; an error fails the batch
	lastAppliedOff   bool              // the migration list has no last-applied (a list of an earlier release): the table is not used
	commitChangesOff bool              // the migration list has no commit-changes (a list of an earlier release): its two tables are not used
	grantUseOff      bool              // the migration list has no grant-use (a list of an earlier release): its two tables are not used
	everClearedOff   bool              // the migration list has no change-ever-cleared (a list of an earlier release): the column is not used
	MaxConns         int32             // pool size (default pgxpool's)
	Logger           *slog.Logger      // default slog.Default()
	// CoreVersion is the running core's release (X.Y.Z, with or without a v). The schema version guard (N-6b) refuses to
	// open a database whose schema needs a newer core; "" or a version that is not X.Y.Z (a development build) is not guarded.
	CoreVersion string
	// MigrateTimeout bounds one migration (default 5m).
	MigrateTimeout time.Duration
	// Migrations replaces the migration list; for tests of the upgrade path only.
	Migrations []Migration
	// Auth is how connections authenticate: the zero value is a password in the DSN, as always. With Auth.Mode iam, every
	// physical connection (the pool's, and the writer's lock connection on every reconnect) mints its own token, and the
	// DSN is refused unless it is safe to send one (internal/store/pg/dbauth).
	Auth dbauth.Config
}

func (o Options) withDefaults() Options {
	if o.MigrateTimeout <= 0 {
		o.MigrateTimeout = 5 * time.Minute
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 5 * time.Second
	}
	if o.StatementTimeout <= 0 {
		o.StatementTimeout = 5 * time.Second
	}
	if o.CallTimeout <= 0 {
		o.CallTimeout = 10 * time.Second
	}
	if o.VerifyBatch <= 0 {
		o.VerifyBatch = 1000
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return o
}

// ErrWriterLost is returned when the writer connection (and with it the lock) dropped and could not be retaken.
var ErrWriterLost = errors.New("pg: the writer connection and its lock were lost")

// ErrRoundTrip is returned by Append when the record Postgres stored does not hash to what was written: the
// row is rolled back with the transaction.
var ErrRoundTrip = errors.New("pg: stored record does not hash as written")

// ErrTxDone is returned by a Tx used after its Atomic returned.
var ErrTxDone = errors.New("pg: transaction is finished")

// querier is what reads need: the pool, a pooled connection or a transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Reader is the read-only store: store.Reader on the pool.
type Reader struct {
	pool *pgxpool.Pool
	opt  Options
}

var _ store.Reader = (*Reader)(nil)

func poolConfig(dsn string, opt Options, readOnly bool) (*pgxpool.Config, dbauth.Hook, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("pg: dsn: %w", err) // pgx's message does not carry the password
	}
	hook, err := opt.Auth.Prepare(dsn, cfg.ConnConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("pg: %w", err)
	}
	if hook != nil {
		cfg.BeforeConnect = hook
		dbauth.CapPool(cfg)
	}
	rp := cfg.ConnConfig.RuntimeParams
	rp["statement_timeout"] = strconv.FormatInt(opt.StatementTimeout.Milliseconds(), 10)
	rp["idle_in_transaction_session_timeout"] = strconv.FormatInt((6 * opt.StatementTimeout).Milliseconds(), 10)
	if rp["application_name"] == "" {
		rp["application_name"] = "clearance"
	}
	if readOnly {
		rp["default_transaction_read_only"] = "on"
	}
	if opt.MaxConns > 0 {
		cfg.MaxConns = opt.MaxConns
	}
	return cfg, hook, nil
}

// OpenReader opens the read-only store. It neither locks nor migrates, and does not verify the chain (Verify does).
func OpenReader(ctx context.Context, dsn string, opt Options) (*Reader, error) {
	opt = opt.withDefaults()
	opt.Progress = nil // only Open's first verification reports progress
	cfg, _, err := poolConfig(dsn, opt, true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg: %w", err)
	}
	if opt.CoreVersion != "" {
		applied, _, err := readApplied(ctx, pool)
		if err == nil {
			err = Guard(opt.CoreVersion, applied)
		}
		if err != nil {
			pool.Close()
			return nil, err
		}
	}
	return &Reader{pool: pool, opt: opt}, nil
}

// Close closes the pool.
func (r *Reader) Close() { r.pool.Close() }

func deadline(ctx context.Context, opt Options) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, opt.CallTimeout)
}

// Store is the writable store.
type Store struct {
	*Reader
	cfg *pgx.ConnConfig
	// hook mints a token for each connection made outside the pool (nil: the DSN's password). pgx.ConnectConfig does not
	// run a pool's BeforeConnect, so the lock connection and the index build go through dbauth.Connect with it.
	hook dbauth.Hook

	mu     sync.Mutex // one Atomic at a time; guards conn and stale
	conn   *pgx.Conn  // holds the advisory lock; every write runs here
	stale  bool       // a commit failed without a known outcome: re-read the head before the next write
	closed bool

	headMu    sync.RWMutex
	committed evidence.Checkpoint

	build indexBuild
	fill  backfill // the ever_cleared backfill (CF-45, evercleared.go)

	start         StartInfo
	fullyVerified evidence.Checkpoint // what Open verified from genesis (zero: it started from a checkpoint)

	// suspect is set by EnterChainSuspect (FS-5), or by Open from a chain-suspect marker no operator has cleared (CF-7). It
	// is never cleared in a running store.
	suspect atomic.Pointer[store.Suspect]
	// guard is UnlessSuspect's gate: an fn holds it shared, EnterChainSuspect takes it exclusively once after the swap, so
	// it returns only when every fn that saw the store clean has finished. It is never held with mu.
	guard sync.RWMutex

	// clears says that the schema has the chain-suspect markers, so Begin records the clears not yet in the chain.
	clears bool

	// mark is MarkCheckpointed's cursor (internal/store/pg/ledger.go).
	mark markCursor

	// syncFill fills the index of the mirrored streams in the background (syncindex.go).
	syncFill syncFill

	written store.Written // the records appended since Open, by kind and source
}

var (
	_ store.Store          = (*Store)(nil)
	_ store.WrittenCounter = (*Store)(nil)
)

// Written counts the records this store appended and committed (store.WrittenCounter).
func (s *Store) Written() *store.Written { return &s.written }

// Open opens the writer: takes the lock (store.ErrWriterLocked if another writer has it), migrates (the versioned list, after the version guard), verifies
// the chain from genesis and reads its head. It then reads the chain-suspect markers (CF-7): an uncleared one opens the store in
// chain-suspect; with none, each cleared marker not yet in the chain is recorded there. Options.BeforeWrites runs between the
// two: the migrations are the only thing Open writes before it.
func Open(ctx context.Context, dsn string, opt Options) (*Store, error) {
	opt = opt.withDefaults()
	cfg, hook, err := poolConfig(dsn, opt, false)
	if err != nil {
		return nil, err
	}
	s := &Store{Reader: &Reader{opt: opt}, cfg: cfg.ConnConfig.Copy(), hook: hook}
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	cctx, cancel := deadline(ctx, opt)
	defer cancel()
	list := opt.Migrations
	if list == nil {
		list = migrations
	}
	if !hasMigration(list, everClearedMigration) {
		opt.everClearedOff = true
		s.Reader.opt.everClearedOff = true
	}
	if !hasMigration(list, lastAppliedMigration) {
		opt.lastAppliedOff = true
		s.Reader.opt.lastAppliedOff = true
	}
	if !hasMigration(list, commitChangesMigration) {
		opt.commitChangesOff = true
		s.Reader.opt.commitChangesOff = true
	}
	if !hasMigration(list, grantUseMigration) {
		opt.grantUseOff = true
		s.Reader.opt.grantUseOff = true
	}
	s.syncFill.on, s.syncFill.wake = hasMigration(list, syncIndexMigration), make(chan struct{}, 1)
	s.fill.wake = make(chan struct{}, 1)
	if err := s.migrate(ctx, list, opt.CoreVersion); err != nil {
		s.conn.Close(context.Background())
		return nil, err
	}
	if s.pool, err = pgxpool.NewWithConfig(cctx, cfg); err != nil {
		s.conn.Close(context.Background())
		return nil, fmt.Errorf("pg: %w", err)
	}
	vopt := s.opt
	s.Reader.opt.Progress = nil // only this first verification reports progress
	from, start, err := s.chooseStart(ctx)
	if err != nil {
		s.Close()
		return nil, err
	}
	if start.FromCheckpoint {
		opt.Logger.Info("clearance store: verified from checkpoint", "count", start.Count, "at", start.At.Format(time.RFC3339))
	} else {
		opt.Logger.Info("clearance store: verified from genesis", "why", start.Why)
	}
	cp, err := verifyStream(ctx, s.conn, from, vopt, nil)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.committed, s.start = cp, start
	if !start.FromCheckpoint {
		s.fullyVerified = cp
	}
	opt.Logger.Info("clearance store open", "records", cp.Count, "head", cp.Head)
	// CF-7: a chain-suspect marker that no operator has cleared puts the store back in chain-suspect.
	if err := s.openSuspect(ctx, list); err != nil {
		s.Close()
		return nil, err
	}
	if opt.BeforeWrites != nil {
		begin, err := opt.BeforeWrites(ctx, s)
		if err != nil {
			s.Close()
			return nil, err
		}
		if !begin {
			return s, nil
		}
	}
	s.Begin(ctx)
	return s, nil
}

// Begin does what an open store writes on its own: the clears of the chain-suspect markers that are not in the chain yet, and
// in the background the index of the mirrored streams, the map's indexes and the ever_cleared backfill. Open calls it, unless
// Options.BeforeWrites said not to: then the caller calls it once, or never.
func (s *Store) Begin(ctx context.Context) {
	if s.suspect.Load() == nil && s.clears {
		s.recordClears(ctx)
	}
	s.startSyncFill()
	// Only the process that holds the writer advisory lock (Open took it) starts this build, and only after it has
	// started serving. A future warm standby builds the indexes only after it has taken the lock: two builders would find
	// each other's in-progress (INVALID) index and fight over it.
	s.startIndexBuild()
	s.startBackfill()
}

// lock connects the writer connection and takes the advisory lock on it.
func (s *Store) lock(ctx context.Context) error {
	ctx, cancel := deadline(ctx, s.opt)
	defer cancel()
	// A reconnect after a dropped lock connection comes through here too: with iam it mints a fresh token each time, and a
	// failed mint is a failed reconnect (ErrWriterLost, not ready, retried), never a password.
	conn, err := dbauth.Connect(ctx, s.cfg, s.hook)
	if err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	var ok bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", store.LockKey).Scan(&ok); err != nil {
		conn.Close(context.Background())
		return fmt.Errorf("pg: lock: %w", err)
	}
	if !ok {
		conn.Close(context.Background())
		return store.ErrWriterLocked
	}
	s.conn = conn
	return nil
}

// Close releases the lock (by closing its connection) and the pool.
func (s *Store) Close() {
	s.stopSyncFill() // before s.mu: the fill may be waiting for it
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.stopIndexBuild()
	s.stopBackfill()
	if s.conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s.conn.Close(ctx)
		cancel()
	}
	if s.pool != nil {
		s.pool.Close()
	}
}

// Verify streams the chain from genesis in batches and returns its checkpoint, or a *evidence.BadRecord. each,
// if not nil, sees every verified record's seq and hash (for checking an anchor as the chain goes by).
func (r *Reader) Verify(ctx context.Context, each func(seq int64, hash string)) (evidence.Checkpoint, error) {
	return verifyStream(ctx, r.pool, evidence.Start, r.opt, each)
}

// verifyStream verifies clearance_evidence from checkpoint from onward, opt.VerifyBatch rows at a time by keyset
// on seq. Beyond the record itself (every audit.py verify check) it requires the seq, hash and prev_hash columns
// to agree with the record.
func verifyStream(ctx context.Context, q querier, from evidence.Checkpoint, opt Options, each func(seq int64, hash string)) (evidence.Checkpoint, error) {
	batch := opt.VerifyBatch
	v := evidence.Resume(from)
	var total int64
	if opt.Progress != nil {
		tctx, tcancel := deadline(ctx, opt)
		err := q.QueryRow(tctx, "SELECT coalesce(max(seq) + 1, 0) FROM clearance_evidence").Scan(&total)
		tcancel()
		if err != nil {
			return v.Checkpoint(), fmt.Errorf("pg: read chain: %w", err)
		}
		opt.Progress(int64(v.Checkpoint().Count), total)
	}
	for {
		limit := batch
		if opt.verifyTo > 0 {
			left := opt.verifyTo - v.Checkpoint().Count
			if left <= 0 {
				return v.Checkpoint(), nil
			}
			limit = int(min(int64(batch), left))
		}
		n, err := func() (int, error) {
			cctx, cancel := deadline(ctx, opt)
			defer cancel()
			at := v.Checkpoint().Count
			rows, err := q.Query(cctx, "SELECT seq, hash, prev_hash, record::text FROM clearance_evidence WHERE seq >= $1 ORDER BY seq LIMIT $2", at, limit)
			if err != nil {
				return 0, fmt.Errorf("pg: read chain: %w", err)
			}
			defer rows.Close()
			n := 0
			for rows.Next() {
				var seq int64
				var hash, prev, text string
				if err := rows.Scan(&seq, &hash, &prev, &text); err != nil {
					return n, fmt.Errorf("pg: read chain: %w", err)
				}
				i := v.Checkpoint().Count
				bad := func(why string) error { return &evidence.BadRecord{Seq: i, Reason: why} }
				if seq != i {
					return n, bad(fmt.Sprintf("row seq %d where %d was expected (a row is missing)", seq, i))
				}
				val, err := canon.Parse([]byte(text))
				if err != nil {
					return n, bad("record does not parse: " + err.Error())
				}
				rec, ok := val.(map[string]any)
				if !ok {
					return n, bad("record is not an object")
				}
				if err := v.Add(rec); err != nil {
					return n, err
				}
				if hash != v.Checkpoint().Head || prev != rec["prev_hash"] {
					return n, bad("the hash or prev_hash column disagrees with the record")
				}
				if each != nil {
					each(seq, hash)
				}
				if opt.rowRead != nil {
					opt.rowRead()
				}
				n++
			}
			return n, rows.Err()
		}()
		if err != nil {
			return v.Checkpoint(), err
		}
		if opt.Progress != nil {
			opt.Progress(int64(v.Checkpoint().Count), max(total, int64(v.Checkpoint().Count)))
		}
		if n < limit {
			return v.Checkpoint(), nil
		}
	}
}

// Atomic runs fn in one transaction on the writer connection.
//
// The write is detached from ctx's cancellation (context.WithoutCancel) and bounded by Options.WriteTimeout instead:
// a client that gives up (the gateway's 250 ms decision timeout cancelling an HTTP request while a 306 ms append was
// in flight) must not abort the transaction mid-write, because pgx closes the connection of a cancelled statement,
// which drops the writer's advisory lock and sends the next callers through a reconnect. A decision that was made is
// recorded whether or not anyone is still waiting for the answer. A context already done when Atomic is called
// starts nothing. The tx's own methods detach the same way, since fn
// passes them the caller's context. The same goes for the reconnect and re-lock in ensureWriter.
func (s *Store) Atomic(ctx context.Context, fn func(tx store.Tx) error) (err error) {
	return s.atomic(ctx, func(t *tx) error { return fn(t) })
}

// atomic is Atomic with the transaction itself, for the store's own writes that need a statement no store.Tx method makes
// (recording a cleared chain-suspect marker, CF-7). Every rule of Atomic holds: one writer, the chain-suspect refusal, the
// detached and bounded context.
func (s *Store) atomic(ctx context.Context, fn func(t *tx) error) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("pg: store closed")
	}
	if sp := s.suspect.Load(); sp != nil {
		return suspectError(sp) // FS-5: the chain failed a full verification; nothing is written (CF-7: a restart keeps it)
	}
	if err := ctx.Err(); err != nil {
		return err // not started: nothing was written
	}
	measured := store.Measured{Sender: store.SenderOf(ctx)}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.opt.WriteTimeout)
	defer cancel()
	if err := s.ensureWriter(ctx); err != nil {
		return err
	}
	pgtx, err := s.conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg: begin: %w", err)
	}
	t := &tx{s: s, tx: pgtx, head: s.committedHead(), ctx: ctx, measured: measured}
	defer func() {
		t.mu.Lock()
		t.done = true
		t.mu.Unlock()
		if p := recover(); p != nil {
			s.rollback(pgtx)
			panic(p)
		}
	}()
	if err := fn(t); err != nil {
		s.rollback(pgtx)
		return err // the in-memory head was never moved: t.head is the transaction's own
	}
	if err := pgtx.Commit(ctx); err != nil {
		// The commit may or may not have reached the server: re-read the head before the next write.
		s.stale = true
		return fmt.Errorf("pg: commit: %w", err)
	}
	s.headMu.Lock()
	s.committed = t.head
	s.headMu.Unlock()
	s.written.Add(t.measured)
	return nil
}

func (s *Store) rollback(t pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), s.opt.StatementTimeout)
	defer cancel()
	if err := t.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		s.stale = true // the connection is suspect; ensureWriter checks it
	}
}

func (s *Store) committedHead() evidence.Checkpoint {
	s.headMu.RLock()
	defer s.headMu.RUnlock()
	return s.committed
}

// ensureWriter makes sure the writer connection is alive and holds the lock, and after a reconnect or an
// uncertain commit re-verifies the chain from the last head known to be committed. Called with s.mu held.
func (s *Store) ensureWriter(ctx context.Context) error {
	if s.conn.IsClosed() {
		s.opt.Logger.Warn("clearance store: writer connection lost; reconnecting and retaking the lock")
		if err := s.lock(ctx); err != nil {
			return fmt.Errorf("%w: %w", ErrWriterLost, err)
		}
		// Another core may have applied a contract migration while this one had no lock: the version guard holds on a
		// reconnect as it does at start, before anything is written.
		applied, _, err := readApplied(ctx, s.conn)
		if err == nil {
			err = Guard(s.opt.CoreVersion, applied)
		}
		if err != nil {
			s.conn.Close(context.Background())
			return err
		}
		s.stale = true
		s.syncFill.nudge() // the core that held the lock meanwhile may have been one that does not write the stream index
		s.fill.due = true
	}
	if !s.stale {
		return nil
	}
	cp, err := verifyStream(ctx, s.conn, s.committedHead(), s.opt, nil)
	if err != nil {
		return err
	}
	s.headMu.Lock()
	s.committed = cp
	s.headMu.Unlock()
	s.stale = false
	s.refill()
	return nil
}

// tx is a write transaction on the writer connection.
type tx struct {
	s    *Store
	tx   pgx.Tx
	mu   sync.Mutex
	done bool
	head evidence.Checkpoint
	// ctx is Atomic's own: detached from the caller's cancellation and bounded by WriteTimeout. Every statement of the
	// transaction runs on it, whatever context the caller passes, so a hung statement still ends at the bound.
	ctx context.Context
	// measured is who writes and what was written so far: counted only if the transaction commits.
	measured store.Measured
}

func (t *tx) lock() error {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return ErrTxDone
	}
	return nil
}

func (t *tx) Append(ctx context.Context, event store.Event, w evidence.Writer) (store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return nil, err
	}
	defer t.mu.Unlock()
	rec, full, err := evidence.Seal(t.head, event, w)
	if err != nil {
		return nil, err
	}
	hash := rec["hash"].(string)
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	var back string
	if err := t.tx.QueryRow(ctx,
		"INSERT INTO clearance_evidence (seq, hash, prev_hash, record) VALUES ($1, $2, $3, $4) RETURNING record::text",
		t.head.Count, hash, t.head.Head, string(full)).Scan(&back); err != nil {
		if long := idTooLong(err); long != nil {
			return nil, long
		}
		return nil, fmt.Errorf("pg: append: %w", err)
	}
	// "The record column stores exactly what was hashed": prove it on the way in, so jsonb's normalisation
	// can never leave a row the next Open refuses.
	if err := evidence.Resume(t.head).Add(mustObject(back)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRoundTrip, err)
	}
	t.head = evidence.Checkpoint{Count: t.head.Count + 1, Head: hash}
	t.measured.Records = append(t.measured.Records, store.WrittenRecord{Key: store.WrittenKeyOf(rec, w), Bytes: len(full)})
	return rec, nil
}

// indexedIDs are the record fields that are the caller's to choose in the indexes over clearance_evidence.
var indexedIDs = map[string]string{
	"clearance_evidence_session":             "session",
	"clearance_evidence_task":                "task_id",
	"clearance_evidence_session_open":        "task_id",
	"clearance_evidence_session_open_caller": "task_id",
	"clearance_evidence_open_person":         "task_id",
	"clearance_evidence_change":              "change.id",
	"clearance_evidence_receipt":             "effect.repo or effect.pr",
	"clearance_evidence_app":                 "principal",
	"clearance_evidence_event":               "source.event_id",
}

// indexRowFile is PostgreSQL's source file that makes index rows, as an error names it.
const indexRowFile = "indextuple.c"

// idTooLong is the *store.IDTooLongError of a failed insert of a record, nil for any other failure. SQLSTATE 54000
// (program_limit_exceeded) is also other limits, so it counts only when the database names one of indexedIDs' indexes,
// or raises the error where it makes an index row (a value too big even for a page, where it names none). The message
// cannot tell: it is in the database's language. It is for the insert of a record alone: the same code from another
// statement says nothing about an identifier.
func idTooLong(err error) *store.IDTooLongError {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "54000" {
		return nil
	}
	if field, ok := indexedIDs[pe.ConstraintName]; ok {
		return &store.IDTooLongError{Field: field}
	}
	if pe.File == indexRowFile {
		return &store.IDTooLongError{}
	}
	return nil
}

func mustObject(text string) map[string]any {
	v, err := canon.Parse([]byte(text))
	if err != nil {
		return map[string]any{}
	}
	m, _ := v.(map[string]any)
	return m
}

func (t *tx) PutChange(ctx context.Context, c store.Change) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	// CF-45: ever_cleared is set when the change is written cleared and never unset; a new change not cleared starts false,
	// and an existing row's NULL (written before the column) is left for the backfill. It is also set when the stored row
	// is cleared: after a rollback a core that does not know the column may have cleared a change whose flag says false.
	sql := "INSERT INTO clearance_changes (id, app, env, state, repo, pr, head, expires_at, record, ever_cleared) " +
		"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $4::text = 'cleared') ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, " +
		"expires_at = EXCLUDED.expires_at, record = EXCLUDED.record, updated_at = now(), " +
		"ever_cleared = CASE WHEN EXCLUDED.state = 'cleared' OR clearance_changes.state = 'cleared' THEN true ELSE clearance_changes.ever_cleared END"
	if t.s.opt.everClearedOff {
		sql = "INSERT INTO clearance_changes (id, app, env, state, repo, pr, head, expires_at, record) " +
			"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, " +
			"expires_at = EXCLUDED.expires_at, record = EXCLUDED.record, updated_at = now()"
	}
	_, err := t.tx.Exec(ctx, sql, c.ID, c.App, c.Env, c.State, c.Repo, c.PR, c.Head, c.ExpiresAt, string(c.Record))
	if err != nil {
		return fmt.Errorf("pg: put change: %w", err)
	}
	t.measured.Changes = append(t.measured.Changes, len(c.Record))
	return nil
}

func (t *tx) ReplaceDefinitions(ctx context.Context, defs []store.Definition) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	if _, err := t.tx.Exec(ctx, "DELETE FROM clearance_definitions"); err != nil {
		return fmt.Errorf("pg: replace definitions: %w", err)
	}
	for _, d := range defs {
		if _, err := t.tx.Exec(ctx, "INSERT INTO clearance_definitions (name, state, record) VALUES ($1, $2, $3)",
			d.Name, d.State, string(d.Record)); err != nil {
			return fmt.Errorf("pg: replace definitions: %w", err)
		}
	}
	return nil
}

func (t *tx) PutTargets(ctx context.Context, ts store.TargetSet) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	if _, err := t.tx.Exec(ctx, "INSERT INTO clearance_targets (source, digest, doc) VALUES ($1, $2, $3) "+
		"ON CONFLICT (source) DO UPDATE SET digest = EXCLUDED.digest, doc = EXCLUDED.doc, updated_at = now()",
		ts.Source, ts.Digest, string(ts.Doc)); err != nil {
		return fmt.Errorf("pg: put targets: %w", err)
	}
	return nil
}

func (t *tx) PutProtection(ctx context.Context, p store.ProtectionSet) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	ws := p.WindowStart
	if ws.IsZero() {
		ws = time.Unix(0, 0)
	}
	if _, err := t.tx.Exec(ctx, "INSERT INTO clearance_protection (cluster, digest, doc, seq, window_start, window_count, add_count) VALUES ($1, $2, $3, $4, $5, $6, $7) "+
		"ON CONFLICT (cluster) DO UPDATE SET changed_at = CASE WHEN clearance_protection.digest = EXCLUDED.digest "+
		"THEN clearance_protection.changed_at ELSE now() END, digest = EXCLUDED.digest, doc = EXCLUDED.doc, reported_at = now(), "+
		"seq = EXCLUDED.seq, window_start = EXCLUDED.window_start, window_count = EXCLUDED.window_count, add_count = EXCLUDED.add_count",
		p.Cluster, p.Digest, string(p.Doc), p.Seq, ws, p.WindowCount, p.AddCount); err != nil {
		return fmt.Errorf("pg: put protection: %w", err)
	}
	return nil
}

func (t *tx) PutToken(ctx context.Context, tk store.Token) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_tokens (change_id, cluster, nonce, key_id, issued_at, expires_at, "+
		"revoked_at, envelope, jwt) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (change_id) DO UPDATE SET "+
		"cluster = EXCLUDED.cluster, nonce = EXCLUDED.nonce, key_id = EXCLUDED.key_id, issued_at = EXCLUDED.issued_at, "+
		"expires_at = EXCLUDED.expires_at, revoked_at = EXCLUDED.revoked_at, envelope = EXCLUDED.envelope, jwt = EXCLUDED.jwt",
		tk.ChangeID, tk.Cluster, tk.Nonce, tk.KeyID, tk.IssuedAt, tk.ExpiresAt, tk.RevokedAt, string(tk.Envelope), tk.JWT)
	if err != nil {
		return fmt.Errorf("pg: put token: %w", err)
	}
	return nil
}

func (t *tx) PutBreakglass(ctx context.Context, b store.Breakglass) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_breakglass (id, cluster, env, state, expires_at, record) "+
		"VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, "+
		"expires_at = EXCLUDED.expires_at, record = EXCLUDED.record, updated_at = now()",
		b.ID, b.Cluster, b.Env, b.State, b.ExpiresAt, string(b.Record))
	if err != nil {
		return fmt.Errorf("pg: put break-glass window: %w", err)
	}
	return nil
}

func (t *tx) PutAttestation(ctx context.Context, a store.Attestation) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_attestations (change_id, digest, backend, key_id, rekor_log_index, "+
		"rekor_uuid, outcome_seq, record_seq, created_at, bundle) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) "+
		"ON CONFLICT (change_id) DO UPDATE SET digest = EXCLUDED.digest, backend = EXCLUDED.backend, "+
		"key_id = EXCLUDED.key_id, rekor_log_index = EXCLUDED.rekor_log_index, rekor_uuid = EXCLUDED.rekor_uuid, "+
		"outcome_seq = EXCLUDED.outcome_seq, record_seq = EXCLUDED.record_seq, created_at = EXCLUDED.created_at, "+
		"bundle = EXCLUDED.bundle",
		a.ChangeID, a.Digest, a.Backend, a.KeyID, a.RekorLogIndex, a.RekorUUID, a.OutcomeSeq, a.RecordSeq, a.CreatedAt,
		string(a.Bundle))
	if err != nil {
		return fmt.Errorf("pg: put attestation: %w", err)
	}
	return nil
}

func (t *tx) PutPacket(ctx context.Context, p store.Packet) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	if _, err := t.tx.Exec(ctx, "INSERT INTO clearance_packets (id, digest, size, meta, bundle) VALUES ($1, $2, $3, $4, $5) "+
		"ON CONFLICT (id) DO NOTHING", p.ID, p.Digest, int64(len(p.Bundle)), string(p.Meta), p.Bundle); err != nil {
		return fmt.Errorf("pg: put packet: %w", err)
	}
	return nil
}

func (t *tx) PutFeed(ctx context.Context, f store.Feed) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_feeds (cluster, seq, key_id, issued_at, expires_at, envelope, tokens) "+
		"VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (cluster) DO UPDATE SET seq = EXCLUDED.seq, "+
		"key_id = EXCLUDED.key_id, issued_at = EXCLUDED.issued_at, expires_at = EXCLUDED.expires_at, "+
		"envelope = EXCLUDED.envelope, tokens = EXCLUDED.tokens",
		f.Cluster, f.Seq, f.KeyID, f.IssuedAt, f.ExpiresAt, string(f.Envelope), string(f.Tokens))
	if err != nil {
		return fmt.Errorf("pg: put feed: %w", err)
	}
	return nil
}

func (t *tx) UseSigningKey(ctx context.Context, k store.SigningKey, now time.Time) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	var revoked bool
	if err := t.tx.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM clearance_signing_keys WHERE key_id = $1", k.KeyID).Scan(&revoked); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("pg: use signing key: %w", err)
	} else if revoked {
		return store.ErrKeyRevoked
	}
	if _, err := t.tx.Exec(ctx, "UPDATE clearance_signing_keys SET retired_at = $2 WHERE key_id <> $1 AND retired_at IS NULL",
		k.KeyID, now); err != nil {
		return fmt.Errorf("pg: use signing key: %w", err)
	}
	if _, err := t.tx.Exec(ctx, "INSERT INTO clearance_signing_keys (key_id, jwk, created_at) VALUES ($1, $2, $3) "+
		"ON CONFLICT (key_id) DO UPDATE SET retired_at = NULL WHERE clearance_signing_keys.revoked_at IS NULL", k.KeyID, string(k.JWK), now); err != nil {
		return fmt.Errorf("pg: use signing key: %w", err)
	}
	return nil
}

func (t *tx) RevokeSigningKey(ctx context.Context, keyID string, now time.Time) (store.SigningKey, bool, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return store.SigningKey{}, false, err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	var k store.SigningKey
	var jwk string
	err := t.tx.QueryRow(ctx, "SELECT key_id, jwk::text, created_at, retired_at, revoked_at FROM clearance_signing_keys WHERE key_id = $1 FOR UPDATE", keyID).
		Scan(&k.KeyID, &jwk, &k.CreatedAt, &k.RetiredAt, &k.RevokedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return store.SigningKey{}, false, store.ErrNotFound
	case err != nil:
		return store.SigningKey{}, false, fmt.Errorf("pg: revoke signing key: %w", err)
	}
	k.JWK, k.CreatedAt = []byte(jwk), k.CreatedAt.UTC()
	for _, p := range []**time.Time{&k.RetiredAt, &k.RevokedAt} {
		if *p != nil {
			at := (*p).UTC()
			*p = &at
		}
	}
	switch {
	case k.RevokedAt != nil:
		return k, false, nil
	case k.RetiredAt == nil:
		return store.SigningKey{}, false, store.ErrKeyInUse
	}
	if _, err := t.tx.Exec(ctx, "UPDATE clearance_signing_keys SET revoked_at = $2 WHERE key_id = $1 AND revoked_at IS NULL", keyID, now); err != nil {
		return store.SigningKey{}, false, fmt.Errorf("pg: revoke signing key: %w", err)
	}
	at := now.UTC()
	k.RevokedAt = &at
	return k, true, nil
}

// Reads in a transaction see its own writes.

func (t *tx) q() (querier, func(), error) {
	if err := t.lock(); err != nil {
		return nil, nil, err
	}
	return t.tx, t.mu.Unlock, nil
}

func (t *tx) Head(ctx context.Context) (int64, string, error) {
	if err := t.lock(); err != nil {
		return 0, "", err
	}
	defer t.mu.Unlock()
	return t.head.Count - 1, t.head.Head, nil
}

func (t *tx) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return records(ctx, q, t.s.opt, from, limit)
}

func (t *tx) Receipts(ctx context.Context, repo string, pr int, tools []string) ([]store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return receipts(ctx, q, t.s.opt, repo, pr, tools)
}

func (t *tx) EventRecord(ctx context.Context, provider, kind, source, eventID string, outside bool) (store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return eventRecord(ctx, q, t.s.opt, provider, kind, source, eventID, outside)
}

func (t *tx) LatestHealth(ctx context.Context, scope, source string) (store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return latestHealth(ctx, q, t.s.opt, scope, source)
}

func (t *tx) LatestConfig(ctx context.Context, principal string) (store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return latestConfig(ctx, q, t.s.opt, principal)
}

func (t *tx) LatestModel(ctx context.Context, app, env, cluster string, object store.ServingObject, except string) (store.Record, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return latestModel(ctx, q, t.s.opt, app, env, cluster, object, except)
}

func (t *tx) Assurance(ctx context.Context, seq int64) (string, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return "", err
	}
	defer done()
	return assurance(ctx, q, t.s.opt, seq)
}

func (t *tx) Change(ctx context.Context, id string) (store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.Change{}, err
	}
	defer done()
	return change(ctx, q, t.s.opt, id)
}

func (t *tx) ChangesForPR(ctx context.Context, repo string, pr int) ([]store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return changes(ctx, q, t.s.opt, "repo = $1 AND pr = $2", nil, repo, pr)
}

func (t *tx) ChangesForHead(ctx context.Context, repo, head string) ([]store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return changes(ctx, q, t.s.opt, "repo = $1 AND head = $2", nil, repo, head)
}

func (t *tx) ChangesCleared(ctx context.Context, app, env string) ([]store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return changes(ctx, q, t.s.opt, "app = $1 AND env = $2 AND state = 'cleared'", nil, app, env)
}

func (t *tx) ChangesApplied(ctx context.Context, cluster, env string, since, until time.Time, limit int) ([]store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return changesApplied(ctx, q, t.s.opt, cluster, env, since, until, limit)
}

func (t *tx) ChangesHolding(ctx context.Context) ([]store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return changes(ctx, q, t.s.opt, "state = 'holding'", nil)
}

func (t *tx) CountHolding(ctx context.Context, cluster string) (int, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return 0, err
	}
	defer done()
	return countHolding(ctx, q, t.s.opt, cluster)
}

func (t *tx) ChangesUndelivered(ctx context.Context) ([]store.Change, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return changes(ctx, q, t.s.opt, undeliveredWhere, store.Undelivered)
}

func (t *tx) Targets(ctx context.Context) ([]store.TargetSet, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return targetSets(ctx, q, t.s.opt)
}

func (t *tx) Protections(ctx context.Context) ([]store.ProtectionSet, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return protections(ctx, q, t.s.opt)
}

func (t *tx) Definitions(ctx context.Context) ([]store.Definition, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return definitions(ctx, q, t.s.opt)
}

// Head outside a transaction: the writer's committed head.
func (s *Store) Head(ctx context.Context) (int64, string, error) {
	cp := s.committedHead()
	return cp.Count - 1, cp.Head, nil
}

// The Reader's methods, on the pool.

// Head reads the last row (the read-only store has no in-memory head).
func (r *Reader) Head(ctx context.Context) (int64, string, error) {
	ctx, cancel := deadline(ctx, r.opt)
	defer cancel()
	var seq int64
	var hash string
	err := r.pool.QueryRow(ctx, "SELECT seq, hash FROM clearance_evidence ORDER BY seq DESC LIMIT 1").Scan(&seq, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return -1, evidence.Genesis, nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("pg: head: %w", err)
	}
	return seq, hash, nil
}

func (r *Reader) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	return records(ctx, r.pool, r.opt, from, limit)
}

func (r *Reader) Receipts(ctx context.Context, repo string, pr int, tools []string) ([]store.Record, error) {
	return receipts(ctx, r.pool, r.opt, repo, pr, tools)
}

func (r *Reader) EventRecord(ctx context.Context, provider, kind, source, eventID string, outside bool) (store.Record, error) {
	return eventRecord(ctx, r.pool, r.opt, provider, kind, source, eventID, outside)
}

func (r *Reader) LatestHealth(ctx context.Context, scope, source string) (store.Record, error) {
	return latestHealth(ctx, r.pool, r.opt, scope, source)
}

func (r *Reader) LatestConfig(ctx context.Context, principal string) (store.Record, error) {
	return latestConfig(ctx, r.pool, r.opt, principal)
}

func (r *Reader) LatestModel(ctx context.Context, app, env, cluster string, object store.ServingObject, except string) (store.Record, error) {
	return latestModel(ctx, r.pool, r.opt, app, env, cluster, object, except)
}

func (r *Reader) Assurance(ctx context.Context, seq int64) (string, error) {
	return assurance(ctx, r.pool, r.opt, seq)
}

func (r *Reader) Change(ctx context.Context, id string) (store.Change, error) {
	return change(ctx, r.pool, r.opt, id)
}

func (r *Reader) ChangesForPR(ctx context.Context, repo string, pr int) ([]store.Change, error) {
	return changes(ctx, r.pool, r.opt, "repo = $1 AND pr = $2", nil, repo, pr)
}

func (r *Reader) ChangesForHead(ctx context.Context, repo, head string) ([]store.Change, error) {
	return changes(ctx, r.pool, r.opt, "repo = $1 AND head = $2", nil, repo, head)
}

func (r *Reader) ChangesCleared(ctx context.Context, app, env string) ([]store.Change, error) {
	return changes(ctx, r.pool, r.opt, "app = $1 AND env = $2 AND state = 'cleared'", nil, app, env)
}

func (r *Reader) ChangesApplied(ctx context.Context, cluster, env string, since, until time.Time, limit int) ([]store.Change, error) {
	return changesApplied(ctx, r.pool, r.opt, cluster, env, since, until, limit)
}

// appliedWhere is ChangesApplied's predicate, spelled as clearance_changes_applied (MapIndexes) is, so the read is a
// range scan of that index: env, cluster and the outcome's time on the index tuple, applied in its WHERE.
const appliedWhere = `env = $1 AND record->>'cluster' = $2 AND record->'outcome'->>'applied' = 'true' AND ` +
	`(record->'outcome'->>'at') COLLATE "C" >= $3 AND (record->'outcome'->>'at') COLLATE "C" < $4`

// appliedOrder reads the window in the order of clearance_changes_applied, so the scan stops at the limit ($5; null is
// no limit) and a full window costs no more than the rows returned.
const appliedOrder = `(record->'outcome'->>'at') COLLATE "C" LIMIT $5`

// changesApplied reads at most limit rows of the window and orders them by outcome seq in Go (store.KeepApplied).
func changesApplied(ctx context.Context, q querier, opt Options, cluster, env string, since, until time.Time, limit int) ([]store.Change, error) {
	var most any
	if limit > 0 {
		most = limit
	}
	rows, err := changesBy(ctx, q, opt, appliedWhere, appliedOrder, nil, env, cluster, since.UTC().Format(store.AppliedTime),
		until.UTC().Format(store.AppliedTime), most)
	if err != nil {
		return nil, err
	}
	return store.KeepApplied(rows, cluster, env, since, until, limit), nil
}

func (r *Reader) ChangesHolding(ctx context.Context) ([]store.Change, error) {
	return changes(ctx, r.pool, r.opt, "state = 'holding'", nil)
}

func (r *Reader) CountHolding(ctx context.Context, cluster string) (int, error) {
	return countHolding(ctx, r.pool, r.opt, cluster)
}

// countHolding counts the held changes whose record names cluster (the state index narrows it to held changes).
func countHolding(ctx context.Context, q querier, opt Options, cluster string) (int, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var n int
	if err := q.QueryRow(ctx, "SELECT count(*) FROM clearance_changes WHERE state = 'holding' AND record->>'cluster' = $1", cluster).Scan(&n); err != nil {
		return 0, fmt.Errorf("pg: %w", err)
	}
	return n, nil
}

func (r *Reader) ChangesUndelivered(ctx context.Context) ([]store.Change, error) {
	return changes(ctx, r.pool, r.opt, undeliveredWhere, store.Undelivered)
}

func (r *Reader) Targets(ctx context.Context) ([]store.TargetSet, error) {
	return targetSets(ctx, r.pool, r.opt)
}

func (r *Reader) Protections(ctx context.Context) ([]store.ProtectionSet, error) {
	return protections(ctx, r.pool, r.opt)
}

func (r *Reader) Definitions(ctx context.Context) ([]store.Definition, error) {
	return definitions(ctx, r.pool, r.opt)
}

func (r *Reader) Token(ctx context.Context, changeID string) (store.Token, error) {
	return tokenOne(ctx, r.pool, r.opt, changeID)
}

func (r *Reader) TokensDue(ctx context.Context, due time.Time, keyID string, limit int) ([]store.Token, error) {
	return tokensDue(ctx, r.pool, r.opt, due, keyID, limit)
}

func (r *Reader) SigningKeys(ctx context.Context, since time.Time) ([]store.SigningKey, error) {
	return signingKeys(ctx, r.pool, r.opt, since)
}

func (t *tx) Token(ctx context.Context, changeID string) (store.Token, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.Token{}, err
	}
	defer done()
	return tokenOne(ctx, q, t.s.opt, changeID)
}

func (t *tx) TokensDue(ctx context.Context, due time.Time, keyID string, limit int) ([]store.Token, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return tokensDue(ctx, q, t.s.opt, due, keyID, limit)
}

func (t *tx) SigningKeys(ctx context.Context, since time.Time) ([]store.SigningKey, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return signingKeys(ctx, q, t.s.opt, since)
}

func (r *Reader) LiveTokens(ctx context.Context, cluster string, now time.Time, limit int) ([]store.Token, error) {
	return liveTokens(ctx, r.pool, r.opt, cluster, now, limit)
}

func (r *Reader) Attestation(ctx context.Context, changeID string) (store.Attestation, error) {
	return attestationOne(ctx, r.pool, r.opt, changeID)
}

func (t *tx) Attestation(ctx context.Context, changeID string) (store.Attestation, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.Attestation{}, err
	}
	defer done()
	return attestationOne(ctx, q, t.s.opt, changeID)
}

func (r *Reader) Packet(ctx context.Context, id string) (store.Packet, error) {
	return packetOne(ctx, r.pool, r.opt, id)
}

func (t *tx) Packet(ctx context.Context, id string) (store.Packet, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.Packet{}, err
	}
	defer done()
	return packetOne(ctx, q, t.s.opt, id)
}

func packetOne(ctx context.Context, q querier, opt Options, id string) (store.Packet, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var p store.Packet
	var meta string
	err := q.QueryRow(ctx, "SELECT id, digest, size, meta::text, bundle, created_at FROM clearance_packets WHERE id = $1", id).
		Scan(&p.ID, &p.Digest, &p.Size, &meta, &p.Bundle, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Packet{}, store.ErrNotFound
	}
	if err != nil {
		return store.Packet{}, fmt.Errorf("pg: %w", err)
	}
	p.Meta, p.CreatedAt = []byte(meta), p.CreatedAt.UTC()
	return p, nil
}

func (r *Reader) Feed(ctx context.Context, cluster string) (store.Feed, error) {
	return feedOne(ctx, r.pool, r.opt, cluster)
}

func (r *Reader) FeedClusters(ctx context.Context) ([]string, error) {
	return feedClusters(ctx, r.pool, r.opt)
}

func (t *tx) LiveTokens(ctx context.Context, cluster string, now time.Time, limit int) ([]store.Token, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return liveTokens(ctx, q, t.s.opt, cluster, now, limit)
}

func (t *tx) Feed(ctx context.Context, cluster string) (store.Feed, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.Feed{}, err
	}
	defer done()
	return feedOne(ctx, q, t.s.opt, cluster)
}

func (t *tx) FeedClusters(ctx context.Context) ([]string, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return feedClusters(ctx, q, t.s.opt)
}

// liveTokens reads clearance_tokens_feed (cluster, expires_at) WHERE revoked_at IS NULL.
func liveTokens(ctx context.Context, q querier, opt Options, cluster string, now time.Time, limit int) ([]store.Token, error) {
	if limit <= 0 {
		limit = MaxRecords
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT "+TokenCols+" FROM clearance_tokens WHERE cluster = $1 AND revoked_at IS NULL "+
		`AND expires_at > $2 ORDER BY change_id COLLATE "C" LIMIT $3`, cluster, now, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.Token{}
	for rows.Next() {
		tk, err := ScanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		out = append(out, tk)
	}
	return out, rows.Err()
}

// AttestationCols are clearance_attestations' columns in ScanAttestation's order.
const AttestationCols = "change_id, digest, backend, key_id, rekor_log_index, rekor_uuid, outcome_seq, record_seq, created_at, bundle::text"

// ScanAttestation scans one row of AttestationCols.
func ScanAttestation(row pgx.Row) (store.Attestation, error) {
	var a store.Attestation
	var bundle string
	if err := row.Scan(&a.ChangeID, &a.Digest, &a.Backend, &a.KeyID, &a.RekorLogIndex, &a.RekorUUID, &a.OutcomeSeq,
		&a.RecordSeq, &a.CreatedAt, &bundle); err != nil {
		return a, err
	}
	a.Bundle = []byte(bundle)
	a.CreatedAt = a.CreatedAt.UTC()
	return a, nil
}

func attestationOne(ctx context.Context, q querier, opt Options, changeID string) (store.Attestation, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	a, err := ScanAttestation(q.QueryRow(ctx, "SELECT "+AttestationCols+" FROM clearance_attestations WHERE change_id = $1", changeID))
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Attestation{}, store.ErrNotFound
	}
	if err != nil {
		return store.Attestation{}, fmt.Errorf("pg: %w", err)
	}
	return a, nil
}

// FeedCols are clearance_feeds' columns in ScanFeed's order.
const FeedCols = "cluster, seq, key_id, issued_at, expires_at, envelope::text, tokens::text"

// ScanFeed scans one row of FeedCols.
func ScanFeed(row pgx.Row) (store.Feed, error) {
	var f store.Feed
	var env, toks string
	if err := row.Scan(&f.Cluster, &f.Seq, &f.KeyID, &f.IssuedAt, &f.ExpiresAt, &env, &toks); err != nil {
		return f, err
	}
	f.Envelope, f.Tokens = []byte(env), []byte(toks)
	f.IssuedAt, f.ExpiresAt = f.IssuedAt.UTC(), f.ExpiresAt.UTC()
	return f, nil
}

func feedOne(ctx context.Context, q querier, opt Options, cluster string) (store.Feed, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	f, err := ScanFeed(q.QueryRow(ctx, "SELECT "+FeedCols+" FROM clearance_feeds WHERE cluster = $1", cluster))
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Feed{}, store.ErrNotFound
	}
	if err != nil {
		return store.Feed{}, fmt.Errorf("pg: %w", err)
	}
	return f, nil
}

func feedClusters(ctx context.Context, q querier, opt Options) ([]string, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT cluster FROM (SELECT cluster FROM clearance_tokens WHERE cluster <> '' UNION "+
		`SELECT cluster FROM clearance_feeds) u ORDER BY cluster COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TokenCols are clearance_tokens' columns in ScanToken's order.
const TokenCols = "change_id, cluster, nonce, key_id, issued_at, expires_at, revoked_at, envelope::text, jwt"

// ScanToken scans one row of TokenCols.
func ScanToken(row pgx.Row) (store.Token, error) {
	var tk store.Token
	var env string
	if err := row.Scan(&tk.ChangeID, &tk.Cluster, &tk.Nonce, &tk.KeyID, &tk.IssuedAt, &tk.ExpiresAt, &tk.RevokedAt, &env, &tk.JWT); err != nil {
		return tk, err
	}
	tk.Envelope = []byte(env)
	tk.IssuedAt, tk.ExpiresAt = tk.IssuedAt.UTC(), tk.ExpiresAt.UTC()
	if tk.RevokedAt != nil {
		at := tk.RevokedAt.UTC()
		tk.RevokedAt = &at
	}
	return tk, nil
}

func tokenOne(ctx context.Context, q querier, opt Options, id string) (store.Token, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	tk, err := ScanToken(q.QueryRow(ctx, "SELECT "+TokenCols+" FROM clearance_tokens WHERE change_id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Token{}, store.ErrNotFound
	}
	if err != nil {
		return store.Token{}, fmt.Errorf("pg: %w", err)
	}
	return tk, nil
}

func tokensDue(ctx context.Context, q querier, opt Options, due time.Time, keyID string, limit int) ([]store.Token, error) {
	if limit <= 0 {
		limit = MaxRecords
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT "+TokenCols+" FROM clearance_tokens WHERE revoked_at IS NULL AND "+
		`(expires_at < $1 OR key_id <> $2) ORDER BY expires_at, change_id COLLATE "C" LIMIT $3`, due, keyID, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.Token{}
	for rows.Next() {
		tk, err := ScanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		out = append(out, tk)
	}
	return out, rows.Err()
}

func signingKeys(ctx context.Context, q querier, opt Options, since time.Time) ([]store.SigningKey, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT key_id, jwk::text, created_at, retired_at, revoked_at FROM clearance_signing_keys "+
		`WHERE retired_at IS NULL OR retired_at > $1 ORDER BY created_at DESC, key_id COLLATE "C"`, since)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.SigningKey{}
	for rows.Next() {
		var k store.SigningKey
		var jwk string
		if err := rows.Scan(&k.KeyID, &jwk, &k.CreatedAt, &k.RetiredAt, &k.RevokedAt); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		k.JWK, k.CreatedAt = []byte(jwk), k.CreatedAt.UTC()
		if k.RetiredAt != nil {
			at := k.RetiredAt.UTC()
			k.RetiredAt = &at
		}
		if k.RevokedAt != nil {
			at := k.RevokedAt.UTC()
			k.RevokedAt = &at
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// MaxRecords caps one Records call.
const MaxRecords = 10000

func records(ctx context.Context, q querier, opt Options, from int64, limit int) ([]store.Record, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("store: limit %d", limit)
	}
	limit = min(limit, MaxRecords)
	return recordRows(ctx, q, opt, "SELECT record::text FROM clearance_evidence WHERE seq >= $1 ORDER BY seq LIMIT $2", from, limit)
}

// eventRecord uses clearance_evidence_event (O-1): the partial index's predicate and expressions as it spells them.
func eventRecord(ctx context.Context, q querier, opt Options, provider, kind, source, eventID string, outside bool) (store.Record, error) {
	rs, err := recordRows(ctx, q, opt, "SELECT record::text FROM clearance_evidence WHERE record->'source' ? 'event_id' "+
		"AND (record->'provider'->>'name') = $1 AND (record->>'tool') = $2 AND (record->'source'->>'event_id') = $3 "+
		"AND COALESCE(record->'source'->>'name', '') = $4 "+
		"AND starts_with(COALESCE(record->>'unattached', ''), $5) = $6 ORDER BY seq LIMIT 1", provider, kind, eventID, source, evidence.NotTheSendersCluster, outside)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return rs[0], nil
}

// latestConfig uses clearance_evidence_config (a MapIndexes entry, built in the background; without it the read walks the chain
// backwards, as every read of a not-yet-built index does).
func latestConfig(ctx context.Context, q querier, opt Options, principal string) (store.Record, error) {
	rs, err := recordRows(ctx, q, opt, "SELECT record::text FROM clearance_evidence WHERE record->>'tool' = 'deploy.config' "+
		"AND (record->>'principal') = $1 ORDER BY seq DESC LIMIT 1", principal)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return rs[0], nil
}

// latestModel uses clearance_evidence_serving_models: the inner select is the index's predicate and its (app, env, cluster, seq)
// columns, newest first, cut at store.LatestModelWindow rows, so the read is bounded however long the target's history is;
// the rest (the object, a pushed commit, not denied, not change except, a model that ran) is checked on those rows only. The
// object's group is apiVersion's part before the "/" (store.APIGroup). A model ran (CF-45) when the record is a record-only
// deploy.recorded, or its change's clearance_changes.ever_cleared is true or its state is cleared (whatever the flag says: a
// core that does not know the column may have cleared it). A row not yet backfilled (NULL), and a change with no row, also
// answer from the chain's clear records, as the backfill will (clearedOnChainSQL, a lookup per window row at most).
func latestModel(ctx context.Context, q querier, opt Options, app, env, cluster string, object store.ServingObject, except string) (store.Record, error) {
	join, everCleared, rowCleared := " LEFT JOIN clearance_changes c ON c.id = (w.record->'change'->>'id')", "c.ever_cleared", "c.state = 'cleared' OR "
	if opt.everClearedOff {
		join, everCleared, rowCleared = "", "NULL::boolean", ""
	}
	rs, err := recordRows(ctx, q, opt, "SELECT w.record::text FROM (SELECT seq, record FROM clearance_evidence WHERE record->>'tool' IN ('deploy.request', 'deploy.recorded') "+
		"AND record ? 'serving_models' AND (record->'change'->>'app') = $1 AND (record->'change'->>'env') = $2 AND (record->'change'->>'cluster') = $3 "+
		"ORDER BY seq DESC LIMIT $9) w"+join+" "+
		"WHERE (w.record->'change'->>'id') IS DISTINCT FROM $4 AND (w.record->'change'->>'state') IS DISTINCT FROM 'denied' "+
		"AND strpos(COALESCE(w.record->>'target', ''), '#') = 0 "+
		"AND EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(w.record->'serving_models') = 'array' THEN w.record->'serving_models' ELSE '[]'::jsonb END) o "+
		"WHERE jsonb_typeof(o) = 'object' AND (CASE WHEN strpos(COALESCE(o->>'apiVersion', ''), '/') > 0 THEN split_part(o->>'apiVersion', '/', 1) ELSE '' END) = $5 "+
		"AND COALESCE(o->>'kind', '') = $6 AND COALESCE(o->>'namespace', '') = $7 AND COALESCE(o->>'name', '') = $8) "+
		"AND (w.record->>'tool' = 'deploy.recorded' OR "+everCleared+" IS TRUE OR "+rowCleared+"("+everCleared+" IS NULL AND "+clearedOnChainSQL("(w.record->'change'->>'id')")+")) "+
		"ORDER BY w.seq DESC LIMIT 1", app, env, cluster, except, object.Group, object.Kind, object.Namespace, object.Name, store.LatestModelWindow)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return rs[0], nil
}

// latestHealth uses clearance_evidence_observed.
func latestHealth(ctx context.Context, q querier, opt Options, scope, source string) (store.Record, error) {
	rs, err := recordRows(ctx, q, opt, "SELECT record::text FROM clearance_evidence WHERE record->>'tool' = 'observation.health' "+
		"AND (record->>'scope') = $1 AND (record->'source'->>'name') = $2 ORDER BY seq DESC LIMIT 1", scope, source)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return rs[0], nil
}

// receipts uses clearance_evidence_receipt: the partial index's predicate (record ? 'effect') and its two
// expressions, exactly as the index spells them.
func receipts(ctx context.Context, q querier, opt Options, repo string, pr int, tools []string) ([]store.Record, error) {
	return recordRows(ctx, q, opt, "SELECT record::text FROM clearance_evidence WHERE record ? 'effect' "+
		"AND (record->'effect'->>'repo') = $1 AND (record->'effect'->>'pr') = $2 AND record->>'tool' = ANY($3) ORDER BY seq",
		repo, strconv.Itoa(pr), tools)
}

func recordRows(ctx context.Context, q querier, opt Options, sql string, args ...any) ([]store.Record, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.Record{}
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		v, err := canon.Parse([]byte(text))
		if err != nil {
			return nil, fmt.Errorf("pg: stored record: %w", err)
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("pg: stored record is not an object")
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func assurance(ctx context.Context, q querier, opt Options, seq int64) (string, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var a string
	err := q.QueryRow(ctx, "SELECT assurance FROM clearance_evidence WHERE seq = $1", seq).Scan(&a)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", store.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("pg: %w", err)
	}
	return a, nil
}

const changeCols = "SELECT id, app, env, state, repo, pr, head, expires_at, record::text FROM clearance_changes"

// undeliveredWhere is pg.py's containment test; store.Undelivered then applies its Python filter.
const undeliveredWhere = `record->'deployments' @> '[{"delivered": false}]'::jsonb`

func change(ctx context.Context, q querier, opt Options, id string) (store.Change, error) {
	cs, err := changes(ctx, q, opt, "id = $1", nil, id)
	if err != nil {
		return store.Change{}, err
	}
	if len(cs) == 0 {
		return store.Change{}, store.ErrNotFound
	}
	return cs[0], nil
}

// changes reads clearance_changes rows matching where, in pg.py's order (record->>'created_at'), id breaking ties.
func changes(ctx context.Context, q querier, opt Options, where string, keep func(store.Change) bool, args ...any) ([]store.Change, error) {
	return changesBy(ctx, q, opt, where, `record->>'created_at' COLLATE "C", id COLLATE "C"`, keep, args...)
}

// changesBy is changes in another order; order may end in a LIMIT.
func changesBy(ctx context.Context, q querier, opt Options, where, order string, keep func(store.Change) bool, args ...any) ([]store.Change, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, changeCols+" WHERE "+where+" ORDER BY "+order, args...)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.Change{}
	for rows.Next() {
		var c store.Change
		var pr int32
		var rec string
		if err := rows.Scan(&c.ID, &c.App, &c.Env, &c.State, &c.Repo, &pr, &c.Head, &c.ExpiresAt, &rec); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		c.PR, c.Record = int(pr), []byte(rec)
		if keep == nil || keep(c) {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func targetSets(ctx context.Context, q querier, opt Options) ([]store.TargetSet, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT source, digest, doc::text, updated_at FROM clearance_targets ORDER BY source COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.TargetSet{}
	for rows.Next() {
		var t store.TargetSet
		var doc string
		if err := rows.Scan(&t.Source, &t.Digest, &doc, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		t.Doc = []byte(doc)
		out = append(out, t)
	}
	return out, rows.Err()
}

func protections(ctx context.Context, q querier, opt Options) ([]store.ProtectionSet, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT cluster, digest, doc::text, reported_at, changed_at, seq, window_start, window_count, add_count FROM clearance_protection ORDER BY cluster COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.ProtectionSet{}
	for rows.Next() {
		var p store.ProtectionSet
		var doc string
		if err := rows.Scan(&p.Cluster, &p.Digest, &doc, &p.ReportedAt, &p.ChangedAt, &p.Seq, &p.WindowStart, &p.WindowCount, &p.AddCount); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		p.Doc = []byte(doc)
		out = append(out, p)
	}
	return out, rows.Err()
}

func definitions(ctx context.Context, q querier, opt Options) ([]store.Definition, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT name, state, record::text FROM clearance_definitions ORDER BY state COLLATE "C", name COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.Definition{}
	for rows.Next() {
		var d store.Definition
		var rec string
		if err := rows.Scan(&d.Name, &d.State, &rec); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		d.Record = []byte(rec)
		out = append(out, d)
	}
	return out, rows.Err()
}

// BreakglassCols are clearance_breakglass's columns, in Breakglass's order.
const BreakglassCols = "id, cluster, env, state, expires_at, record::text"

func breakglassRows(ctx context.Context, q querier, opt Options, where string, args ...any) ([]store.Breakglass, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT "+BreakglassCols+" FROM clearance_breakglass WHERE "+where+
		` ORDER BY expires_at, id COLLATE "C"`, args...)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	out := []store.Breakglass{}
	for rows.Next() {
		var b store.Breakglass
		var rec string
		if err := rows.Scan(&b.ID, &b.Cluster, &b.Env, &b.State, &b.ExpiresAt, &rec); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		b.ExpiresAt, b.Record = b.ExpiresAt.UTC(), []byte(rec)
		out = append(out, b)
	}
	return out, rows.Err()
}

func breakglassOne(ctx context.Context, q querier, opt Options, id string) (store.Breakglass, error) {
	bs, err := breakglassRows(ctx, q, opt, "id = $1", id)
	if err != nil {
		return store.Breakglass{}, err
	}
	if len(bs) == 0 {
		return store.Breakglass{}, store.ErrNotFound
	}
	return bs[0], nil
}

func (r *Reader) Breakglass(ctx context.Context, id string) (store.Breakglass, error) {
	return breakglassOne(ctx, r.pool, r.opt, id)
}

func (r *Reader) BreakglassOpen(ctx context.Context) ([]store.Breakglass, error) {
	return breakglassRows(ctx, r.pool, r.opt, "state = 'open'")
}

func (t *tx) Breakglass(ctx context.Context, id string) (store.Breakglass, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.Breakglass{}, err
	}
	defer done()
	return breakglassOne(ctx, q, t.s.opt, id)
}

func (t *tx) BreakglassOpen(ctx context.Context) ([]store.Breakglass, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return breakglassRows(ctx, q, t.s.opt, "state = 'open'")
}

func treePeopleOne(ctx context.Context, q querier, opt Options, key string) (store.TreePeople, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var raw, target string
	var at time.Time
	var hs bool
	err := q.QueryRow(ctx, "SELECT target, record::text, updated_at, has_source FROM clearance_tree_people WHERE key = $1", key).Scan(&target, &raw, &at, &hs)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.TreePeople{}, store.ErrNotFound
	}
	if err != nil {
		return store.TreePeople{}, fmt.Errorf("pg: %w", err)
	}
	return store.TreePeople{Key: key, Target: target, UpdatedAt: at, HasSource: hs, Record: json.RawMessage(raw)}, nil
}

func treePeopleTarget(ctx context.Context, q querier, opt Options, target string, since time.Time, limit int) ([]store.TreePeople, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, "SELECT key, target, record::text, updated_at FROM clearance_tree_people "+
		`WHERE target = $1 AND has_source AND updated_at >= $2 ORDER BY updated_at DESC, key COLLATE "C" LIMIT $3`, target, since, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer rows.Close()
	var out []store.TreePeople
	for rows.Next() {
		var tp store.TreePeople
		var raw string
		if err := rows.Scan(&tp.Key, &tp.Target, &raw, &tp.UpdatedAt); err != nil {
			return nil, fmt.Errorf("pg: %w", err)
		}
		tp.Record = json.RawMessage(raw)
		out = append(out, tp)
	}
	return out, rows.Err()
}

func (r *Reader) TreePeopleForTarget(ctx context.Context, target string, since time.Time, limit int) ([]store.TreePeople, error) {
	return treePeopleTarget(ctx, r.pool, r.opt, target, since, limit)
}

func (t *tx) TreePeopleForTarget(ctx context.Context, target string, since time.Time, limit int) ([]store.TreePeople, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return treePeopleTarget(ctx, q, t.s.opt, target, since, limit)
}

func (r *Reader) TreePeople(ctx context.Context, key string) (store.TreePeople, error) {
	return treePeopleOne(ctx, r.pool, r.opt, key)
}

func (t *tx) TreePeople(ctx context.Context, key string) (store.TreePeople, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.TreePeople{}, err
	}
	defer done()
	return treePeopleOne(ctx, q, t.s.opt, key)
}

func (t *tx) PutTreePeople(ctx context.Context, tp store.TreePeople) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	at := tp.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	_, err := t.tx.Exec(ctx, "INSERT INTO clearance_tree_people (key, target, record, updated_at, has_source) VALUES ($1, $2, $3, $4, $5) "+
		"ON CONFLICT (key) DO UPDATE SET target = EXCLUDED.target, record = EXCLUDED.record, updated_at = EXCLUDED.updated_at, has_source = EXCLUDED.has_source",
		tp.Key, tp.Target, string(tp.Record), at, tp.HasSource)
	if err != nil {
		return fmt.Errorf("pg: put tree people: %w", err)
	}
	return nil
}
