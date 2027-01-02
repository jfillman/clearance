package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
)

// syncStreamsDDL is migration 3: the mirrored streams (C-25, docs/sync.md). Four additive tables. The records, the
// checkpoints and the attestations are immutable: the store has no statement that updates or deletes them (a test reads
// this package's SQL and fails on one), and docs/sync.md says to grant the core's role INSERT and SELECT on them and no
// more. The stream row is the one that moves, and only forward, in the transaction that writes the rows it describes.
const syncStreamsDDL = `
CREATE TABLE IF NOT EXISTS clearance_sync_streams (
  id             text        PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
  origin         text        NOT NULL CHECK (char_length(origin) BETWEEN 1 AND 256),
  vkeys          jsonb       NOT NULL,
  principals     jsonb       NOT NULL,
  binding        text        NOT NULL CHECK (binding IN ('checkpoint', 'none')),
  anchor_count   bigint      NOT NULL CHECK (anchor_count >= 0),
  anchor_hash    text        NOT NULL CHECK (anchor_hash ~ '^[0-9a-f]{64}$'),
  anchor_frontier jsonb      NOT NULL,
  head_count     bigint      NOT NULL CHECK (head_count >= anchor_count),
  head_hash      text        NOT NULL CHECK (head_hash ~ '^[0-9a-f]{64}$'),
  frontier       jsonb       NOT NULL,
  attested_count bigint      NOT NULL DEFAULT 0 CHECK (attested_count >= 0 AND attested_count <= head_count),
  diverged       boolean     NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS clearance_sync_records (
  stream      text        NOT NULL REFERENCES clearance_sync_streams (id),
  seq         bigint      NOT NULL CHECK (seq >= 0),
  hash        text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
  tool        text        NOT NULL,
  record      bytea       NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (stream, seq)
);
CREATE TABLE IF NOT EXISTS clearance_sync_checkpoints (
  stream      text        NOT NULL REFERENCES clearance_sync_streams (id),
  size        bigint      NOT NULL CHECK (size >= 0),
  root        text        NOT NULL CHECK (root ~ '^[0-9a-f]{64}$'),
  note        text        NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (stream, size)
);
CREATE TABLE IF NOT EXISTS clearance_sync_attestations (
  stream      text        NOT NULL REFERENCES clearance_sync_streams (id),
  n           bigint      NOT NULL CHECK (n >= 1),
  note        text        NOT NULL,
  proof       jsonb       NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (stream, n)
);
`

// syncReadersDDL is migration 7: who may read a mirrored stream and never write it. Nullable, so NULL is no readers and a
// core of the release before, which names its columns, runs on the new schema.
const syncReadersDDL = `
ALTER TABLE clearance_sync_streams ADD COLUMN IF NOT EXISTS readers jsonb;
`

var (
	_ store.SyncReader = (*Reader)(nil)
	_ store.SyncReader = (*tx)(nil)
	_ store.SyncWriter = (*tx)(nil)

	_ store.SyncPrincipals = (*Reader)(nil)
)

// syncStreamCols takes readers out of the row as JSON, not by its column name: clearance-api and `clearance verify
// --stream` open the database read-only and may be newer than its schema, where a table without the column reads as no
// readers.
const syncStreamCols = `SELECT id, origin, vkeys, principals, binding, anchor_count, anchor_hash, anchor_frontier, head_count, head_hash,
  frontier, attested_count, diverged, created_at, to_jsonb(s) -> 'readers' FROM clearance_sync_streams s WHERE id = $1`

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// readersValue is the readers column's value: no readers is NULL.
func readersValue(readers []string) any {
	if len(readers) == 0 {
		return nil
	}
	return readers
}

func syncStream(ctx context.Context, q querier, opt Options, id string, forUpdate bool) (store.SyncStream, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	sql := syncStreamCols
	if forUpdate {
		sql += " FOR UPDATE"
	}
	var s store.SyncStream
	err := q.QueryRow(ctx, sql, id).Scan(&s.ID, &s.Origin, &s.VKeys, &s.Principals, &s.Binding, &s.AnchorCount, &s.AnchorHash,
		&s.AnchorFrontier, &s.HeadCount, &s.HeadHash, &s.Frontier, &s.AttestedCount, &s.Diverged, &s.CreatedAt, &s.Readers)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.SyncStream{}, store.ErrNotFound
	}
	if err != nil {
		return store.SyncStream{}, fmt.Errorf("pg: sync stream: %w", err)
	}
	s.CreatedAt = s.CreatedAt.UTC()
	return s, nil
}

func syncHashes(ctx context.Context, q querier, opt Options, id string, from, to int64) ([]string, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT hash FROM clearance_sync_records WHERE stream = $1 AND seq >= $2 AND seq < $3 ORDER BY seq`, id, from, to)
	if err != nil {
		return nil, fmt.Errorf("pg: sync hashes: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, fmt.Errorf("pg: sync hashes: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func syncRecords(ctx context.Context, q querier, opt Options, id string, from int64, limit int) ([]store.SyncRecord, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT seq, hash, tool, record, received_at FROM clearance_sync_records WHERE stream = $1 AND seq >= $2 ORDER BY seq LIMIT $3`,
		id, from, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: sync records: %w", err)
	}
	defer rows.Close()
	var out []store.SyncRecord
	for rows.Next() {
		var r store.SyncRecord
		if err := rows.Scan(&r.Seq, &r.Hash, &r.Tool, &r.Raw, &r.ReceivedAt); err != nil {
			return nil, fmt.Errorf("pg: sync records: %w", err)
		}
		r.ReceivedAt = r.ReceivedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func syncCheckpoints(ctx context.Context, q querier, opt Options, id string, after int64, limit int) ([]store.SyncCheckpoint, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT stream, size, root, note, received_at FROM clearance_sync_checkpoints WHERE stream = $1 AND size > $2 ORDER BY size LIMIT $3`, id, after, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: sync checkpoints: %w", err)
	}
	defer rows.Close()
	var out []store.SyncCheckpoint
	for rows.Next() {
		var c store.SyncCheckpoint
		if err := rows.Scan(&c.Stream, &c.Size, &c.Root, &c.Note, &c.ReceivedAt); err != nil {
			return nil, fmt.Errorf("pg: sync checkpoints: %w", err)
		}
		c.ReceivedAt = c.ReceivedAt.UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

func latestSyncCheckpoint(ctx context.Context, q querier, opt Options, id string) (store.SyncCheckpoint, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var c store.SyncCheckpoint
	err := q.QueryRow(ctx, `SELECT stream, size, root, note, received_at FROM clearance_sync_checkpoints WHERE stream = $1 ORDER BY size DESC LIMIT 1`, id).
		Scan(&c.Stream, &c.Size, &c.Root, &c.Note, &c.ReceivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.SyncCheckpoint{}, store.ErrNotFound
	}
	if err != nil {
		return store.SyncCheckpoint{}, fmt.Errorf("pg: sync checkpoint: %w", err)
	}
	c.ReceivedAt = c.ReceivedAt.UTC()
	return c, nil
}

// syncNoteCounts counts by the (stream, size) and (stream, n) primary keys: an index-only aggregate, no heap row is read.
func syncNoteCounts(ctx context.Context, q querier, opt Options, id string) (int64, int64, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var c, a int64
	err := q.QueryRow(ctx, `SELECT (SELECT count(*) FROM clearance_sync_checkpoints WHERE stream = $1),
  (SELECT count(*) FROM clearance_sync_attestations WHERE stream = $1)`, id).Scan(&c, &a)
	if err != nil {
		return 0, 0, fmt.Errorf("pg: sync note counts: %w", err)
	}
	return c, a, nil
}

const (
	syncNotesCheckpointsSQL  = `SELECT size, note FROM clearance_sync_checkpoints WHERE stream = $1 AND size >= $2 AND size <= $3 ORDER BY size DESC LIMIT $4`
	syncNotesAttestationsSQL = `SELECT n, note FROM clearance_sync_attestations WHERE stream = $1 AND n >= $2 AND n <= $3 ORDER BY n DESC LIMIT $4`
)

// syncNotes is a backward range scan of the primary key (stream, size) or (stream, n) with a LIMIT.
func syncNotes(ctx context.Context, q querier, opt Options, id, kind string, lo, hi int64, limit int) ([]store.SyncNote, error) {
	var sql string
	switch kind {
	case store.SyncNoteCheckpoint:
		sql = syncNotesCheckpointsSQL
	case store.SyncNoteAttestation:
		sql = syncNotesAttestationsSQL
	default:
		return nil, fmt.Errorf("pg: sync notes: unknown kind %q", kind)
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, sql, id, lo, hi, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: sync notes: %w", err)
	}
	defer rows.Close()
	var out []store.SyncNote
	for rows.Next() {
		var n store.SyncNote
		if err := rows.Scan(&n.Size, &n.Note); err != nil {
			return nil, fmt.Errorf("pg: sync notes: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func syncAttestations(ctx context.Context, q querier, opt Options, id string, after int64, limit int) ([]store.SyncAttestation, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	rows, err := q.Query(ctx, `SELECT stream, n, note, proof, received_at FROM clearance_sync_attestations WHERE stream = $1 AND n > $2 ORDER BY n LIMIT $3`, id, after, limit)
	if err != nil {
		return nil, fmt.Errorf("pg: sync attestations: %w", err)
	}
	defer rows.Close()
	var out []store.SyncAttestation
	for rows.Next() {
		var a store.SyncAttestation
		if err := rows.Scan(&a.Stream, &a.N, &a.Note, &a.Proof, &a.ReceivedAt); err != nil {
			return nil, fmt.Errorf("pg: sync attestations: %w", err)
		}
		a.ReceivedAt = a.ReceivedAt.UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// SyncPrincipals is store.SyncPrincipals.
func (r *Reader) SyncPrincipals(ctx context.Context) ([]string, error) {
	ctx, cancel := deadline(ctx, r.opt)
	defer cancel()
	rows, err := r.pool.Query(ctx, `SELECT principals FROM clearance_sync_streams`)
	if err != nil {
		return nil, fmt.Errorf("pg: sync principals: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p []string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("pg: sync principals: %w", err)
		}
		out = append(out, p...)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pg: sync principals: %w", err)
	}
	return out, nil
}

func (r *Reader) SyncStream(ctx context.Context, id string) (store.SyncStream, error) {
	return syncStream(ctx, r.pool, r.opt, id, false)
}
func (r *Reader) SyncHashes(ctx context.Context, id string, from, to int64) ([]string, error) {
	return syncHashes(ctx, r.pool, r.opt, id, from, to)
}
func (r *Reader) SyncRecords(ctx context.Context, id string, from int64, limit int) ([]store.SyncRecord, error) {
	return syncRecords(ctx, r.pool, r.opt, id, from, limit)
}
func (r *Reader) SyncCheckpoints(ctx context.Context, id string, after int64, limit int) ([]store.SyncCheckpoint, error) {
	return syncCheckpoints(ctx, r.pool, r.opt, id, after, limit)
}
func (r *Reader) LatestSyncCheckpoint(ctx context.Context, id string) (store.SyncCheckpoint, error) {
	return latestSyncCheckpoint(ctx, r.pool, r.opt, id)
}
func (r *Reader) SyncNoteCounts(ctx context.Context, id string) (int64, int64, error) {
	return syncNoteCounts(ctx, r.pool, r.opt, id)
}
func (r *Reader) SyncNotes(ctx context.Context, id, kind string, lo, hi int64, limit int) ([]store.SyncNote, error) {
	return syncNotes(ctx, r.pool, r.opt, id, kind, lo, hi, limit)
}
func (r *Reader) SyncAttestations(ctx context.Context, id string, after int64, limit int) ([]store.SyncAttestation, error) {
	return syncAttestations(ctx, r.pool, r.opt, id, after, limit)
}

func (t *tx) SyncStream(ctx context.Context, id string) (store.SyncStream, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return store.SyncStream{}, err
	}
	defer done()
	// Read in a transaction, the row is locked: a registration change waits for the batch being verified against it.
	return syncStream(ctx, q, t.s.opt, id, true)
}

func (t *tx) SyncHashes(ctx context.Context, id string, from, to int64) ([]string, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return syncHashes(ctx, q, t.s.opt, id, from, to)
}

func (t *tx) SyncRecords(ctx context.Context, id string, from int64, limit int) ([]store.SyncRecord, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return syncRecords(ctx, q, t.s.opt, id, from, limit)
}

func (t *tx) SyncCheckpoints(ctx context.Context, id string, after int64, limit int) ([]store.SyncCheckpoint, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return syncCheckpoints(ctx, q, t.s.opt, id, after, limit)
}

func (t *tx) LatestSyncCheckpoint(ctx context.Context, id string) (store.SyncCheckpoint, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return store.SyncCheckpoint{}, err
	}
	defer done()
	return latestSyncCheckpoint(ctx, q, t.s.opt, id)
}

func (t *tx) SyncNoteCounts(ctx context.Context, id string) (int64, int64, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return 0, 0, err
	}
	defer done()
	return syncNoteCounts(ctx, q, t.s.opt, id)
}

func (t *tx) SyncNotes(ctx context.Context, id, kind string, lo, hi int64, limit int) ([]store.SyncNote, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return syncNotes(ctx, q, t.s.opt, id, kind, lo, hi, limit)
}

func (t *tx) SyncAttestations(ctx context.Context, id string, after int64, limit int) ([]store.SyncAttestation, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return syncAttestations(ctx, q, t.s.opt, id, after, limit)
}

func (t *tx) RegisterSyncStream(ctx context.Context, s store.SyncStream) error {
	ctx = t.ctx
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	_, err := t.tx.Exec(ctx, `INSERT INTO clearance_sync_streams (id, origin, vkeys, principals, binding, anchor_count, anchor_hash,
  anchor_frontier, head_count, head_hash, frontier, readers) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $6, $7, $8, $9)`,
		s.ID, s.Origin, nonNil(s.VKeys), nonNil(s.Principals), s.Binding, s.AnchorCount, s.AnchorHash, nonNil(s.AnchorFrontier),
		readersValue(s.Readers))
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return store.ErrSyncStreamExists
	}
	if err != nil {
		return fmt.Errorf("pg: register sync stream: %w", err)
	}
	return nil
}

func (t *tx) ReplaceSyncRegistration(ctx context.Context, id string, vkeys, principals, readers []string) error {
	ctx = t.ctx
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	tag, err := t.tx.Exec(ctx, `UPDATE clearance_sync_streams SET vkeys = $2, principals = $3, readers = $4 WHERE id = $1`,
		id, nonNil(vkeys), nonNil(principals), readersValue(readers))
	if err != nil {
		return fmt.Errorf("pg: replace sync registration: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

// AppendSyncBatch locks the stream's row, applies the shared rule, inserts the rows and moves the head with a conditional
// update that names the head the batch was verified against: two writers cannot race, and a head never moves back.
func (t *tx) AppendSyncBatch(ctx context.Context, b store.SyncBatch) error {
	ctx = t.ctx
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	cur, err := syncStream(ctx, t.tx, t.s.opt, b.Stream, true)
	if err != nil {
		return err
	}
	if err := store.CheckSyncBatch(cur, b); err != nil {
		return err
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	if n := len(b.Records); n > 0 {
		seqs, hashes, tools, raws := make([]int64, n), make([]string, n), make([]string, n), make([][]byte, n)
		for i, r := range b.Records {
			seqs[i], hashes[i], tools[i], raws[i] = r.Seq, r.Hash, r.Tool, r.Raw
		}
		if _, err := t.tx.Exec(ctx, `INSERT INTO clearance_sync_records (stream, seq, hash, tool, record)
SELECT $1, s, h, t, r FROM unnest($2::bigint[], $3::text[], $4::text[], $5::bytea[]) AS x(s, h, t, r)`, b.Stream, seqs, hashes, tools, raws); err != nil {
			return fmt.Errorf("pg: sync records: %w", err)
		}
		if err := t.indexSyncBatch(ctx, cur, b.Records); err != nil {
			return err
		}
	}
	if a := b.Attestation; a != nil {
		if _, err := t.tx.Exec(ctx, `INSERT INTO clearance_sync_attestations (stream, n, note, proof) VALUES ($1, $2, $3, $4) ON CONFLICT (stream, n) DO NOTHING`,
			b.Stream, a.N, a.Note, nonNil(a.Proof)); err != nil {
			return fmt.Errorf("pg: sync attestation: %w", err)
		}
	}
	if c := b.Checkpoint; c != nil {
		if _, err := t.tx.Exec(ctx, `INSERT INTO clearance_sync_checkpoints (stream, size, root, note) VALUES ($1, $2, $3, $4) ON CONFLICT (stream, size) DO NOTHING`,
			b.Stream, c.Size, c.Root, c.Note); err != nil {
			return fmt.Errorf("pg: sync checkpoint: %w", err)
		}
	}
	tag, err := t.tx.Exec(ctx, `UPDATE clearance_sync_streams SET head_count = $3, head_hash = $4, frontier = $5, attested_count = $6
WHERE id = $1 AND head_count = $2 AND head_hash = $7 AND diverged = false AND attested_count <= $6 AND $6 <= $3`,
		b.Stream, b.WasCount, b.HeadCount, b.HeadHash, nonNil(b.Frontier), b.AttestedCount, b.WasHash)
	if err != nil {
		return fmt.Errorf("pg: sync head: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return store.ErrSyncStale
	}
	return nil
}

func (t *tx) AddSyncCheckpoint(ctx context.Context, c store.SyncCheckpoint, attested int64) (bool, error) {
	ctx = t.ctx
	if err := t.lock(); err != nil {
		return false, err
	}
	defer t.mu.Unlock()
	cur, err := syncStream(ctx, t.tx, t.s.opt, c.Stream, true)
	if err != nil {
		return false, err
	}
	if cur.Diverged {
		return false, store.ErrSyncDiverged
	}
	if attested > cur.HeadCount {
		return false, store.ErrSyncBackward
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	tag, err := t.tx.Exec(ctx, `INSERT INTO clearance_sync_checkpoints (stream, size, root, note) VALUES ($1, $2, $3, $4) ON CONFLICT (stream, size) DO NOTHING`,
		c.Stream, c.Size, c.Root, c.Note)
	if err != nil {
		return false, fmt.Errorf("pg: sync checkpoint: %w", err)
	}
	if _, err := t.tx.Exec(ctx, `UPDATE clearance_sync_streams SET attested_count = GREATEST(attested_count, $2) WHERE id = $1`, c.Stream, attested); err != nil {
		return false, fmt.Errorf("pg: sync attested count: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func (t *tx) MarkSyncDiverged(ctx context.Context, id string) error {
	ctx = t.ctx
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	tag, err := t.tx.Exec(ctx, `UPDATE clearance_sync_streams SET diverged = true WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("pg: sync diverged: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}
