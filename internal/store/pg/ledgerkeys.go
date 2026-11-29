package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
)

// ledgerKeysDDL is migration 2: the ledger's public keys (C-19). The partial unique index is the backstop of the
// one-open-key-per-origin and one-key-per-generation rules, which AddLedgerKey checks first (store.CheckAddLedgerKey) in the writer's
// transaction. A row is immutable except not_after: the store has no statement that changes another column, and
// RotateLedgerKey sets not_after only where it is null, and no other statement changes a row.
const ledgerKeysDDL = `
CREATE TABLE IF NOT EXISTS clearance_ledger_keys (
  key_id     text        PRIMARY KEY CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  origin     text        NOT NULL CHECK (char_length(origin) BETWEEN 1 AND 128),
  generation integer     NOT NULL CHECK (generation >= 1),
  public_key bytea       NOT NULL CHECK (octet_length(public_key) = 32),
  not_before timestamptz NOT NULL,
  not_after  timestamptz NULL CHECK (not_after IS NULL OR not_after >= not_before),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS clearance_ledger_keys_open ON clearance_ledger_keys (origin) WHERE not_after IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS clearance_ledger_keys_generation ON clearance_ledger_keys (generation);
`

var (
	_ store.LedgerKeyReader = (*Reader)(nil)
	_ store.LedgerKeyReader = (*tx)(nil)
	_ store.LedgerKeyWriter = (*tx)(nil)
)

const ledgerKeyCols = `SELECT key_id, origin, generation, public_key, not_before, not_after, created_at FROM clearance_ledger_keys`

func ledgerKeys(ctx context.Context, q querier, opt Options, forUpdate bool) ([]store.LedgerKey, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	sql := ledgerKeyCols + ` ORDER BY not_before, key_id COLLATE "C"`
	if forUpdate {
		sql += " FOR UPDATE"
	}
	rows, err := q.Query(ctx, sql)
	if err != nil {
		return nil, fmt.Errorf("pg: ledger keys: %w", err)
	}
	defer rows.Close()
	out := []store.LedgerKey{}
	for rows.Next() {
		var k store.LedgerKey
		if err := rows.Scan(&k.KeyID, &k.Origin, &k.Generation, &k.PublicKey, &k.NotBefore, &k.NotAfter, &k.CreatedAt); err != nil {
			return nil, fmt.Errorf("pg: ledger keys: %w", err)
		}
		k.NotBefore, k.CreatedAt = k.NotBefore.UTC(), k.CreatedAt.UTC()
		if k.NotAfter != nil {
			at := k.NotAfter.UTC()
			k.NotAfter = &at
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pg: ledger keys: %w", err)
	}
	return out, nil
}

// LedgerKeys are every key the log ever signed with, oldest first.
func (r *Reader) LedgerKeys(ctx context.Context) ([]store.LedgerKey, error) {
	return ledgerKeys(ctx, r.pool, r.opt, false)
}

func (t *tx) LedgerKeys(ctx context.Context) ([]store.LedgerKey, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return nil, err
	}
	defer done()
	return ledgerKeys(ctx, q, t.s.opt, false)
}

// AddLedgerKey records k as an open key. It reads (and row-locks) the keys first and applies the shared rule, so the
// refusal names the rule; the unique indexes catch whatever a second writer could slip past it.
func (t *tx) AddLedgerKey(ctx context.Context, k store.LedgerKey) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	existing, err := ledgerKeys(ctx, t.tx, t.s.opt, true)
	if err != nil {
		return err
	}
	if err := store.CheckAddLedgerKey(existing, k); err != nil {
		return err
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	if _, err := t.tx.Exec(ctx, `INSERT INTO clearance_ledger_keys (key_id, origin, generation, public_key, not_before) VALUES ($1, $2, $3, $4, $5)`,
		k.KeyID, k.Origin, k.Generation, k.PublicKey, k.NotBefore.UTC()); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			switch pe.ConstraintName {
			case "clearance_ledger_keys_open":
				return store.ErrLedgerKeyOpen
			case "clearance_ledger_keys_generation":
				return store.ErrLedgerGenerationTaken
			}
			return store.ErrLedgerKeyExists
		}
		return fmt.Errorf("pg: add ledger key: %w", err)
	}
	return nil
}

// RotateLedgerKey adds the pending key and sets the open key's not_after to its not_before, in the one transaction: the
// update first (it frees the open-key index), then the insert. The update names the one column and only where it is null.
func (t *tx) RotateLedgerKey(ctx context.Context, next store.LedgerKey, now time.Time) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	existing, err := ledgerKeys(ctx, t.tx, t.s.opt, true)
	if err != nil {
		return err
	}
	open, err := store.CheckRotateLedgerKey(existing, next, now)
	if err != nil {
		return err
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	tag, err := t.tx.Exec(ctx, `UPDATE clearance_ledger_keys SET not_after = $2 WHERE key_id = $1 AND not_after IS NULL`, open.KeyID, next.NotBefore.UTC())
	if err != nil {
		return fmt.Errorf("pg: closing the replaced ledger key: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return store.ErrLedgerRotationPending // another writer closed it first: the rotation it started stands
	}
	if _, err := t.tx.Exec(ctx, `INSERT INTO clearance_ledger_keys (key_id, origin, generation, public_key, not_before) VALUES ($1, $2, $3, $4, $5)`,
		next.KeyID, next.Origin, next.Generation, next.PublicKey, next.NotBefore.UTC()); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			switch pe.ConstraintName {
			case "clearance_ledger_keys_open":
				return store.ErrLedgerKeyOpen
			case "clearance_ledger_keys_generation":
				return store.ErrLedgerGenerationTaken
			}
			return store.ErrLedgerKeyExists
		}
		return fmt.Errorf("pg: add ledger key: %w", err)
	}
	return nil
}

// SupersedeLedgerKey is an emergency rotation over a pending one, in one transaction: the pending key is closed at its own
// not_before (this frees the open-key index), the key in use's not_after is shortened (the only statement that changes a
// not_after that is set, and it names the value it expects), and the emergency key is inserted open.
func (t *tx) SupersedeLedgerKey(ctx context.Context, next store.LedgerKey, now time.Time) error {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	existing, err := ledgerKeys(ctx, t.tx, t.s.opt, true)
	if err != nil {
		return err
	}
	pending, inUse, err := store.CheckSupersedeLedgerKey(existing, next, now)
	if err != nil {
		return err
	}
	ctx, cancel := deadline(ctx, t.s.opt)
	defer cancel()
	tag, err := t.tx.Exec(ctx, `UPDATE clearance_ledger_keys SET not_after = not_before WHERE key_id = $1 AND not_after IS NULL`, pending.KeyID)
	if err != nil {
		return fmt.Errorf("pg: closing the superseded ledger key: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return store.ErrLedgerRotationPending
	}
	tag, err = t.tx.Exec(ctx, `UPDATE clearance_ledger_keys SET not_after = $3 WHERE key_id = $1 AND not_after = $2`,
		inUse.KeyID, pending.NotBefore.UTC(), next.NotBefore.UTC())
	if err != nil {
		return fmt.Errorf("pg: shortening the ledger key in use: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return store.ErrLedgerRotationPending
	}
	if _, err := t.tx.Exec(ctx, `INSERT INTO clearance_ledger_keys (key_id, origin, generation, public_key, not_before) VALUES ($1, $2, $3, $4, $5)`,
		next.KeyID, next.Origin, next.Generation, next.PublicKey, next.NotBefore.UTC()); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			switch pe.ConstraintName {
			case "clearance_ledger_keys_open":
				return store.ErrLedgerKeyOpen
			case "clearance_ledger_keys_generation":
				return store.ErrLedgerGenerationTaken
			}
			return store.ErrLedgerKeyExists
		}
		return fmt.Errorf("pg: add ledger key: %w", err)
	}
	return nil
}
