package pg

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg/dbauth"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// The durable chain-suspect marker (CF-7). FS-5 holds the chain-suspect state in memory, so a restart would forget it, and
// after a restart the committed head a background pass compares with is whatever the open read: a tail rewritten so the hash
// links stay valid then verifies clean. The marker keeps the finding until an operator clears it
// (`clearance chain clear-suspect`), and the next open records the clear in the chain.

// chainSuspectDDL is migration 6: the chain-suspect markers (CF-7). The table is not part of the evidence chain and
// `clearance chain verify` never reads it. It is an expand migration: a core of the release before neither reads nor writes
// it (and so does not start in chain-suspect from it).
const chainSuspectDDL = `
CREATE TABLE IF NOT EXISTS clearance_chain_suspect (
  id             bigserial   PRIMARY KEY,
  seq            bigint      NOT NULL,
  reason         text        NOT NULL,
  found_at       timestamptz NOT NULL,
  cleared_at     timestamptz,
  cleared_by     text,
  cleared_reason text,
  recorded       boolean     NOT NULL DEFAULT false
);
`

// chainSuspectMigration is the name of the migration that creates clearance_chain_suspect: Open reads the table only when
// its migration list has it, so a list of the release before (the previous-release tests) opens as that release did.
const chainSuspectMigration = "chain-suspect"

// ActionChainSuspectCleared is the action of the audit.event the core appends for a cleared marker.
const ActionChainSuspectCleared = "chain.suspect.cleared"

// The bounds of a clear's text, so the audit.event that records it holds it whole: cleared_by is the record's actor id and
// cleared_reason one of its detail values.
const (
	MaxClearedBy     = 128
	MaxClearedReason = 512
)

// ErrNoReason is ClearChainSuspect's refusal of an empty reason.
var ErrNoReason = errors.New("pg: a clear needs a reason")

// SuspectMarker is one row of clearance_chain_suspect.
type SuspectMarker struct {
	ID            int64
	Seq           int64
	Reason        string
	FoundAt       time.Time
	ClearedAt     *time.Time
	ClearedBy     string
	ClearedReason string
	Recorded      bool
}

func hasMigration(list []Migration, name string) bool {
	for _, m := range list {
		if m.Name == name {
			return true
		}
	}
	return false
}

// writeMarker inserts the marker of a finding on the writer connection. It is called with s.mu held. A failure is logged at
// error level and changes nothing else: the in-memory state is the barrier, and it never depends on this insert.
func (s *Store) writeMarker(sp *store.Suspect) {
	fail := func(err error) {
		s.opt.Logger.Error("clearance store: the chain-suspect marker was not written: this core refuses writes until it stops, but a restart will not remember the finding",
			"seq", sp.Seq, "reason", sp.Reason, "error", err)
	}
	if s.closed {
		fail(errors.New("store closed"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.opt.WriteTimeout)
	defer cancel()
	if err := s.ensureWriter(ctx); err != nil {
		fail(err)
		return
	}
	var id int64
	if err := s.conn.QueryRow(ctx, `INSERT INTO clearance_chain_suspect (seq, reason, found_at) VALUES ($1, $2, now()) RETURNING id`,
		sp.Seq, sp.Reason).Scan(&id); err != nil {
		fail(err)
		return
	}
	s.opt.Logger.Info("clearance store: wrote the chain-suspect marker: a restart starts in chain-suspect until an operator runs clearance chain clear-suspect",
		"id", id, "seq", sp.Seq)
}

// openSuspect is Open's step after the chain verified: an uncleared marker (the lowest seq) puts the store in chain-suspect.
// It writes nothing: with none, Begin records each cleared marker not yet in the chain. A marker that cannot be read refuses
// the start.
func (s *Store) openSuspect(ctx context.Context, list []Migration) error {
	if !hasMigration(list, chainSuspectMigration) {
		return nil
	}
	cctx, cancel := deadline(ctx, s.opt)
	var sp store.Suspect
	err := s.conn.QueryRow(cctx, `SELECT seq, reason FROM clearance_chain_suspect WHERE cleared_at IS NULL ORDER BY seq, id LIMIT 1`).Scan(&sp.Seq, &sp.Reason)
	cancel()
	switch {
	case err == nil:
		s.suspect.Store(&sp)
		s.opt.Logger.Error("clearance store: a chain-suspect marker is not cleared: the core starts in chain-suspect, refuses every write and /readyz answers 503; investigate, then clear it with clearance chain clear-suspect and restart",
			"seq", sp.Seq, "reason", sp.Reason)
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("pg: read the chain-suspect markers: %w", err)
	}
	s.clears = true
	return nil
}

// recordClears appends one audit.event for each cleared marker not yet recorded, and sets its recorded flag in the same
// transaction. A clear that cannot be recorded is logged and tried again at the next open.
func (s *Store) recordClears(ctx context.Context) {
	cctx, cancel := deadline(ctx, s.opt)
	ms, err := readMarkers(cctx, s.conn, `WHERE cleared_at IS NOT NULL AND NOT recorded ORDER BY id`)
	cancel()
	if err != nil {
		s.opt.Logger.Error("clearance store: the cleared chain-suspect markers could not be read, so their clears are not yet in the chain; the next start tries again", "error", err)
		return
	}
	w := evidence.Core(s.opt.CoreVersion)
	w.Verified = clearVerified
	for _, m := range ms {
		ev, err := clearEvent(m, time.Now())
		if err == nil {
			err = s.atomic(ctx, func(t *tx) error {
				if _, err := t.Append(ctx, ev, w); err != nil {
					return err
				}
				tag, err := t.tx.Exec(t.ctx, `UPDATE clearance_chain_suspect SET recorded = true WHERE id = $1 AND NOT recorded AND cleared_at IS NOT NULL`, m.ID)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return fmt.Errorf("pg: chain-suspect marker %d changed while its clear was recorded", m.ID)
				}
				return nil
			})
		}
		if err != nil {
			s.opt.Logger.Error("clearance store: the clear of a chain-suspect marker was not recorded in the chain; the next start tries again",
				"id", m.ID, "seq", m.Seq, "error", err)
			continue
		}
		s.opt.Logger.Info("clearance store: recorded the clear of a chain-suspect marker in the chain", "id", m.ID, "seq", m.Seq, "cleared_by", m.ClearedBy)
	}
}

// clearVerified: the core establishes when it appended the record and what kind it is. The finding and the clear are read
// back from a table, and the clear's who and why are an operator's words: they are claimed.
var clearVerified = map[string]bool{"ts": true, "tool": true, "provider": true}

// clearEvent is the audit.event of one cleared marker: the operator is the actor, the bad record the target, and the
// finding and the clear are in detail.
func clearEvent(m SuspectMarker, now time.Time) (store.Event, error) {
	if m.ClearedAt == nil {
		return nil, errors.New("pg: the marker is not cleared")
	}
	by := clip(m.ClearedBy, MaxClearedBy)
	if by == "" {
		by = "unknown"
	}
	seq := strconv.FormatInt(m.Seq, 10)
	audit := map[string]any{
		"action":      ActionChainSuspectCleared,
		"actor":       map[string]any{"type": "operator", "id": by},
		"target":      map[string]any{"type": "evidence-record", "id": seq},
		"result":      "ok",
		"occurred_at": evidence.ISO(*m.ClearedAt),
		"detail": map[string]any{
			"marker_id":      strconv.FormatInt(m.ID, 10),
			"seq":            seq,
			"reason":         clip(m.Reason, MaxClearedReason),
			"found_at":       evidence.ISO(m.FoundAt),
			"cleared_by":     by,
			"cleared_at":     evidence.ISO(*m.ClearedAt),
			"cleared_reason": clip(m.ClearedReason, MaxClearedReason),
		},
	}
	// The record must be an audit.event as the entries route would take it: the same check, so the kind stays one shape.
	if f := syncverify.CheckEntry(0, syncverify.Entry{Key: "chain-suspect-" + strconv.FormatInt(m.ID, 10), Kind: evidence.KindAuditEvent,
		TS: evidence.ISO(now), Record: audit}, syncverify.Limits{}); f != nil {
		return nil, fmt.Errorf("pg: the clear of marker %d is not a valid audit.event: %s", m.ID, f.Message)
	}
	return store.Event{"ts": evidence.ISO(now), "tool": evidence.KindAuditEvent, "boundary": "deployment", evidence.AuditField: audit}, nil
}

// clip cuts s to at most n bytes on a rune boundary, and drops NUL and other control characters but tab and newline.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f {
			return -1
		}
		return r
	}, s)
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func readMarkers(ctx context.Context, q rowsQuerier, where string, args ...any) ([]SuspectMarker, error) {
	rows, err := q.Query(ctx, `SELECT id, seq, reason, found_at, cleared_at, coalesce(cleared_by, ''), coalesce(cleared_reason, ''), recorded
FROM clearance_chain_suspect `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SuspectMarker
	for rows.Next() {
		var m SuspectMarker
		if err := rows.Scan(&m.ID, &m.Seq, &m.Reason, &m.FoundAt, &m.ClearedAt, &m.ClearedBy, &m.ClearedReason, &m.Recorded); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CheckClear holds a clear's who and why to what the record of the clear can carry whole: a reason that is not empty or
// blank and at most MaxClearedReason bytes, a name of 1 to MaxClearedBy bytes, neither with a control character but tab and
// newline in the reason.
func CheckClear(by, reason string) error {
	switch {
	case strings.TrimSpace(reason) == "":
		return ErrNoReason
	case len(reason) > MaxClearedReason || clip(reason, MaxClearedReason) != reason:
		return fmt.Errorf("pg: the reason is at most %d bytes of UTF-8 text", MaxClearedReason)
	case strings.TrimSpace(by) == "" || len(by) > MaxClearedBy || strings.ContainsAny(by, "\t\n") || clip(by, MaxClearedBy) != by:
		return fmt.Errorf("pg: the name is 1 to %d bytes of UTF-8 text on one line", MaxClearedBy)
	}
	return nil
}

// ClearChainSuspect sets cleared_at, cleared_by and cleared_reason on every marker not yet cleared, in one transaction, and
// returns them as cleared. It takes no lock and does not need the core stopped: a running core keeps its in-memory state
// until it restarts, and that open records each clear in the chain.
func ClearChainSuspect(ctx context.Context, dsn string, opt Options, by, reason string) ([]SuspectMarker, error) {
	if err := CheckClear(by, reason); err != nil {
		return nil, err
	}
	opt = opt.withDefaults()
	cfg, hook, err := poolConfig(dsn, opt, false)
	if err != nil {
		return nil, err
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	conn, err := dbauth.Connect(ctx, cfg.ConnConfig, hook)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	defer conn.Close(context.Background())
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('clearance_chain_suspect') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	if !exists {
		return nil, errors.New("pg: the database has no clearance_chain_suspect table: no core of this release has started on it, so there is no marker to clear")
	}
	var out []SuspectMarker
	err = pgx.BeginFunc(ctx, conn, func(t pgx.Tx) error {
		var err error
		out, err = readMarkers(ctx, t, `WHERE cleared_at IS NULL ORDER BY id FOR UPDATE`)
		if err != nil || len(out) == 0 {
			return err
		}
		ids := make([]int64, len(out))
		for i, m := range out {
			ids[i] = m.ID
		}
		var at time.Time
		if err := t.QueryRow(ctx, `SELECT now()`).Scan(&at); err != nil {
			return err
		}
		if _, err := t.Exec(ctx, `UPDATE clearance_chain_suspect SET cleared_at = $1, cleared_by = $2, cleared_reason = $3 WHERE id = ANY($4)`,
			at, by, reason, ids); err != nil {
			return err
		}
		for i := range out {
			out[i].ClearedAt, out[i].ClearedBy, out[i].ClearedReason = &at, by, reason
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("pg: clear the chain-suspect markers: %w", err)
	}
	return out, nil
}

// RecordChainSuspect writes a chain-suspect marker for a finding made outside the core (`clearance restore verify`: a
// restored chain that does not continue from the head a witness cosigned), so the next core start is in chain-suspect until
// an operator clears it with `clearance chain clear-suspect`. An uncleared marker of the same seq and reason is kept and
// returned with created false, so a second run adds no marker. The table must exist (a core of this release has started on
// the database); without it the finding cannot be recorded and that is an error.
func RecordChainSuspect(ctx context.Context, dsn string, opt Options, seq int64, reason string) (m SuspectMarker, created bool, err error) {
	if strings.TrimSpace(reason) == "" {
		return m, false, ErrNoReason
	}
	opt = opt.withDefaults()
	cfg, hook, err := poolConfig(dsn, opt, false)
	if err != nil {
		return m, false, err
	}
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	conn, err := dbauth.Connect(ctx, cfg.ConnConfig, hook)
	if err != nil {
		return m, false, fmt.Errorf("pg: %w", err)
	}
	defer conn.Close(context.Background())
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('clearance_chain_suspect') IS NOT NULL`).Scan(&exists); err != nil {
		return m, false, fmt.Errorf("pg: %w", err)
	}
	if !exists {
		return m, false, errors.New("pg: the database has no clearance_chain_suspect table: no core of this release has started on it, so the finding cannot be recorded as a marker")
	}
	err = pgx.BeginFunc(ctx, conn, func(t pgx.Tx) error {
		// One writer of a given finding at a time: the lock is held to the end of the transaction.
		if _, err := t.Exec(ctx, `LOCK TABLE clearance_chain_suspect IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		have, err := readMarkers(ctx, t, `WHERE cleared_at IS NULL AND seq = $1 AND reason = $2 ORDER BY id LIMIT 1`, seq, reason)
		if err != nil {
			return err
		}
		if len(have) == 1 {
			m = have[0]
			return nil
		}
		m = SuspectMarker{Seq: seq, Reason: reason}
		created = true
		return t.QueryRow(ctx, `INSERT INTO clearance_chain_suspect (seq, reason, found_at) VALUES ($1, $2, now()) RETURNING id, found_at`,
			seq, reason).Scan(&m.ID, &m.FoundAt)
	})
	if err != nil {
		return SuspectMarker{}, false, fmt.Errorf("pg: record the chain-suspect marker: %w", err)
	}
	return m, created, nil
}
