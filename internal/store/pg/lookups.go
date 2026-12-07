package pg

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jfillman/clearance/internal/evidence"
)

// lookupIndexesDDL is migration 4: the two partial indexes behind store.Reader.HasOutcome and HasCoreStatement, so the core
// answers "does this decision have an outcome" and "has the core issued a statement" from the database and reads no chain at
// start. They are in the migration list, not MapIndexes, so they exist before the core serves. Each holds only the rows its
// lookup wants; the queries below repeat each predicate word for word, as the planner needs.
const lookupIndexesDDL = `
CREATE INDEX IF NOT EXISTS clearance_evidence_outcome_of ON clearance_evidence ((record->'outcome_of'->>'seq'))
  WHERE record ? 'outcome_of';
CREATE INDEX IF NOT EXISTS clearance_evidence_statement_issue ON clearance_evidence (seq)
  WHERE record->>'tool' = 'statement.issue';
`

// hasOutcomeSQL uses clearance_evidence_outcome_of.
const hasOutcomeSQL = `SELECT EXISTS (SELECT 1 FROM clearance_evidence WHERE record ? 'outcome_of' AND (record->'outcome_of'->>'seq') = $1)`

// hasCoreStatementSQL uses clearance_evidence_statement_issue; the rest is store.Reader.HasCoreStatement's test, on the
// few rows the index holds.
const hasCoreStatementSQL = `SELECT EXISTS (SELECT 1 FROM clearance_evidence WHERE record->>'tool' = 'statement.issue' ` +
	`AND (record->'provider'->>'name') = $1 AND record->>'boundary' = 'deployment' ` +
	`AND (record->'verified') ? 'tool' AND (record->'verified') ? 'statement')`

func hasOutcome(ctx context.Context, q querier, opt Options, seq int64) (bool, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var found bool
	if err := q.QueryRow(ctx, hasOutcomeSQL, strconv.FormatInt(seq, 10)).Scan(&found); err != nil {
		return false, fmt.Errorf("pg: outcome lookup: %w", err)
	}
	return found, nil
}

func hasCoreStatement(ctx context.Context, q querier, opt Options) (bool, error) {
	ctx, cancel := deadline(ctx, opt)
	defer cancel()
	var found bool
	if err := q.QueryRow(ctx, hasCoreStatementSQL, evidence.CoreProviderName).Scan(&found); err != nil {
		return false, fmt.Errorf("pg: statement lookup: %w", err)
	}
	return found, nil
}

func (r *Reader) HasOutcome(ctx context.Context, seq int64) (bool, error) {
	return hasOutcome(ctx, r.pool, r.opt, seq)
}

func (r *Reader) HasCoreStatement(ctx context.Context) (bool, error) {
	return hasCoreStatement(ctx, r.pool, r.opt)
}

func (t *tx) HasOutcome(ctx context.Context, seq int64) (bool, error) {
	ctx = t.ctx // detached and bounded: see Store.Atomic
	q, done, err := t.q()
	if err != nil {
		return false, err
	}
	defer done()
	return hasOutcome(ctx, q, t.s.opt, seq)
}

func (t *tx) HasCoreStatement(ctx context.Context) (bool, error) {
	ctx = t.ctx
	q, done, err := t.q()
	if err != nil {
		return false, err
	}
	defer done()
	return hasCoreStatement(ctx, q, t.s.opt)
}
