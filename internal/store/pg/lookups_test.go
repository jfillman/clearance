package pg

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// plan is the EXPLAIN of sql (with args) on a fresh connection, seqscan off so a plan that CAN use the index does.
func plan(t *testing.T, dsn, sql string, args ...any) string {
	t.Helper()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	if _, err := conn.Exec(bg, "SET enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(bg, "EXPLAIN "+sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var l string
		_ = rows.Scan(&l)
		b.WriteString(l + "\n")
	}
	return b.String()
}

// FS-2: the two lookups the core makes instead of reading the chain at start are answered from the indexes migration 4 creates,
// and the migration (not the background index build) created them, so they exist before the core serves.
func TestOutcomeAndStatementLookupsUseTheirIndexes(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 3)
	s.Close()
	var n int
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	if err := conn.QueryRow(bg, "SELECT count(*) FROM pg_indexes WHERE indexname IN ('clearance_evidence_outcome_of', 'clearance_evidence_statement_issue')").Scan(&n); err != nil || n != 2 {
		t.Fatalf("the migration built %d of the 2 lookup indexes: %v", n, err)
	}
	if p := plan(t, dsn, hasOutcomeSQL, "5"); !strings.Contains(p, "clearance_evidence_outcome_of") {
		t.Fatalf("the outcome lookup does not use its index:\n%s", p)
	}
	if p := plan(t, dsn, hasCoreStatementSQL, "clearance"); !strings.Contains(p, "clearance_evidence_statement_issue") {
		t.Fatalf("the statement lookup does not use its index:\n%s", p)
	}
}
