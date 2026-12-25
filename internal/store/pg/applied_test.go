package pg

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// SDK-11: a window with more applied changes than the limit costs the limit, not the window: the read is a range scan of
// clearance_changes_applied, in its order, that stops at the LIMIT, and gives exactly limit rows.
func TestAppliedChangesReadStopsAtTheLimit(t *testing.T) {
	const limit = 513 // rows513
	dsn := newDB(t)
	s := open(t, dsn)
	defer s.Close()
	if err := s.BuildIndexes(bg); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	for _, q := range []string{
		// 5,000 applied changes in the window, two a second, on one target; the outcomes' seqs run against the ids.
		`INSERT INTO clearance_changes (id, app, env, state, repo, pr, head, expires_at, record)
		   SELECT 'ch-' || lpad(g::text, 5, '0'), 'app', 'prod', 'cleared', 'o/r', g, 'h' || g, now(),
		     jsonb_build_object('id', 'ch-' || lpad(g::text, 5, '0'), 'cluster', 'k1', 'created_at', '2026-02-01T09:00:00Z', 'outcome',
		       jsonb_build_object('seq', 10000 - g, 'applied', true, 'at', to_char(timestamp '2026-02-01 10:00:00' + (g / 2) * interval '1 second', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')))
		   FROM generate_series(1, 5000) g`,
		`ANALYZE clearance_changes`,
	} {
		if _, err := conn.Exec(bg, q); err != nil {
			t.Fatal(err)
		}
	}
	since, until := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC), time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	got, err := s.ChangesApplied(bg, "k1", "prod", since, until, limit)
	if err != nil || len(got) != limit {
		t.Fatalf("%d rows, want %d: %v", len(got), limit, err)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].ID <= got[i].ID {
			t.Fatalf("not in outcome order: %s before %s", got[i-1].ID, got[i].ID)
		}
	}
	if all, err := s.ChangesApplied(bg, "k1", "prod", since, until, 0); err != nil || len(all) != 5000 {
		t.Fatalf("no limit: %d rows, want 5000: %v", len(all), err)
	}
	p := explain(t, conn, changeCols+" WHERE "+appliedWhere+" ORDER BY "+appliedOrder, "prod", "k1", "2026-02-01T10:00:00Z", "2026-02-01T12:00:00Z", limit)
	if !strings.Contains(p, "Index Scan using clearance_changes_applied") || strings.Contains(p, "Sort") || strings.Contains(p, "Seq Scan") ||
		strings.Count(p, "\n") == 0 || len(rows513.FindAllString(p, -1)) != 2 {
		t.Fatalf("the read does not stop at the limit:\n%s", p)
	}
}
