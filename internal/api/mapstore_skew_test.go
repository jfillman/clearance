package api

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/decide"
)

// A runtime decision's ts is its caller's context.now, which may be ahead of the core's clock: one written at 11:57 with
// the ts 12:01 is in the window from 12:00, whether or not a record was written after it.
func TestGateActivityCountsADecisionWrittenBeforeTheWindow(t *testing.T) {
	dsn := newDB(t)
	insertRaw(t, dsn, nil) // the schema
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	from := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	seq := 0
	add := func(ts, written time.Time) {
		t.Helper()
		if _, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
			VALUES ($1::bigint, md5($1::text) || md5($1::text), md5(($1::bigint - 1)::text) || md5(($1::bigint - 1)::text),
			  jsonb_build_object('seq', $1::bigint, 'tool', 'github.pr.open', 'boundary', 'runtime', 'decision', 'allow',
			    'policy', '{"ref": "x"}'::jsonb, 'ts', $2::text), $3)`,
			seq, ts.Format(time.RFC3339), written); err != nil {
			t.Fatal(err)
		}
		seq++
	}
	rd := openReader(t, dsn)
	count := func() (n int64) {
		t.Helper()
		rows, _, err := rd.GateActivity(bg, &Viewer{Role: RoleAuditor}, from.Format(time.RFC3339), from.Add(time.Hour).Format(time.RFC3339))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			n += r.Count
		}
		return n
	}
	add(from.Add(-48*time.Hour), from.Add(-48*time.Hour))
	// Written as far ahead as any setting lets it be.
	add(from.Add(time.Second), from.Add(time.Second-decide.MaxClockSkewLimit))
	if n := count(); n != 1 {
		t.Errorf("a decision written the clock-skew limit ahead, the chain's last: %d counted, want 1", n)
	}
	add(from.Add(time.Minute), from.Add(-3*time.Minute))
	if n := count(); n != 2 {
		t.Errorf("the decision written at 11:57 with the ts 12:01, the chain's last: %d counted, want 2", n)
	}
	add(from.Add(5*time.Second), from.Add(5*time.Second))
	if n := count(); n != 3 {
		t.Errorf("with a decision written in the window after it: %d counted, want 3", n)
	}
}
