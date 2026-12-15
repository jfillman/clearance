package api

// A read of one session's or one task's evidence reads that session's records, not the chain behind them, also for a
// person who is not an auditor (the `opened` list of who opened each task). On a chain of 2.2 million records, 2 400 of
// them in a session, both scanned the whole chain and passed the statement timeout: the read answered 503.

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store/pg"
)

func TestEvidenceOfOneSessionDoesNotReadTheChain(t *testing.T) {
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BuildIndexes(bg); err != nil {
		t.Fatal(err)
	}
	st.Close()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	// 20 000 records: every 1000th from 500 on opens a session (its own task; user:ann the even ones, user:bob the odd ones),
	// the five after it are that session's calls, the rest are a collector's health records.
	if _, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
	  SELECT i, md5(i::text) || md5(i::text), md5((i-1)::text) || md5((i-1)::text),
	    CASE WHEN i % 1000 BETWEEN 500 AND 505 THEN jsonb_build_object('session', 's-' || i/1000, 'task_id', 't-' || i/1000, 'agent', 'helper',
	        'tool', CASE WHEN i % 1000 = 500 THEN 'session.open' ELSE 'catalog.read' END,
	        'principal', CASE WHEN (i/1000) % 2 = 0 THEN 'user:ann' ELSE 'user:bob' END)
	    ELSE jsonb_build_object('tool', 'observation.health', 'scope', 'scope-a', 'principal', 'svc:collector') END
	      || jsonb_build_object('seq', i, 'ts', to_char(timestamp '2026-11-01 00:00:00' + i * interval '1 minute', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
	      'detail', (SELECT string_agg(md5(i::text || k::text), '') FROM generate_series(1, 90) k)),
	    timestamp '2026-11-01 00:00:00' + i * interval '1 minute'
	  FROM generate_series(0, 19999) i`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(bg, "ANALYZE clearance_evidence"); err != nil {
		t.Fatal(err)
	}
	read := func() (n int64) {
		if err := conn.QueryRow(bg, "SELECT seq_tup_read + COALESCE(idx_tup_fetch, 0) FROM pg_stat_user_tables WHERE relname = 'clearance_evidence'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	auditor, ann := &Viewer{Role: RoleAuditor}, &Viewer{Person: "user:ann"}
	for _, c := range []struct {
		name string
		f    EvidenceFilter
		v    *Viewer
		want int
	}{
		{"auditor, session", EvidenceFilter{Session: "s-4", Outcomes: OutcomesInclude}, auditor, 6},
		{"auditor, task", EvidenceFilter{Task: "t-4", Outcomes: OutcomesInclude}, auditor, 6},
		{"person, own session", EvidenceFilter{Session: "s-4", Outcomes: OutcomesInclude}, ann, 6},
		{"person, own task", EvidenceFilter{Task: "t-4", Outcomes: OutcomesInclude}, ann, 6},
		{"person, another's session", EvidenceFilter{Session: "s-5", Outcomes: OutcomesInclude}, ann, 0},
		{"person, no such session", EvidenceFilter{Session: "s-none", Outcomes: OutcomesInclude}, ann, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			rdr, err := pg.OpenReader(bg, dsn, pg.Options{MaxConns: 1, Logger: quiet})
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			before := read()
			rs, err := (&PG{R: rdr}).Evidence(bg, c.f, c.v, 50, nil)
			rdr.Close() // a backend reports its counts when its session ends
			if err != nil || len(rs) != c.want {
				t.Fatalf("%d records, %v; want %d", len(rs), err, c.want)
			}
			time.Sleep(2 * time.Second)
			if n := read() - before; n > 100 {
				t.Errorf("read %d records of 20000 to return %d: it must not read the chain", n, c.want)
			}
		})
	}
}
