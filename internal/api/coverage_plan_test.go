package api

// The coverage statement's reads on a busy scope (GET /v1/coverage?scope=): the plan of every query statement() sends, and
// the time of the whole statement. One scope holds about 20 000 observations and 20 000 assessments in the last 24 hours,
// and behind them 50 000 older records and 7 000 older health records. The plans are asserted (they hold on any machine);
// the time is logged, never asserted.

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store/pg"
)

// planStore records every read statement() makes of the store, with the arguments it made it with.
type planStore struct {
	*PG
	pages  []planPage
	before []string
}

type planPage struct {
	f     EvidenceFilter
	limit int
	after *int64
}

func (p *planStore) Evidence(ctx context.Context, f EvidenceFilter, v *Viewer, limit int, after *int64) ([]Record, error) {
	p.pages = append(p.pages, planPage{f, limit, after})
	return p.PG.Evidence(ctx, f, v, limit, after)
}

func (p *planStore) HealthBefore(ctx context.Context, v *Viewer, scope, before string) ([]Record, error) {
	p.before = append(p.before, before)
	return p.PG.HealthBefore(ctx, v, scope, before)
}

// seedBusyScope writes the busy scope (and a second, quiet one) straight into Postgres, each record past the TOAST threshold
// as the real ones are, so a plan that reads a record it need not pays the fetch.
func seedBusyScope(t *testing.T, dsn, scope string, now time.Time) {
	t.Helper()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	end := now.Format("2006-01-02 15:04:05")
	// rows(kind, ts, src, healthy): every record of the scope, then the order by ts gives the seq.
	sql := fmt.Sprintf(`CREATE TEMP TABLE rows AS
	  SELECT 'observation' AS kind, ts, NULL::text AS src, true AS ok FROM
	    (SELECT timestamp '%[1]s' - interval '24 hours' + (i + 0.5) * interval '24 hours' / 20000 AS ts FROM generate_series(0, 19999) i) a
	  UNION ALL SELECT 'assessment', timestamp '%[1]s' - interval '24 hours' + (i + 0.25) * interval '24 hours' / 20000, NULL, true FROM generate_series(0, 19999) i
	  UNION ALL SELECT 'resolution', timestamp '%[1]s' - interval '24 hours' + (i + 0.1) * interval '24 hours' / 400, NULL, true FROM generate_series(0, 399) i
	  UNION ALL SELECT 'observation.verification', timestamp '%[1]s' - interval '24 hours' + (i + 0.2) * interval '24 hours' / 400, NULL, true FROM generate_series(0, 399) i
	  UNION ALL SELECT 'observation.audit-gap', timestamp '%[1]s' - interval '24 hours' + (i + 0.3) * interval '24 hours' / 40, NULL, true FROM generate_series(0, 39) i
	  UNION ALL SELECT 'observation.health', timestamp '%[1]s' - interval '24 hours' + (i + 0.4) * interval '24 hours' / 1440, CASE WHEN i %% 2 = 0 THEN 'k8s' ELSE 'trail' END, i %% 7 <> 0 FROM generate_series(0, 1439) i
	  UNION ALL SELECT CASE WHEN i %% 2 = 0 THEN 'observation' ELSE 'assessment' END, timestamp '%[1]s' - interval '24 hours' - (i + 0.5) * interval '6 days' / 50000, NULL, true FROM generate_series(0, 49999) i
	  UNION ALL SELECT 'observation.audit-gap', timestamp '%[1]s' - interval '25 hours' - (i + 0.3) * interval '6 days' / 300, NULL, true FROM generate_series(0, 299) i
	  UNION ALL SELECT 'observation.health', timestamp '%[1]s' - interval '24 hours' - (i + 0.4) * interval '6 days' / 7000, CASE WHEN i %% 2 = 0 THEN 'k8s' ELSE 'trail' END, i %% 5 <> 0 FROM generate_series(0, 6999) i`, end)
	if _, err := conn.Exec(bg, sql); err != nil {
		t.Fatal(err)
	}
	pad := `(SELECT string_agg(md5(random()::text || r.seq::text || k::text), '') FROM generate_series(1, 90) k)`
	ins := `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
	  SELECT r.seq, md5(r.seq::text) || md5(r.seq::text), md5((r.seq-1)::text) || md5((r.seq-1)::text),
	    CASE WHEN r.kind = 'observation.health' THEN
	      jsonb_build_object('tool', r.kind, 'scope', $1::text, 'source', jsonb_build_object('name', r.src), 'provider', jsonb_build_object('name', 'collector'),
	        'health', jsonb_build_object('state', CASE WHEN r.ok THEN 'healthy' ELSE 'degraded' END, 'interval_seconds', 60, 'checks', '[]'::jsonb))
	    ELSE jsonb_build_object('tool', r.kind, 'scope', $1::text, 'source', jsonb_build_object('name', 'k8s', 'event_id', 'e' || r.seq), 'provider', jsonb_build_object('name', 'collector'))
	    END || jsonb_build_object('seq', r.seq, 'boundary', 'deployment', 'detail', ` + pad + `, 'ts', to_char(r.ts, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
	    r.ts AT TIME ZONE 'UTC'
	  FROM (SELECT row_number() OVER (ORDER BY ts, kind) - 1 AS seq, * FROM rows) r`
	if _, err := conn.Exec(bg, ins, scope); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(bg, "ANALYZE clearance_evidence"); err != nil {
		t.Fatal(err)
	}
}

// seqBoundRx is a seq bound as q.seqBound spells it; its group is the argument.
var seqBoundRx = regexp.MustCompile(`\(SELECT (\$\d+)::bigint\)`)

// coveragePageRows is the records a page's statement answers with, in order.
func coveragePageRows(t *testing.T, conn *pgx.Conn, sql string, args []any) []string {
	t.Helper()
	rows, err := conn.Query(bg, sql, args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (rec string, err error) {
		var assurance string
		err = r.Scan(&rec, &assurance)
		return rec, err
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
	return out
}

type planNode struct {
	Type      string     `json:"Node Type"`
	Index     string     `json:"Index Name"`
	Relation  string     `json:"Relation Name"`
	Plans     []planNode `json:"Plans"`
	Rows      float64    `json:"Actual Rows"`
	Loops     float64    `json:"Actual Loops"`
	Removed   float64    `json:"Rows Removed by Filter"`
	Heap      float64    `json:"Heap Fetches"`
	IdxRemove float64    `json:"Rows Removed by Index Recheck"`
	Hit       float64    `json:"Shared Hit Blocks"`
	Read      float64    `json:"Shared Read Blocks"`
}

func (n planNode) walk(fn func(planNode)) {
	fn(n)
	for _, c := range n.Plans {
		c.walk(fn)
	}
}

// explain is EXPLAIN (FORMAT JSON) of sql with its arguments bound, as the reader sends them (the extended protocol, a plan
// for these values). With analyze it runs the statement and the nodes carry their row counts.
func explain(t *testing.T, conn *pgx.Conn, sql string, args []any, analyze bool) planNode {
	t.Helper()
	opt := "FORMAT JSON"
	if analyze {
		opt = "ANALYZE, " + opt
	}
	var out []byte
	if err := conn.QueryRow(bg, "EXPLAIN ("+opt+") "+sql, args...).Scan(&out); err != nil {
		t.Fatalf("EXPLAIN: %v\n%s", err, sql)
	}
	var top []struct{ Plan planNode }
	if err := json.Unmarshal(out, &top); err != nil || len(top) != 1 {
		t.Fatalf("EXPLAIN output: %v: %s", err, out)
	}
	return top[0].Plan
}

// preparedBlocks runs sql as a prepared statement under a plan_cache_mode and returns the blocks it read and its plan.
func preparedBlocks(t *testing.T, conn *pgx.Conn, mode, sql string, args []any) (float64, planNode) {
	t.Helper()
	tx, err := conn.Begin(bg)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(bg) //nolint:errcheck // always rolled back
	if _, err := tx.Exec(bg, "SET LOCAL plan_cache_mode = "+mode); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(bg, "PREPARE page AS "+sql); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(bg, "DEALLOCATE page") //nolint:errcheck // the next call prepares it again
	lits := make([]string, len(args))
	for i, a := range args {
		v := fmt.Sprint(a)
		if tm, ok := a.(time.Time); ok { // fmt's form is not one Postgres reads
			v = tm.Format(time.RFC3339Nano)
		}
		lits[i] = "'" + strings.ReplaceAll(v, "'", "''") + "'"
	}
	var out []byte
	if err := tx.QueryRow(bg, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE page("+strings.Join(lits, ", ")+")").Scan(&out); err != nil {
		t.Fatalf("EXPLAIN EXECUTE: %v\n%s", err, sql)
	}
	var top []struct{ Plan planNode }
	if err := json.Unmarshal(out, &top); err != nil || len(top) != 1 {
		t.Fatalf("EXPLAIN output: %v: %s", err, out)
	}
	return top[0].Plan.Hit + top[0].Plan.Read, top[0].Plan
}

func TestCoverageStatementPlansOnABusyScope(t *testing.T) {
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BuildIndexes(bg); err != nil { // the core builds them in the background after it starts
		t.Fatal(err)
	}
	st.Close()
	const scope = "scope-busy"
	seedBusyScope(t, dsn, scope, mapNow)
	rd := &planStore{PG: openReader(t, dsn)}
	h := newHarness(t, backend{"plan", func(*testing.T, world) (Store, string) { return rd, dsn }}, world{},
		func(o *Options) { o.Clock = func() time.Time { return mapNow } })
	from, to := mapNow.Add(-24*time.Hour), mapNow
	v := &Viewer{Role: RoleAuditor, Person: "user:auditor"}

	// the time of the whole statement (best of three; the plans below are of the last)
	var best time.Duration = time.Hour
	for i := 0; i < 3; i++ {
		rd.pages, rd.before = nil, nil
		start := time.Now()
		stt, err := h.srv.statement(bg, v, scope, from, to, mapNow)
		d := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if d < best {
			best = d
		}
		_ = stt
	}
	t.Logf("statement() on one scope of 20000 observations and 20000 assessments in 24h, 50000 older records and 7000 older health records: %s (best of 3; %d store pages, %d health look-backs)", best, len(rd.pages), len(rd.before))
	if len(rd.pages) < 6 || len(rd.before) != 1 {
		t.Fatalf("statement() made %d pages and %d look-backs; the test is not reading what it thinks", len(rd.pages), len(rd.before))
	}

	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)

	want := map[string]string{} // tool -> index
	for _, k := range []string{evidence.KindObservation, evidence.KindAssessment, evidence.KindResolution, evidence.KindVerification, evidence.KindAuditGap} {
		want[k] = "clearance_evidence_obs_page"
	}
	want[evidence.KindHealth] = "clearance_evidence_health_page"

	seen := map[string]int{}
	for _, pg := range rd.pages {
		if len(pg.f.Tools) != 1 {
			t.Fatalf("a page of tools %v", pg.f.Tools)
		}
		tool := pg.f.Tools[0]
		sql, args := evidenceSQL(pg.f, v, pg.limit, pg.after, false)
		p := explain(t, conn, sql, args, false)
		seen[tool]++
		checkPage(t, p, tool, want[tool], pg.after)
	}
	for tool := range want {
		if seen[tool] == 0 {
			t.Errorf("statement() read no page of %s", tool)
		}
	}

	// the audit-gap read (the last page of its kind, the first of 40+: ANALYZE to count the rows the plan read)
	for _, pg := range rd.pages {
		if pg.f.Tools[0] != evidence.KindAuditGap {
			continue
		}
		sql, args := evidenceSQL(pg.f, v, pg.limit, pg.after, false)
		p := explain(t, conn, sql, args, true)
		read := int(rowsRead(p))
		t.Logf("audit-gap read: %d rows read of the scope's 340 gaps and 94000 records", read)
		if read > 400 {
			t.Errorf("the audit-gap read read %d rows: it walks more than the scope's audit gaps", read)
		}
		if noScan(p) != "" {
			t.Errorf("the audit-gap read: %s", noScan(p))
		}
	}

	// The first and last page of every kind, of the last hour, the last day and a day that ended three days ago: one scan of
	// the index of its kind, no Sort, and only the page's own records read, both with a plan for its values and with the
	// generic plan a reused prepared statement gets.
	for _, w := range []struct {
		name     string
		from, to time.Time
	}{{"last hour", to.Add(-time.Hour), to}, {"last day", from, to}, {"past day", to.Add(-96 * time.Hour), to.Add(-72 * time.Hour)}} {
		seq, err := rd.SeqBounds(bg, w.from, w.to)
		if err != nil || seq.Floor == 0 || (seq.Ceiling != nil) != (w.name == "past day") {
			t.Fatalf("%s: SeqBounds %+v, %v", w.name, seq, err)
		}
		last := seq.Floor + 100
		afters := []*int64{nil, &last}
		// PostgreSQL 18 took the primary key only when the cursor was in the middle of a range, a fifth to a half of the way up.
		top := int64(99580) // seedBusyScope's records
		if seq.Ceiling != nil {
			top = *seq.Ceiling
		}
		for i := int64(1); i < 10; i++ {
			a := seq.Floor + (top-seq.Floor)*i/10
			afters = append(afters, &a)
		}
		for _, tool := range evidence.ObservedKinds {
			f := EvidenceFilter{Scope: scope, Tools: []string{tool}, Outcomes: OutcomesInclude, Slim: true, Since: evidence.ISO(w.from), Seq: seq}
			if tool == evidence.KindObservation || tool == evidence.KindHealth || tool == evidence.KindAuditGap {
				f.Until = evidence.ISO(w.to)
			}
			for _, after := range afters {
				sql, args := evidenceSQL(f, v, collectPage, after, false)
				plain := seqBoundRx.ReplaceAllString(sql, "$1")
				if plain == sql {
					t.Fatalf("no seq bound is a subselect: %s", sql)
				}
				if got, want := coveragePageRows(t, conn, sql, args), coveragePageRows(t, conn, plain, args); !slices.Equal(got, want) {
					t.Errorf("%s, %s, after %s: %d rows, want the %d that the statement with plain bounds gives, in its order", w.name, tool, afterStr(after), len(got), len(want))
				}
				for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
					blocks, p := preparedBlocks(t, conn, mode, sql, args)
					name := fmt.Sprintf("%s, %s, after %s, %s", w.name, tool, afterStr(after), mode)
					t.Logf("%s: %.0f blocks, %.0f rows", name, blocks, p.Rows)
					checkPage(t, p, name, want[tool], after)
					if limit := 100 + 8*p.Rows; blocks > limit { // a record is a heap page and its TOAST chunks
						t.Errorf("%s: read %.0f blocks for %.0f rows", name, blocks, p.Rows)
					}
				}
			}
		}
	}

	// the health look-back: 7000 older health records, the window's from as its bound
	sql, args := healthBeforeSQL(v, scope, evidence.ISO(from), false)
	p := explain(t, conn, sql, args, true)
	if msg := noScan(p); msg != "" {
		t.Errorf("HealthBefore: %s", msg)
	}
	used := map[string]bool{}
	p.walk(func(n planNode) {
		if n.Index != "" {
			used[n.Index] = true
		}
	})
	if !used[HealthSrcIndex] {
		t.Errorf("HealthBefore does not read %s: %v", HealthSrcIndex, used)
	}
	t.Logf("HealthBefore: %d rows read of the scope's 8440 health records (7000 before the window)", int(rowsRead(p)))
	if rowsRead(p) > 3000 {
		t.Errorf("HealthBefore read %d rows: it walks the scope's health history", int(rowsRead(p)))
	}

	// The health look-back of a window four days in the past (W-249): about 5000 health records were written after its
	// from. Without a seq ceiling the anchor probe walked every healthy record written since from backwards, fetching each
	// to test its ts, and the range walked on to the newest: the read grew with the time since the window, and on a test
	// cluster's 2.8 million records a window two weeks back passed the statement timeout. Bounded, it reads the hour of
	// margin past from, whatever the window's age, with the plan for its values and with the generic plan alike.
	past := evidence.ISO(to.Add(-96 * time.Hour))
	sql, args = healthBeforeSQL(v, scope, past, false)
	p = explain(t, conn, sql, args, true)
	if msg := noScan(p); msg != "" {
		t.Errorf("HealthBefore of a past window: %s", msg)
	}
	t.Logf("HealthBefore of a past window: %d rows read (about 5000 health records written after its from)", int(rowsRead(p)))
	if rowsRead(p) > 500 {
		t.Errorf("HealthBefore of a past window read %d rows: it walks the health written since the window", int(rowsRead(p)))
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		blocks, p := preparedBlocks(t, conn, mode, sql, args)
		t.Logf("HealthBefore of a past window, %s: %.0f blocks, %.0f rows", mode, blocks, p.Rows)
		if blocks > 2000 {
			t.Errorf("HealthBefore of a past window, %s: read %.0f blocks for %.0f rows", mode, blocks, p.Rows)
		}
	}
	// the one-pass statement, used until clearance_evidence_health_src is valid, is bounded above the same way
	sql, args = healthBeforeOnePassSQL(v, scope, past, false)
	p = explain(t, conn, sql, args, true)
	t.Logf("HealthBefore (one pass) of a past window: %d rows read", int(rowsRead(p)))
	if rowsRead(p) > 6000 {
		t.Errorf("HealthBefore (one pass) of a past window read %d rows: it reads the health written since the window", int(rowsRead(p)))
	}

	// The ceiling must not change the answer. The window four days back is far enough for it to bind (thousands of health
	// records were written after its from + the margin); the answer, from the per-source statement and from the one-pass
	// one, is the same records as a brute-force read of the scope's whole health history with no ceiling at all.
	var ceilSeq, maxSeq int64
	if err := conn.QueryRow(bg, "SELECT (SELECT w.seq FROM clearance_evidence w WHERE w.written_at >= $1 ORDER BY w.written_at, w.seq LIMIT 1), (SELECT max(seq) FROM clearance_evidence)",
		to.Add(-96*time.Hour).Add(seqMargin).UTC()).Scan(&ceilSeq, &maxSeq); err != nil {
		t.Fatal(err)
	}
	if ceilSeq == 0 || ceilSeq >= maxSeq-1000 {
		t.Fatalf("the ceiling %d of a window four days back is not well below the chain's end %d: the test does not exercise it", ceilSeq, maxSeq)
	}
	brute, err := conn.Query(bg, `WITH h AS (SELECT e.seq, e.record->'source'->>'name' AS src,
	    max(CASE WHEN e.record->'provider'->>'name' <> $3 AND e.record->'health'->>'state' = 'healthy' THEN e.seq END)
	      OVER (PARTITION BY e.record->'source'->>'name') AS aseq
	  FROM clearance_evidence e WHERE e.record->>'tool' = 'observation.health' AND e.record->>'scope' = $1 AND e.record->>'ts' < $2)
	  SELECT seq, src FROM h WHERE seq >= COALESCE(aseq, -1) ORDER BY seq`, scope, past, evidence.CoreProviderName)
	if err != nil {
		t.Fatal(err)
	}
	var wantSeqs []int64
	sources := map[string]bool{}
	for brute.Next() {
		var n int64
		var src string
		if err := brute.Scan(&n, &src); err != nil {
			t.Fatal(err)
		}
		wantSeqs = append(wantSeqs, n)
		sources[src] = true
	}
	brute.Close()
	if err := brute.Err(); err != nil {
		t.Fatal(err)
	}
	if len(wantSeqs) < 2 || !sources["k8s"] || !sources["trail"] {
		t.Fatalf("the brute-force read of the past window found %d records of sources %v: the fixture has no anchor for both sources", len(wantSeqs), sources)
	}
	seqsOf := func(name string, rs []Record, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []int64
		for _, r := range rs {
			n, _ := seqOf(r)
			got = append(got, int64(n))
		}
		sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
		if !reflect.DeepEqual(got, wantSeqs) {
			t.Errorf("%s: %d records %v, want the %d of the unbounded read %v", name, len(got), got, len(wantSeqs), wantSeqs)
		}
	}
	rs, err := rd.PG.HealthBefore(bg, v, scope, past)
	seqsOf("HealthBefore of a past window", rs, err)
	sql, args = healthBeforeOnePassSQL(v, scope, past, false)
	rs, err = rd.PG.records(bg, sql, args)
	seqsOf("HealthBefore (one pass) of a past window", rs, err)
}

// checkPage asserts a statement page's plan: a scan of the index of its kind, no Sort anywhere, no Seq Scan.
func checkPage(t *testing.T, p planNode, tool, index string, after *int64) {
	t.Helper()
	var scans []string
	sorted := false
	p.walk(func(n planNode) {
		if strings.Contains(n.Type, "Sort") {
			sorted = true
		}
		if n.Relation == "clearance_evidence" {
			scans = append(scans, n.Type+" "+n.Index)
		}
	})
	if sorted {
		t.Errorf("a %s page (after %s) has a Sort node", tool, afterStr(after))
	}
	if len(scans) != 1 || !strings.HasSuffix(scans[0], " "+index) || !strings.Contains(scans[0], "Index") {
		t.Errorf("a %s page (after %s) scans %v, want one index scan of %s", tool, afterStr(after), scans, index)
	}
}

// noScan says what in the plan reads the table without an index.
func noScan(p planNode) string {
	msg := ""
	p.walk(func(n planNode) {
		if n.Relation == "clearance_evidence" && (n.Type == "Seq Scan" || n.Index == "") {
			msg = "scans clearance_evidence with " + n.Type
		}
		if n.Relation == "clearance_evidence" && n.Type == "Bitmap Heap Scan" {
			msg = "bitmap scan of clearance_evidence"
		}
	})
	return msg
}

// rowsRead is every row the scans of clearance_evidence in an analyzed plan produced or filtered out.
func rowsRead(p planNode) (n float64) {
	p.walk(func(s planNode) {
		if s.Relation == "clearance_evidence" {
			n += (s.Rows + s.Removed) * max(s.Loops, 1)
		}
	})
	return n
}

func afterStr(a *int64) string {
	if a == nil {
		return "none"
	}
	return fmt.Sprint(*a)
}
