package api

// A measurement (#613, #646): a page of 100 for a person who sees little, the list statement and the per-task first-open
// lookup, which both walk the chain, against the page that starts from the person, on 600 000 records of 60 000 tasks. It
// takes many minutes and gigabytes of Postgres, so it runs only with CLEARANCE_SPARSE_PAGE_TIMING=1
// (.github/workflows/evidence-page-timing.yaml). It fails when the pages disagree or return nothing, when the lookup does
// not use its index, or when the page that starts from the person reads more records than the person's share allows; no
// timing fails it.

import (
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store/pg"
)

func TestSparsePageTiming(t *testing.T) {
	if os.Getenv("CLEARANCE_SPARSE_PAGE_TIMING") != "1" {
		t.Skip("CLEARANCE_SPARSE_PAGE_TIMING is not 1")
	}
	const records, batch, runs = 600000, 100000, 7
	// Ten records a task, the first its open. A task's owner: see the principal expression below. The records of 200 tasks
	// of other people are instead 2 000 opens of 5 tasks by one person.
	const often = "i/10 BETWEEN 20001 AND 20202 AND (i/10) % 100 <> 50"
	viewers := []struct {
		name, person string
		want         int // records on the page
		most         int // the most records the page that starts from the person may read: the window, the tasks, the page
	}{
		{"5 tasks of 60000: 50 visible records, the page walks the whole chain", "user:few", 50, 1 + 2*pageWindow + 2*5 + 1 + 50},
		{"10 tasks of 60000: 100 visible records, the page is full only after the whole chain", "user:ten", 100, 1 + 2*pageWindow + 2*10 + 1 + 110},
		{"600 tasks of 60000 (1%): the page fills after about a sixtieth of the chain", "user:percent", 100, 1 + 2*pageWindow + 2*600 + 1 + 700},
		{"5 tasks, each opened 400 times", "user:often", 100, 1 + 2*pageWindow + 2*5 + 1 + 110},
	}
	// Two storage shapes of a record of about 3 KB, since each lookup probe fetches an open record.
	shapes := []struct{ name, detail string }{
		{"compressible detail, stored inline", `repeat(md5(i::text), 90)`},
		{"incompressible detail, stored in TOAST", `(SELECT string_agg(md5(i::text || ':' || g), '') FROM generate_series(1, 90) g)`},
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			dsn := newDB(t)
			// The store logs how long each index build takes: an operator with a long chain will ask.
			st, err := pg.Open(bg, dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(t.Output(), nil))})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			conn, err := pgx.Connect(bg, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(bg)
			start := time.Now()
			for from := 0; from < records; from += batch {
				if _, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
				  SELECT i, md5(i::text) || md5(i::text), md5((i-1)::text) || md5((i-1)::text),
				    jsonb_build_object('session', 's-' || i/10, 'task_id', CASE WHEN `+often+` THEN 'often-' || i%5 ELSE 't-' || i/10 END, 'agent', 'helper', 'seq', i,
				      'ts', '2026-11-01T00:00:00Z', 'tool', CASE WHEN i % 10 = 0 OR `+often+` THEN 'session.open' ELSE 'catalog.read' END,
				      'principal', CASE WHEN `+often+` THEN 'user:often' WHEN (i/10) % 12000 = 3000 THEN 'user:few' WHEN (i/10) % 6000 = 0 THEN 'user:ten'
				        WHEN (i/10) % 100 = 50 THEN 'user:percent' ELSE 'user:other-' || (i/10) % 500 END,
				      'caller', jsonb_build_object('principal', 'gateways/one'),
				      'detail', `+shape.detail+`),
				    now()
				  FROM generate_series($1::int, $2::int) i`, from, from+batch-1); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.BuildIndexes(bg); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Exec(bg, "VACUUM (ANALYZE) clearance_evidence"); err != nil {
				t.Fatal(err)
			}
			var n, opens int
			var heap, toast, settings string
			if err := conn.QueryRow(bg, `SELECT count(*), count(*) FILTER (WHERE record->>'tool' = 'session.open'),
			  pg_size_pretty(pg_relation_size('clearance_evidence')),
			  pg_size_pretty(COALESCE((SELECT pg_relation_size(reltoastrelid) FROM pg_class
			    WHERE oid = 'clearance_evidence'::regclass AND reltoastrelid <> 0), 0)),
			  version() || ', shared_buffers ' || current_setting('shared_buffers') || ', work_mem ' || current_setting('work_mem')
			    || ', jit ' || current_setting('jit')
			  FROM clearance_evidence`).Scan(&n, &opens, &heap, &toast, &settings); err != nil {
				t.Fatal(err)
			}
			t.Logf("%d records, %d opens, heap %s, TOAST %s, built in %s; %s", n, opens, heap, toast, time.Since(start).Round(time.Second), settings)

			const long = 10 * time.Minute
			rdr, err := pg.OpenReader(bg, dsn, pg.Options{MaxConns: 1, StatementTimeout: long, CallTimeout: long, Logger: quiet})
			if err != nil {
				t.Fatal(err)
			}
			defer rdr.Close()
			rd := &PG{R: rdr}
			for _, v := range viewers {
				t.Run(v.person, func(t *testing.T) {
					t.Log(v.name)
					f, viewer := EvidenceFilter{Outcomes: OutcomesInclude}, &Viewer{Person: v.person}
					walk := func(perTask bool) func() ([]Record, error) {
						return func() ([]Record, error) {
							sql, args := evidenceSQL(f, viewer, 100, nil, perTask)
							return rd.records(bg, sql, args)
						}
					}
					forms := []struct {
						name string
						read func() ([]Record, error)
					}{{"list", walk(false)}, {"lookup", walk(true)}, {"from the person", func() ([]Record, error) {
						rs, ok, err := rd.personPage(bg, f, viewer, 100, nil)
						if err == nil && !ok {
							t.Fatal("the page does not start from the person")
						}
						return rs, err
					}}}
					var took [3][]time.Duration
					var first []Record
					// Run 0 fills the cache and is not counted. Which form goes first alternates.
					for run := 0; run <= runs; run++ {
						for i := range forms {
							f := (run + i) % len(forms)
							start := time.Now()
							rs, err := forms[f].read()
							d := time.Since(start)
							if err != nil {
								t.Fatal(err)
							}
							if len(rs) != v.want {
								t.Fatalf("%s: %d records, want %d", forms[f].name, len(rs), v.want)
							}
							if first == nil {
								first = rs
							} else if !reflect.DeepEqual(first, rs) {
								t.Fatalf("the pages disagree: %v and %v", recordSeqs(first), recordSeqs(rs))
							}
							if run > 0 {
								took[f] = append(took[f], d)
							}
						}
					}
					var median [3]time.Duration
					for f, form := range forms {
						slices.Sort(took[f])
						median[f] = took[f][runs/2]
						t.Logf("RESULT %s: median %s, min %s, max %s of %d runs: %v", form.name, median[f], took[f][0], took[f][runs-1], runs, took[f])
					}
					t.Logf("RESULT %d records each, the same; oldest seq %v; lookup/list median %.2f, from the person/lookup %.4f", len(first), first[len(first)-1]["seq"],
						float64(median[1])/float64(median[0]), float64(median[2])/float64(median[1]))
					page, lookup, made := pageRows(t, rd, f, viewer, 100)
					t.Logf("RESULT records read: from the person %d (a %s), lookup %d", page, made, lookup)
					if made != pageMerged || page > v.most {
						t.Errorf("from the person: a %s read %d records, want a %s of at most %d", made, page, pageMerged, v.most)
					}
					for _, form := range []struct {
						name    string
						perTask bool
					}{{"list", false}, {"lookup", true}} {
						sql, args := evidenceSQL(f, viewer, 100, nil, form.perTask)
						rows, done, err := rd.R.Query(bg, "EXPLAIN (ANALYZE, BUFFERS) "+sql, args...)
						if err != nil {
							t.Fatal(err)
						}
						lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
						done()
						if err != nil {
							t.Fatal(err)
						}
						plan := strings.Join(lines, "\n")
						t.Logf("%s:\n%s", form.name, plan)
						if form.perTask && !strings.Contains(plan, SessionOpenIndex) {
							t.Errorf("the lookup does not use %s", SessionOpenIndex)
						}
					}
				})
			}
		})
	}
}
