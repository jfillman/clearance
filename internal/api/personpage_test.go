package api

// A person's page of evidence that starts from the person (personPage): the same answers as the walk along the chain and
// as the memory store, and a cost that follows what the person sees.

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// connect is a connection of the test's own to a scratch database.
func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(bg) })
	return conn
}

// indexedDB is an empty database with the schema and every index built, a connection to it and a reader.
func indexedDB(t *testing.T) (string, *pgx.Conn, *PG) {
	t.Helper()
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BuildIndexes(bg); err != nil {
		t.Fatal(err)
	}
	return dsn, connect(t, dsn), openReader(t, dsn)
}

// randomChain is n records of a few people, agents, apps and tasks that overlap in every way: opens of one task by
// several people, records before the first open, and records without a task, a session, an agent or an app.
func randomChain(r *rand.Rand, n int) []Record { return randomChainOf(r, n, 9) }

// randomChainOf is randomChain with this many tasks. A person with more of them than pageSources gets the long walk.
func randomChainOf(r *rand.Rand, n, tasks int) []Record {
	names := make([]string, tasks)
	for i := range names {
		names[i] = fmt.Sprintf("t-%d", i)
	}
	pick := func(null int, of ...string) any { // one of them, or null in null cases of ten
		if r.IntN(10) < null {
			return nil
		}
		return of[r.IntN(len(of))]
	}
	out := make([]Record, n)
	for i := range out {
		task := pick(1, names...)
		tool := pick(0, "session.open", "catalog.read", "catalog.read", "repo.pr.open", "deploy.request")
		out[i] = Record{"seq": json.Number(strconv.Itoa(i)), "ts": fmt.Sprintf("2026-11-01T00:%02d:%02dZ", i/60, i%60),
			"task_id": task, "session": pick(3, "s-0", "s-1", "s-2"), "tool": tool,
			"principal": pick(1, "user:ann", "user:ben", "user:cat", "svc:collector"), "agent": pick(5, "a-1", "a-2", "a-3"),
			"app": pick(7, "app-1", "app-2"), "decision": pick(0, "allow", "allow", "deny"), "assurance": "recorded-not-checkpointed"}
		if r.IntN(4) == 0 {
			out[i]["outcome_of"] = map[string]any{"seq": json.Number("0")}
		}
	}
	return out
}

// taken is how many tasks the person opened that somebody else had opened first: they are not the person's.
func taken(recs []Record, person string) int {
	first, theirs := map[any]any{}, map[any]bool{}
	for _, r := range recs {
		if r["tool"] != "session.open" || r["task_id"] == nil {
			continue
		}
		if _, ok := first[r["task_id"]]; !ok {
			first[r["task_id"]] = r["principal"]
		}
		if r["principal"] == person && first[r["task_id"]] != person {
			theirs[r["task_id"]] = true
		}
	}
	return len(theirs)
}

// fewOpens leaves few enough opens in recs that a page for any person is merged (pageSources).
func fewOpens(recs []Record) []Record {
	for i, r := range recs {
		if r["tool"] == "session.open" && i%5 != 0 {
			r["tool"] = "catalog.read"
		}
	}
	return recs
}

func insertChain(t *testing.T, conn *pgx.Conn, recs []Record) {
	t.Helper()
	b := &pgx.Batch{}
	b.Queue("TRUNCATE clearance_evidence")
	for i, r := range recs {
		c := Record{}
		for k, v := range r {
			if k != "assurance" {
				c[k] = v
			}
		}
		text, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		b.Queue("INSERT INTO clearance_evidence (seq, hash, prev_hash, record) VALUES ($1, $2, $3, $4)",
			i, fmt.Sprintf("%064d", i+1), fmt.Sprintf("%064d", i), string(text))
	}
	if err := conn.SendBatch(bg, b).Close(); err != nil {
		t.Fatal(err)
	}
}

// madeOf is a page as pageForPerson makes it with this window, and how it was made. The chains of most tests here are
// shorter than pageWindow, with which each page would be a walk to the start of the chain.
func madeOf(t *testing.T, rd *PG, f EvidenceFilter, v *Viewer, limit int, after *int64, window int64) (rs []Record, made string) {
	t.Helper()
	if !startsFromPerson(v, f) || !rd.personIndexes(bg, v) {
		t.Fatalf("%+v %+v: not a page that starts from the person", *v, f)
	}
	if err := rd.R.Snapshot(bg, func(sn *pg.Snapshot) (err error) {
		rs, made, err = pageForPerson(sn, f, v, limit, after, window)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return rs, made
}

// Every page of many small random chains: the page that starts from the person, the walk along the
// whole chain and the memory store give the same records in the same order, from the newest to the oldest, whatever the
// viewer, the filter, the size of a page and the size of the window.
func TestPersonPagesAnswerAsTheWalkDoes(t *testing.T) {
	const seed, chains = 20261225, 60
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0))
	_, conn, rd := indexedDB(t)
	viewers := []*Viewer{{Person: "user:ann"}, {Person: "user:ben", Agents: []string{"a-1"}}, {Person: "user:cat", Apps: []string{"app-1", "app-none"}},
		{Person: "user:ann", Agents: []string{"a-1", "a-2", "a-1"}, Apps: []string{"app-2"}}, {Person: "user:nobody"}, {Person: "user:nobody", Agents: []string{"a-3"}}}
	filters := []EvidenceFilter{{}, {}, {Outcomes: OutcomesExclude}, {Tool: "catalog.read"}, {Decision: "deny"}, {Agent: "a-1"}, {App: "app-1"},
		{Principal: "user:ben"}, {Tools: []string{"deploy.request", "repo.pr.open"}}, {Since: "2026-11-01T00:01:00Z", Until: "2026-11-01T00:02:00Z"}}
	made, records, others := map[string]int{}, 0, 0
	for chain := range chains {
		recs := randomChainOf(r, 60+r.IntN(300), []int{9, 200}[chain%2])
		insertChain(t, conn, recs)
		mem := &memStore{recs: recs}
		for _, v := range viewers {
			f, limit := filters[r.IntN(len(filters))], 1+r.IntN(12)
			if f.Outcomes == "" {
				f.Outcomes = OutcomesInclude
			}
			var after *int64
			for page := 0; ; page++ {
				where := fmt.Sprintf("seed %d chain %d %+v %+v limit %d page %d", seed, chain, *v, f, limit, page)
				want, _ := mem.Evidence(bg, f, v, limit, after)
				sql, args := evidenceSQL(f, v, limit, after, true)
				walk, err := rd.records(bg, sql, args)
				if err != nil {
					t.Fatal(err)
				}
				window := []int64{0, 1, 10, 50}[r.IntN(4)]
				got, how := madeOf(t, rd, f, v, limit, after, window)
				made[how]++
				if how == pageMerged && page == 0 {
					others += taken(recs, v.Person)
				}
				if !reflect.DeepEqual(got, walk) {
					t.Fatalf("%s window %d, a %s: %v, the walk gives %v", where, window, how, recordSeqs(got), recordSeqs(walk))
				}
				all, err := rd.Evidence(bg, f, v, limit, after)
				if err != nil || !reflect.DeepEqual(all, walk) || !reflect.DeepEqual(recordSeqs(all), recordSeqs(want)) {
					t.Fatalf("%s: Evidence gives %v (%v), the walk %v, memory %v", where, recordSeqs(all), err, recordSeqs(walk), recordSeqs(want))
				}
				records += len(all)
				if len(all) < limit {
					break
				}
				last, _ := seqOf(all[len(all)-1])
				after = &last
			}
		}
	}
	t.Logf("pages %v, %d records, %d tasks that the person opened after somebody else", made, records, others)
	if made[pageWalked] < 100 || made[pageMerged] < 100 || made[pageLong] < 100 || records < 1000 || others < 100 {
		t.Errorf("pages %v, %d records, %d tasks of others: too few to compare", made, records, others)
	}
	// A cursor is the caller's: any number is one.
	for _, after := range []int64{math.MinInt64, -1, 0, math.MaxInt64} {
		v, f := viewers[3], EvidenceFilter{Outcomes: OutcomesInclude}
		sql, args := evidenceSQL(f, v, 5, &after, true)
		walk, err := rd.records(bg, sql, args)
		if err != nil {
			t.Fatal(err)
		}
		if got, how := madeOf(t, rd, f, v, 5, &after, 1); !reflect.DeepEqual(got, walk) {
			t.Errorf("after %d, a %s: %v, the walk gives %v", after, how, recordSeqs(got), recordSeqs(walk))
		}
	}
}

// The first open of a task decides who sees it. When somebody else opens it again later, nobody gains or loses anything,
// and the second open itself is one more record of the first person's task. In both stores.
func TestASecondOpenChangesNobodysAccess(t *testing.T) {
	rec := func(task, tool, principal string) store.Event {
		return ev(map[string]any{"task_id": task, "session": "s-" + task, "tool": tool, "principal": principal, "agent": "helper"})
	}
	events := []store.Event{
		rec("t-1", "session.open", "user:ann"), rec("t-1", "catalog.read", "user:ann"),
		rec("t-2", "session.open", "user:ben"), rec("t-2", "catalog.read", "user:ben"),
	}
	for range 12 { // enough records for the merge (pageSources)
		events = append(events, ev(map[string]any{"tool": "observation.health", "principal": "svc:collector"}))
	}
	again := append(slices.Clone(events), rec("t-1", "session.open", "user:ben"), rec("t-1", "catalog.read", "user:ben"),
		rec("t-2", "session.open", "user:cat"))
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			see := func(evs []store.Event, person string) []any {
				t.Helper()
				st, dsn := b.build(t, world{events: evs})
				v := &Viewer{Role: RolePerson, Person: person}
				f := EvidenceFilter{Outcomes: OutcomesInclude}
				rs, err := st.Evidence(bg, f, v, 100, nil)
				if err != nil {
					t.Fatal(err)
				}
				if rd, ok := st.(*PG); ok {
					waitForIndexes(t, connect(t, dsn))
					merged, how := madeOf(t, rd, f, v, 100, nil, 0)
					if how != pageMerged || !reflect.DeepEqual(merged, rs) {
						t.Errorf("%s: a %s gives %v, the walk %v", person, how, recordSeqs(merged), recordSeqs(rs))
					}
				}
				out := []any{}
				for _, r := range rs {
					n, _ := seqOf(r)
					one, err := st.EvidenceOne(bg, n, v)
					if err != nil || one == nil {
						t.Errorf("%s has %d on a page and not alone: %v", person, n, err)
					}
					out = append(out, n)
				}
				return out
			}
			for _, c := range []struct {
				person        string
				before, after []any
			}{
				{"user:ann", []any{int64(1), int64(0)}, []any{int64(17), int64(16), int64(1), int64(0)}},
				{"user:ben", []any{int64(3), int64(2)}, []any{int64(18), int64(3), int64(2)}},
				{"user:cat", []any{}, []any{}},
			} {
				if got := see(events, c.person); !reflect.DeepEqual(got, c.before) {
					t.Errorf("%s before: %v, want %v", c.person, got, c.before)
				}
				if got := see(again, c.person); !reflect.DeepEqual(got, c.after) {
					t.Errorf("%s after the second opens: %v, want %v", c.person, got, c.after)
				}
			}
		})
	}
}

// waitForIndexes waits for the background build that pg.Open started.
func waitForIndexes(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	for range 150 {
		var n int
		if err := conn.QueryRow(bg, "SELECT count(*) FROM pg_index WHERE indisvalid AND indexrelid::regclass::text = ANY($1)",
			personPageIndexes).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == len(personPageIndexes) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the indexes were not built")
}

var personPageIndexes = []string{SessionOpenIndex, OpenPersonIndex, PersonIndex, AgentIndex, AppNameIndex, TaskIndex}

// While an index that a page is merged from is missing, the page is one walk, with the same answer.
func TestPersonPageWithoutAnIndexIsTheWalk(t *testing.T) {
	dsn, conn, _ := indexedDB(t)
	insertChain(t, conn, fewOpens(randomChain(rand.New(rand.NewPCG(1, 1)), 400)))
	v := &Viewer{Person: "user:ann", Agents: []string{"a-1"}, Apps: []string{"app-1"}}
	want, how := madeOf(t, openReader(t, dsn), EvidenceFilter{}, v, 50, nil, 0)
	if how != pageMerged || len(want) != 50 {
		t.Fatalf("with every index: a %s, %d records", how, len(want))
	}
	for _, name := range personPageIndexes {
		var ddl string
		if err := conn.QueryRow(bg, "SELECT pg_get_indexdef($1::regclass)", name).Scan(&ddl); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(bg, "DROP INDEX "+name); err != nil {
			t.Fatal(err)
		}
		rd := openReader(t, dsn)
		if _, ok, err := rd.personPage(bg, EvidenceFilter{}, v, 50, nil); ok || err != nil {
			t.Errorf("without %s the page still starts from the person: %v, %v", name, ok, err)
		}
		if got, err := rd.Evidence(bg, EvidenceFilter{}, v, 50, nil); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("without %s: %v (%v), want %v", name, recordSeqs(got), err, recordSeqs(want))
		}
		if _, err := conn.Exec(bg, ddl); err != nil {
			t.Fatal(err)
		}
	}
}

// watched is a snapshot that calls before ahead of each statement.
type watched struct {
	*pg.Snapshot
	before func(sql string, args []any) error
}

func (w watched) Query(sql string, args ...any) (pgx.Rows, error) {
	if err := w.before(sql, args); err != nil {
		return nil, err
	}
	return w.Snapshot.Query(sql, args...)
}

// The statements of a page read one state of the chain. A task whose open is written between them is either in the whole
// page or in none of it: else the page would show the task's older records and not its newer ones, and no later page
// would show those.
func TestPersonPageIsOneSnapshot(t *testing.T) {
	_, conn, rd := indexedDB(t)
	recs := fewOpens(randomChain(rand.New(rand.NewPCG(2, 2)), 400))
	for _, i := range []int{100, 380} { // used before it is opened: one record below the window, one in it
		recs[i] = Record{"seq": recs[i]["seq"], "tool": "catalog.read", "task_id": "t-late", "session": "s-late", "assurance": "recorded-not-checkpointed"}
	}
	insertChain(t, conn, recs)
	v, window := &Viewer{Person: "user:ann"}, int64(50)
	want, _ := madeOf(t, rd, EvidenceFilter{}, v, 400, nil, window)
	const tasks = 3 // the third statement: the length of the chain, the window, the person's tasks, the rest of the page
	statements, made := 0, ""
	var got []Record
	err := rd.R.Snapshot(bg, func(sn *pg.Snapshot) (err error) {
		got, made, err = pageForPerson(watched{sn, func(string, []any) error {
			if statements++; statements != tasks {
				return nil
			}
			_, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record) VALUES (400, repeat('a', 64), repeat('b', 64),
			  '{"seq": 400, "tool": "session.open", "task_id": "t-late", "session": "s-late", "principal": "user:ann"}')`)
			return err
		}}, EvidenceFilter{}, v, 400, nil, window)
		return err
	})
	if err != nil || statements != tasks+1 || made != pageMerged || !reflect.DeepEqual(got, want) {
		t.Fatalf("%d statements, a %s: %v (%v), want %v", statements, made, recordSeqs(got), err, recordSeqs(want))
	}
	if now, _ := madeOf(t, rd, EvidenceFilter{}, v, 400, nil, window); len(now) != len(want)+3 {
		t.Fatalf("the same page after it has %d records, want the open and the task's two more than %d", len(now), len(want))
	}
}

// The indexes hold the beginning of a name: a record with a name longer than an index entry is still written, and two
// names with the same beginning are two names.
func TestPersonPageAndLongNames(t *testing.T) {
	long := strings.Repeat("n", indexedPrefix)
	letters := make([]byte, 6000) // that Postgres cannot compress to the size of an index entry
	r := rand.New(rand.NewPCG(3, 3))
	for i := range letters {
		letters[i] = byte('!' + r.IntN(90))
	}
	huge := string(letters)
	events := []store.Event{
		ev(map[string]any{"tool": "session.open", "task_id": "t-1", "session": "s-1", "principal": "user:" + long + "one"}),
		ev(map[string]any{"tool": "session.open", "task_id": "t-2", "session": "s-2", "principal": "user:" + long + "two"}),
		ev(map[string]any{"tool": "catalog.read", "session": "s-3", "agent": long + "one"}),
		ev(map[string]any{"tool": "catalog.read", "session": "s-3", "agent": long + "two"}),
		ev(map[string]any{"tool": "catalog.read", "session": "s-3", "app": long + "one"}),
		ev(map[string]any{"tool": "catalog.read", "session": "s-3", "app": long + "two"}),
		ev(map[string]any{"tool": "catalog.read", "principal": "user:" + long + "one"}),
		ev(map[string]any{"tool": "catalog.read", "principal": "user:" + long + "two"}),
	}
	for range 10 {
		events = append(events, ev(map[string]any{"tool": "catalog.read", "session": "s-4"}))
	}
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BuildIndexes(bg); err != nil {
		t.Fatal(err)
	}
	seed(t, st, append(events,
		ev(map[string]any{"tool": "session.open", "task_id": "t-3", "session": "s-5", "principal": "user:" + huge}),
		ev(map[string]any{"tool": "catalog.read", "principal": "user:" + huge}),
		ev(map[string]any{"tool": "catalog.read", "session": "s-5", "agent": huge, "app": huge})))
	rd := openReader(t, dsn)
	for _, c := range []struct {
		v    *Viewer
		want []any
	}{
		{&Viewer{Person: "user:" + long + "one", Agents: []string{long + "one"}, Apps: []string{long + "one"}}, []any{json.Number("6"), json.Number("4"), json.Number("2"), json.Number("0")}},
		{&Viewer{Person: "user:" + huge, Agents: []string{huge}}, []any{json.Number("20"), json.Number("19"), json.Number("18")}},
	} {
		rs, how := madeOf(t, rd, EvidenceFilter{}, c.v, 100, nil, 0)
		if how != pageMerged || !reflect.DeepEqual(recordSeqs(rs), c.want) {
			t.Errorf("a %s: %v, want %v", how, recordSeqs(rs), c.want)
		}
	}
}

// explained runs a statement under EXPLAIN ANALYZE and returns the records of the chain that its scans read (rowsRead).
func explained(db queryer, sql string, args []any) (int, error) {
	rows, err := db.Query("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...)
	if err != nil {
		return 0, err
	}
	text, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
	if err != nil {
		return 0, err
	}
	var top []struct{ Plan planNode }
	if err := json.Unmarshal(text, &top); err != nil {
		return 0, err
	}
	return int(rowsRead(top[0].Plan)), nil
}

// pageRows is the records that a page of Evidence reads with all its statements, those one walk along the chain reads
// for the same page, and how the page was made.
func pageRows(t *testing.T, rd *PG, f EvidenceFilter, v *Viewer, limit int) (page, walk int, made string) {
	t.Helper()
	if !startsFromPerson(v, f) || !rd.personIndexes(bg, v) {
		t.Fatal("not a page that starts from the person")
	}
	if err := rd.R.Snapshot(bg, func(sn *pg.Snapshot) (err error) {
		sql, args := evidenceSQL(f, v, limit, nil, true)
		if walk, err = explained(sn, sql, args); err != nil {
			return err
		}
		_, made, err = pageForPerson(watched{sn, func(sql string, args []any) error {
			n, err := explained(sn, sql, args)
			page += n
			return err
		}}, f, v, limit, nil, pageWindow)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return page, walk, made
}

// The records a page reads follow what the person sees and not the length of the chain: the same person, on a chain twice
// as long, reads the same number. It counts the records Postgres read, and no time.
func TestPersonPageReadsWhatThePersonSees(t *testing.T) {
	const tasks, each, limit = 2000, 10, 100
	_, conn, rd := indexedDB(t)
	// Ten records a task, the first its open. The few people's tasks are all in the first half of the longer chain; the
	// one percent's go on in the second. agent-old worked on every second task at first and on none since,
	// and the apps but app-500 are of the first half too.
	grow := func(from, to int) {
		t.Helper()
		if _, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
		  SELECT i, md5(i::text) || md5(i::text), md5((i-1)::text) || md5((i-1)::text),
		    jsonb_build_object('session', 's-' || k, 'task_id', 't-' || k, 'seq', i, 'ts', '2026-11-01T00:00:00Z',
		      'agent', CASE WHEN k < $3::int * 3 / 4 AND k % 2 = 0 THEN 'agent-old' ELSE 'helper' END, 'app', 'app-' || CASE WHEN k < $3::int THEN k % 500 ELSE 500 END,
		      'tool', CASE WHEN i % 10 = 0 OR k < $3::int AND k % 400 = 8 THEN 'session.open' ELSE 'catalog.read' END,
		      'principal', CASE WHEN k < $3::int AND k % 400 = 7 THEN 'user:five' WHEN k < $3::int AND k % 400 = 8 THEN 'user:often' WHEN k < $3::int AND k % 200 = 9 THEN 'user:ten'
		        WHEN k % 100 = 50 THEN 'user:percent' WHEN k % 5 = 1 THEN 'user:fifth' ELSE 'user:other-' || k % 97 END),
		    now()
		  FROM (SELECT i, i / 10 AS k FROM generate_series($1::int, $2::int - 1) i) c`, from*each, to*each, tasks); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(bg, "ANALYZE clearance_evidence"); err != nil {
			t.Fatal(err)
		}
	}
	// What a page reads before it starts from the person: the length of the chain, the window and a look-up for each
	// record in it.
	const window = 1 + 2*pageWindow
	cases := []struct {
		name string
		v    *Viewer
		f    EvidenceFilter
		most int // the most records a page may read, on either chain
		made string
	}{
		// a step for each task and the one that finds no more (its count is an average, rounded up), the first open of each
		// task, and the page
		{"5 tasks", &Viewer{Person: "user:five"}, EvidenceFilter{}, window + 6 + 5 + 50, pageMerged},
		{"5 tasks, each opened 10 times", &Viewer{Person: "user:often"}, EvidenceFilter{}, window + 6 + 5 + 50, pageMerged},
		{"10 tasks", &Viewer{Person: "user:ten"}, EvidenceFilter{}, window + 11 + 10 + limit + 10, pageMerged},
		{"10 tasks, a filter nothing matches", &Viewer{Person: "user:ten"}, EvidenceFilter{Decision: "deny"}, window + 11 + 10 + 100, pageMerged},
		{"nothing", &Viewer{Person: "user:none"}, EvidenceFilter{}, window, pageMerged},
		{"an agent that stopped", &Viewer{Person: "user:none", Agents: []string{"agent-old"}}, EvidenceFilter{}, window + limit + 1, pageMerged},
		{"an app", &Viewer{Person: "user:none", Apps: []string{"app-3", "app-none"}}, EvidenceFilter{}, window + limit + 2, pageMerged},
		{"1%", &Viewer{Person: "user:percent"}, EvidenceFilter{}, 0, pageMerged},
		{"20%", &Viewer{Person: "user:fifth"}, EvidenceFilter{}, 0, pageWalked},
	}
	var first []int
	for i, n := range []int{tasks, 2 * tasks} {
		grow(i*tasks, n)
		for j, c := range cases {
			page, walk, made := pageRows(t, rd, c.f, c.v, limit)
			t.Logf("%d records, %s: %d records read, one walk %d (a %s)", n*each, c.name, page, walk, made)
			if made != c.made {
				t.Errorf("%d records, %s: a %s, want a %s", n*each, c.name, made, c.made)
			}
			if page > walk+1 { // the length of the chain is one
				t.Errorf("%d records, %s: %d records read, more than one walk's %d", n*each, c.name, page, walk)
			}
			if c.most > 0 && page > c.most {
				t.Errorf("%d records, %s: %d records read, want at most %d", n*each, c.name, page, c.most)
			}
			if i == 0 {
				first = append(first, page)
			} else if c.most > 0 && page > first[j]+first[j]/10 {
				t.Errorf("%s: %d records read on a chain twice as long, %d before", c.name, page, first[j])
			}
		}
	}
}
