package api

// A scoped read of a few records looks up the first session.open of each record's task, one probe each (q.perTask),
// instead of first building the list of every task's first open, whose cost grows with every session ever opened.

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// Who opened a task is the same whichever way it is found. The list is the statement as it was, so it is the reference.
func TestFirstOpenLookupAnswersAsTheListDoes(t *testing.T) {
	gwCall := func(who string) map[string]any { return map[string]any{"provider": "gateway", "principal": who} }
	rec := func(task, session any, tool, principal, caller string) store.Event {
		m := map[string]any{"task_id": task, "session": session, "tool": tool, "principal": principal, "agent": "coding-agent"}
		if caller != "" {
			m["caller"] = gwCall(caller)
		}
		return ev(m)
	}
	events := append(sessionReaderEvents(),
		// the first open names nobody and has no caller: a later open does not take the task over
		ev(map[string]any{"task_id": "t-anon", "session": "s-anon", "tool": "session.open"}),
		rec("t-anon", "s-anon", "session.open", "user:alice", "gateways/one"),
		rec("t-anon", "s-anon", "repo.pr.open", "user:carol", "gateways/one"),
		// bob opened first, alice second: bob's task
		rec("t-bob", "s-bob", "session.open", "user:bob", "gateways/two"),
		rec("t-bob", "s-bob-2", "session.open", "user:alice", "gateways/one"),
		rec("t-bob", "s-bob-2", "repo.pr.open", "user:alice", "gateways/one"),
		// a task nothing opened, and records with a session and no task, or a task and no session
		rec("t-none", "s-none", "repo.pr.open", "user:alice", "gateways/one"),
		rec(nil, "s-lost", "repo.pr.open", "user:alice", "gateways/one"),
		rec("t-a", nil, "repo.pr.open", "user:bob", "gateways/two"),
		// two gateways use one task id, the second opening it too; a third use it without opening it
		rec("t-x", "s-x1", "session.open", "user:alice", "gateways/one"),
		rec("t-x", "s-x2", "session.open", "user:bob", "gateways/two"),
		rec("t-x", "s-x1", "repo.pr.open", "user:alice", "gateways/one"),
		rec("t-x", "s-x2", "repo.pr.open", "user:bob", "gateways/two"),
		rec("t-x", "s-x3", "repo.pr.open", "user:alice", "gateways/three"),
		// a use recorded before its task's first open
		rec("t-late", "s-late", "repo.pr.open", "user:bob", ""),
		rec("t-late", "s-late", "session.open", "user:alice", "gateways/one"),
		// records of an observed scope, one of them alice's
		ev(map[string]any{"tool": "observation.health", "scope": "acct", "principal": "user:alice", "source": map[string]any{"name": "a"}}),
		ev(map[string]any{"tool": "observation.health", "scope": "acct", "principal": "svc:collector", "source": map[string]any{"name": "b"}}),
	)
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seed(t, st, events)
	if err := st.BuildIndexes(bg); err != nil {
		t.Fatal(err)
	}
	rd := openReader(t, dsn)
	records := func(sql string, args []any) []Record {
		t.Helper()
		rs, err := rd.records(bg, sql, args)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	viewers := []*Viewer{
		{Person: "user:alice"}, {Person: "user:bob"}, {Person: "user:carol"}, {Person: "user:nobody"},
		{Person: "user:dan", Agents: []string{"coding-agent"}},
		{Role: RoleSessionReader, Person: "gateways/one"}, {Role: RoleSessionReader, Person: "gateways/two"},
		{Role: RoleSessionReader, Person: "gateways/three"},
	}
	filters := []EvidenceFilter{{}, {Task: "t-a"}, {Task: "t-bob"}, {Task: "t-anon"}, {Task: "t-late"}, {Task: "t-x"}, {Session: "s-bob-2"}, {Tool: "repo.pr.open"}}
	seen := 0
	for _, v := range viewers {
		if !rd.perTask(bg, v) {
			t.Fatal("the index is built: the read should look up task by task")
		}
		for _, f := range filters {
			f.Outcomes = OutcomesInclude
			list, lookup := records(evidenceSQL(f, v, 100, nil, false)), records(evidenceSQL(f, v, 100, nil, true))
			seen += len(list)
			if !reflect.DeepEqual(list, lookup) {
				t.Errorf("%+v %+v: the list gives %v, the lookup %v", *v, f, recordSeqs(list), recordSeqs(lookup))
			}
		}
		list, lookup := records(healthBeforeSQL(v, "acct", "2027-01-01T00:00:00Z", false)), records(healthBeforeSQL(v, "acct", "2027-01-01T00:00:00Z", true))
		if !reflect.DeepEqual(list, lookup) {
			t.Errorf("%+v: health: %v and %v", *v, recordSeqs(list), recordSeqs(lookup))
		}
	}
	if seen == 0 {
		t.Fatal("no viewer saw anything: the comparison is vacuous")
	}
}

func recordSeqs(rs []Record) []any {
	out := []any{}
	for _, r := range rs {
		out = append(out, r["seq"])
	}
	return out
}

// 100 000 opened tasks. The statement timeout is a third of what building the list of their first opens takes on this
// machine, so the list is cancelled by it, and the reads that look up task by task, which do not build it, are not.
func TestScopedReadsDoNotReadEveryOpen(t *testing.T) {
	const tasks = 100000
	dsn := newDB(t)
	st, err := pg.Open(bg, dsn, pg.Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	// Task i/2: an open (user:ann and gateways/one the even ones) and one call of its session.
	if _, err := conn.Exec(bg, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record, written_at)
	  SELECT i, md5(i::text) || md5(i::text), md5((i-1)::text) || md5((i-1)::text),
	    jsonb_build_object('session', 's-' || i/2, 'task_id', 't-' || i/2, 'agent', 'helper', 'seq', i, 'ts', '2026-11-01T00:00:00Z',
	      'tool', CASE WHEN i % 2 = 0 THEN 'session.open' ELSE 'catalog.read' END,
	      'principal', CASE WHEN (i/2) % 2 = 0 THEN 'user:ann' ELSE 'user:bob' END,
	      'caller', jsonb_build_object('principal', CASE WHEN (i/2) % 2 = 0 THEN 'gateways/one' ELSE 'gateways/two' END),
	      'detail', CASE WHEN i % 2 = 0 THEN repeat(md5(i::text), 100) ELSE '' END),
	    now()
	  FROM generate_series(0, $1::int - 1) i`, 2*tasks); err != nil {
		t.Fatal(err)
	}
	if err := st.BuildIndexes(bg); err != nil { // waits for, or does, the build Open started
		t.Fatal(err)
	}
	if _, err := conn.Exec(bg, "ANALYZE clearance_evidence"); err != nil {
		t.Fatal(err)
	}
	task := "t-" + strconv.Itoa(tasks-2) // even: ann's and gateways/one's
	list := func(rd *PG, v *Viewer) error {
		sql, args := evidenceSQL(EvidenceFilter{Task: task, Outcomes: OutcomesInclude}, v, 10, nil, false)
		_, err := rd.records(bg, sql, args)
		return err
	}
	last := int64(2*tasks - 3) // the call of the last even task, which ann and gateways/one own
	for _, c := range []struct {
		v     *Viewer
		index string
	}{{&Viewer{Person: "user:ann"}, SessionOpenIndex}, {&Viewer{Role: RoleSessionReader, Person: "gateways/one"}, SessionOpenCallerIndex}} {
		v, index := c.v, c.index
		t.Run(v.Person, func(t *testing.T) {
			untimed := openReader(t, dsn)
			if err := list(untimed, v); err != nil { // once to fill the cache
				t.Fatal(err)
			}
			start := time.Now()
			if err := list(untimed, v); err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			t.Logf("with the list: %s", took)
			if took < 150*time.Millisecond {
				t.Fatalf("the list of %d first opens took %s: the chain is too small to tell the two apart", tasks, took)
			}
			rdr, err := pg.OpenReader(bg, dsn, pg.Options{MaxConns: 1, StatementTimeout: took / 3, Logger: quiet})
			if err != nil {
				t.Fatal(err)
			}
			defer rdr.Close()
			rd := &PG{R: rdr}
			err = list(rd, v)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Code != "57014" {
				t.Fatalf("the list of %d first opens should be cancelled by a statement timeout of %s, got %v", tasks, took/3, err)
			}
			for name, read := range map[string]func() (int, error){
				"page": func() (int, error) {
					rs, err := rd.Evidence(bg, EvidenceFilter{Outcomes: OutcomesInclude}, v, 10, nil)
					return len(rs), err
				},
				"task": func() (int, error) {
					rs, err := rd.Evidence(bg, EvidenceFilter{Task: task, Outcomes: OutcomesInclude}, v, 10, nil)
					return 5 * len(rs), err // its two records, counted to 10 with the others
				},
				"one": func() (int, error) {
					r, err := rd.EvidenceOne(bg, last, v)
					if r == nil {
						return 0, err
					}
					return 10, err
				},
				"count of a task": func() (int, error) {
					cs, err := rd.Counts(bg, EvidenceFilter{Task: task, Outcomes: OutcomesInclude}, v, "tool")
					return 5 * len(cs), err
				},
			} {
				start := time.Now()
				n, err := read()
				if err != nil || n != 10 {
					t.Errorf("%s: %d, %v", name, n, err)
				}
				t.Logf("%s: %s", name, time.Since(start))
			}
			sql, args := evidenceSQL(EvidenceFilter{Outcomes: OutcomesInclude}, v, 10, nil, true)
			rows, err := conn.Query(bg, "EXPLAIN "+sql, args...)
			if err != nil {
				t.Fatal(err)
			}
			lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			if plan := strings.Join(lines, "\n"); !strings.Contains(plan, "Index Scan using "+index+" ") {
				t.Errorf("the lookup does not use %s:\n%s", index, plan)
			} else {
				t.Log(plan)
			}
		})
	}
}
