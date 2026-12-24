package pg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// beforeSyncIndex is the migration list of the release before the index.
func beforeSyncIndex(t testing.TB) []Migration {
	t.Helper()
	i := slices.IndexFunc(migrations, func(m Migration) bool { return m.Name == syncIndexMigration })
	if i < 1 {
		t.Fatal("the migration list has no " + syncIndexMigration)
	}
	return migrations[:i]
}

func registerSync(t testing.TB, s *Store, id string, anchor int64) {
	t.Helper()
	st := store.SyncStream{ID: id, Origin: "o", VKeys: []string{"vk"}, Principals: []string{"p*"}, Binding: store.SyncBindingCheckpoint,
		AnchorHash: syncverify.Genesis}
	if anchor > 0 {
		st.AnchorCount, st.AnchorHash, st.AnchorFrontier = anchor, syncHash('a'), []string{syncHash('b')}
	}
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.(store.SyncWriter).RegisterSyncStream(bg, st) }); err != nil {
		t.Fatal(err)
	}
}

// pushSync appends the next n records to a stream; every sixth has members the index cannot hold.
func pushSync(t *testing.T, s *Store, id string, n int) {
	t.Helper()
	st, err := s.SyncStream(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	b := store.SyncBatch{Stream: id, WasCount: st.HeadCount, WasHash: st.HeadHash, HeadCount: st.HeadCount + int64(n), Frontier: []string{syncHash('f')},
		AttestedCount: st.AttestedCount}
	for i := range int64(n) {
		seq := st.HeadCount + i
		raw := fmt.Sprintf(`{"seq":%d,"ts":"2026-11-01T00:%02d:00Z","tool":"observation","scope":"%s","source":{"name":"so"},"task_id":"t-%d"}`, seq, seq%60, id, seq)
		if seq%6 == 5 {
			raw = fmt.Sprintf(`{"seq":%d,"tool":"session.open","scope":7,"task_id":"%s"}`, seq, strings.Repeat("x", 4096))
		}
		b.Records = append(b.Records, store.SyncRecord{Seq: seq, Hash: fmt.Sprintf("%064x", seq+1), Tool: "observation", Raw: []byte(raw)})
	}
	b.HeadHash = b.Records[n-1].Hash
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.(store.SyncWriter).AppendSyncBatch(bg, b) }); err != nil {
		t.Fatal(err)
	}
}

func syncLevelOf(t *testing.T, s *Store, id string) (at, head int64) {
	t.Helper()
	st, err := s.SyncStream(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	if at, err = s.SyncIndexed(bg, st); err != nil {
		t.Fatal(err)
	}
	return at, st.HeadCount
}

// waitLevel waits for the background fill to bring the stream level.
func waitLevel(t *testing.T, s *Store, id string, within time.Duration) {
	t.Helper()
	for end := time.Now().Add(within); ; time.Sleep(20 * time.Millisecond) {
		at, head := syncLevelOf(t, s, id)
		if at == head {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("stream %s: %d of %d indexed after %s", id, at, head, within)
		}
	}
}

// indexIs fails unless the index holds exactly one row for each record below level, each what the record maps to, and none
// for any other.
func indexIs(t *testing.T, s *Store, id string, level int64) {
	t.Helper()
	if at, _ := syncLevelOf(t, s, id); at != level {
		t.Fatalf("stream %s is indexed to %d, want %d", id, at, level)
	}
	st, err := s.SyncStream(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := s.SyncRecords(bg, id, st.AnchorCount, 10_000)
	if err != nil {
		t.Fatal(err)
	}
	var want []store.SyncIndexRow
	for _, r := range recs {
		if r.Seq < level {
			want = append(want, store.IndexSyncRecord(r))
		}
	}
	if int64(len(want)) != level-st.AnchorCount {
		t.Fatalf("stream %s holds %d records below %d", id, len(want), level)
	}
	rows, err := s.pool.Query(bg, `SELECT seq, ts, tool, scope, source, session, task_id, agent, app, principal, decision, rule, coverage, trace_id,
  change_id, exception_kind, is_exception, health_anchor FROM clearance_sync_index WHERE stream = $1 ORDER BY seq`, id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r store.SyncIndexRow, err error) {
		err = row.Scan(&r.Seq, &r.TS, &r.Tool, &r.Scope, &r.Source, &r.Session, &r.TaskID, &r.Agent, &r.App, &r.Principal, &r.Decision, &r.Rule,
			&r.Coverage, &r.TraceID, &r.ChangeID, &r.ExceptionKind, &r.Exception, &r.HealthAnchor)
		return r, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("stream %s: %d index rows, want %d", id, len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Fatalf("stream %s, record %d: %+v, want %+v", id, want[i].Seq, got[i], want[i])
		}
	}
}

// The index catches up with records held before it existed and with records a core without it took, whatever point the job
// was stopped at, and never holds a record twice.
func TestSyncIndexIsFilledFromTheRecordsHeld(t *testing.T) {
	dsn := newDB(t)
	old, err := openAt(t, dsn, "0.76.0", beforeSyncIndex(t)...)
	if err != nil {
		t.Fatal(err)
	}
	registerSync(t, old, "a", 0)
	registerSync(t, old, "b", 3)
	registerSync(t, old, "c", 4) // holds no record
	pushSync(t, old, "a", 25)
	pushSync(t, old, "b", 25)
	st, err := old.SyncStream(bg, "a")
	if err != nil {
		t.Fatal(err)
	}
	if at, err := old.SyncIndexed(bg, st); err != nil || at != 0 {
		t.Fatalf("without the tables: indexed %d, %v", at, err)
	}
	empty, err := old.SyncStream(bg, "c")
	if err != nil {
		t.Fatal(err)
	}
	if at, err := old.SyncIndexed(bg, empty); err != nil || at != empty.HeadCount {
		t.Fatalf("an empty stream without the tables: indexed %d, %v", at, err)
	}
	if hits, err := old.SyncSearch(bg, empty, store.SyncQuery{Limit: 1, Window: 1}); err != nil || len(hits.Seqs) != 0 || hits.Next != nil {
		t.Fatalf("an empty stream without the tables: %v, %v", hits, err)
	}
	if names, _, err := old.SyncScopes(bg, empty, "", "2027", 1); err != nil || len(names) != 0 {
		t.Fatalf("an empty stream without the tables: names %v, %v", names, err)
	}
	if seqs, _, err := old.SyncHealthBefore(bg, empty, "s", "2027", 1); err != nil || len(seqs) != 0 {
		t.Fatalf("an empty stream without the tables: health %v, %v", seqs, err)
	}
	old.Close()

	s := open(t, dsn) // held before the migration
	waitLevel(t, s, "a", 30*time.Second)
	waitLevel(t, s, "b", 30*time.Second)
	indexIs(t, s, "a", 25)
	indexIs(t, s, "b", 28)

	// Stopped between two transactions, and in the middle of one.
	s.stopSyncFill()
	if _, err := s.pool.Exec(bg, "TRUNCATE clearance_sync_index, clearance_sync_index_state"); err != nil { // derived: it may be emptied
		t.Fatal(err)
	}
	if n, err := s.fillSyncStep(bg, "b", 10); err != nil || n != 10 {
		t.Fatalf("a step: %d, %v", n, err)
	}
	indexIs(t, s, "b", 13)
	stopped, cancel := context.WithCancel(bg)
	cancel()
	if _, err := s.fillSyncStep(stopped, "b", 10); err == nil {
		t.Fatal("a stopped step ended well")
	}
	rows, err := s.syncIndexRows(bg, "b", 13, 5)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := s.atomic(bg, func(t *tx) error { return errors.Join(putSyncIndex(t.ctx, t.tx, "b", 13, rows), boom) }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	indexIs(t, s, "b", 13)
	// A second writer that starts where the first did moves nothing.
	if err := s.atomic(bg, func(t *tx) error { return putSyncIndex(t.ctx, t.tx, "b", 12, rows) }); !errors.Is(err, store.ErrSyncStale) {
		t.Fatalf("a step from a place already passed: %v", err)
	}
	indexIs(t, s, "b", 13)

	// A batch that arrives during the catch-up waits its turn, and is indexed once.
	pushSync(t, s, "b", 5)
	indexIs(t, s, "b", 13)
	s.startSyncFill()
	waitLevel(t, s, "a", 30*time.Second)
	waitLevel(t, s, "b", 30*time.Second)
	indexIs(t, s, "a", 25)
	indexIs(t, s, "b", 33)

	// Level: a batch brings its own rows, without the job.
	s.stopSyncFill()
	pushSync(t, s, "b", 4)
	indexIs(t, s, "b", 37)

	// A core of the release before took records after a rollback.
	s.syncFill.on = false
	pushSync(t, s, "b", 6)
	s.syncFill.on = true
	pushSync(t, s, "b", 3)
	indexIs(t, s, "b", 37)
	s.startSyncFill()
	waitLevel(t, s, "b", 30*time.Second)
	indexIs(t, s, "b", 46)
	indexIs(t, s, "a", 25)
}

// ---- the cost of a write

// benchRecords are n records of a gateway's session, about 1 KiB each, with the members most records carry: each takes an
// entry in eight of the index's B-trees (the key, ts, tool, task, session, trace, and for one in ten scope and tool).
func benchRecords(from int64, n int) []store.SyncRecord {
	out := make([]store.SyncRecord, n)
	for i := range out {
		seq := from + int64(i)
		scope := ""
		if seq%10 == 0 {
			scope = fmt.Sprintf(`"scope":"aws:%d",`, seq%4)
		}
		raw := fmt.Sprintf(`{"seq":%d,"ts":"2026-11-01T%02d:%02d:%02dZ","tool":"repo.pr.open",%s"session":"s-%d","task_id":"t-%d","trace_id":"%032x",`+
			`"agent":"agent-%d","app":"app-%d","principal":"user:p%d","decision":"allow","rule":"R%03d","args_sha256":"%s","detail":"%s"}`,
			seq, seq/3600%24, seq/60%60, seq%60, scope, seq/50, seq/20, seq/5, seq%5, seq%7, seq%11, seq%13, strings.Repeat("a", 64), strings.Repeat("d", 600))
		out[i] = store.SyncRecord{Seq: seq, Hash: fmt.Sprintf("%064x", seq+1), Tool: "repo.pr.open", Raw: []byte(raw)}
	}
	return out
}

// The time of the writer's transaction that stores a 500-record batch (the default limit) and the receiver's own record of it,
// without the index (the release before) and with it. The request's parsing and verification are not in it, so the ratio
// here is higher than the ratio of the whole request. SC-10 asks before going on if it is more than 2.
//
//	go test -run '^$' -bench '^BenchmarkSyncBatch500$' -benchtime 100x -count 3 ./internal/store/pg
func BenchmarkSyncBatch500(b *testing.B) {
	for _, c := range []struct {
		name string
		list []Migration // nil: this release's
	}{{"before", beforeSyncIndex(b)}, {"after", nil}} {
		b.Run(c.name, func(b *testing.B) {
			s, err := Open(bg, newDB(b), Options{Migrations: c.list, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			registerSync(b, s, "a", 0)
			head, hash := int64(0), syncverify.Genesis
			accepted := store.Event{"ts": "2026-11-01T00:00:00Z", "tool": "sync.accepted", "principal": "ns/a", "decision": "allow"}
			b.ResetTimer()
			for range b.N {
				b.StopTimer()
				recs := benchRecords(head, 500)
				batch := store.SyncBatch{Stream: "a", WasCount: head, WasHash: hash, Records: recs, HeadCount: head + 500,
					HeadHash: recs[499].Hash, Frontier: []string{syncHash('f')}}
				b.StartTimer()
				if err := s.Atomic(bg, func(tx store.Tx) error {
					if err := tx.(store.SyncWriter).AppendSyncBatch(bg, batch); err != nil {
						return err
					}
					_, err := tx.Append(bg, accepted, storetest.Writer)
					return err
				}); err != nil {
					b.Fatal(err)
				}
				head, hash = batch.HeadCount, batch.HeadHash
			}
			b.StopTimer()
			if c.list == nil {
				st, err := s.SyncStream(bg, "a")
				if err != nil {
					b.Fatal(err)
				}
				if at, err := s.SyncIndexed(bg, st); err != nil || at != head { // or the time is not the index's
					b.Fatalf("indexed %d of %d, %v", at, head, err)
				}
			}
		})
	}
}

// ---- scale

const (
	scaleRecords = 100_000
	scaleWindow  = 20_000 // the API's bound on one page (internal/api, syncPageRows)
)

// scaleSQL fills a stream with records about 1 KiB long, one a second from 2026-11-01T00:00:00Z on. Seqs and ts are the
// same in every stream, so a read that mixes two finds a record twice.
const scaleSQL = `INSERT INTO clearance_sync_records (stream, seq, hash, tool, record)
SELECT $1::text, g, lpad(to_hex(g + 1), 64, '0'), r.j ->> 'tool', convert_to(r.j::text, 'UTF8') FROM generate_series(0, $2::bigint - 1) g
CROSS JOIN LATERAL (SELECT jsonb_strip_nulls(jsonb_build_object(
  'seq', g,
  'ts', to_char(timestamp '2026-11-01 00:00:00' + g * interval '1 second', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'tool', CASE WHEN g % 500 = 1 THEN 'observation.health' WHEN g % 1000 = 2 THEN 'observation.audit-gap' WHEN g % 10 = 0 THEN 'observation'
               WHEN g % 100 = 7 THEN 'deploy.exception' ELSE 'session.open' END,
  'scope', CASE WHEN g % 500 = 1 THEN 'aws:' || (g / 500 % 4) WHEN g % 1000 = 2 THEN 'aws:' || (g / 1000 % 4) WHEN g % 10 = 0 THEN 'aws:' || (g / 10 % 4) END,
  'source', CASE WHEN g % 500 = 1 THEN jsonb_build_object('name', 'src-' || (g / 2000 % 3)) WHEN g % 10 = 0 THEN jsonb_build_object('name', 'src-' || (g / 40 % 3)) END,
  'provider', jsonb_build_object('name', 'observe-x', 'version', '1.0.0'),
  'health', CASE WHEN g % 500 = 1 THEN jsonb_build_object('state', CASE WHEN g / 2000 % 5 = 0 THEN 'degraded' ELSE 'healthy' END) END,
  'session', 's-' || (g / 50), 'task_id', 't-' || (g / 20), 'trace_id', 'tr-' || (g / 5),
  'agent', 'agent-' || (g % 5), 'app', 'app-' || (g % 7), 'principal', 'user-' || (g % 11), 'rule', 'rule-' || (g % 13),
  'decision', CASE WHEN g % 97 = 0 THEN 'deny' ELSE 'allow' END,
  'coverage', CASE WHEN g % 250 = 3 THEN 'coverage-unavailable' WHEN g % 250 = 4 THEN 'partial' END,
  'change', CASE WHEN g % 100 = 7 THEN jsonb_build_object('id', 'c-' || (g / 1000)) END,
  'exception', CASE WHEN g % 100 = 7 THEN jsonb_build_object('kind', CASE WHEN g % 200 = 7 THEN 'waiver' ELSE 'break-glass' END) END,
  'detail', (SELECT jsonb_object_agg('member-' || x, md5(g || '/' || x)) FROM generate_series(1, 16) x))) AS j) r`

var (
	planRows  = regexp.MustCompile(`(?:actual rows=|Rows Removed by Filter: )(\d+)`)
	planScan  = regexp.MustCompile(`Index(?: Only)? Scan(?: Backward)? using (\w+)`)
	planLed   = regexp.MustCompile(`Index Cond: \(+(?:\w+\.)?stream = `)
	exception = "(j->>'tool' IN ('deploy.exception', 'deploy.degraded', 'breakglass.open', 'breakglass.close') OR j->>'coverage' = 'coverage-unavailable')"
)

// Two streams of 100,000 records each, and a statement timeout that is a third of what one filter over the stored bytes
// takes: that filter is cancelled, and the catch-up, every filter and the reads of a coverage statement get through. Each
// reads one index led by stream, in its order, and no page reads more than its bound.
func TestSyncIndexReadsAreBoundedAtScale(t *testing.T) {
	dsn := newDB(t)
	old, err := openAt(t, dsn, "0.76.0", beforeSyncIndex(t)...)
	if err != nil {
		t.Fatal(err)
	}
	registerSync(t, old, "a", 0)
	registerSync(t, old, "b", 0)
	old.Close()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(bg, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b"} {
		run(scaleSQL, id, scaleRecords)
		run(`UPDATE clearance_sync_streams SET head_count = $2, head_hash = lpad(to_hex($2::bigint), 64, '0') WHERE id = $1`, id, int64(scaleRecords))
	}
	run("ANALYZE clearance_sync_records")
	run("SET max_parallel_workers_per_gather = 0") // one process, as the index reads have

	const stored = `SELECT count(*) FROM clearance_sync_records WHERE stream = 'a' AND convert_from(record, 'UTF8')::jsonb ->> 'agent' = 'nobody'`
	var took time.Duration
	for range 2 { // the second run finds the pages in memory
		start := time.Now()
		run(stored)
		took = time.Since(start)
	}
	limit := took / 3
	t.Logf("one filter over the stored bytes: %s; the statement timeout: %s", took, limit)
	run(fmt.Sprintf("SET statement_timeout = %d", max(1, limit.Milliseconds())))
	var pe *pgconn.PgError
	if _, err := conn.Exec(bg, stored); !errors.As(err, &pe) || pe.Code != "57014" {
		t.Fatalf("the filter over the stored bytes under the timeout: %v, want it cancelled (57014)", err)
	}
	run("SET statement_timeout = 0")
	run(`CREATE TEMP TABLE want AS SELECT seq, convert_from(record, 'UTF8')::jsonb AS j FROM clearance_sync_records WHERE stream = 'a'`)

	start := time.Now()
	s, err := Open(bg, dsn, Options{StatementTimeout: limit})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	opened := time.Since(start)
	waitLevel(t, s, "a", 4*time.Minute)
	waitLevel(t, s, "b", 4*time.Minute)
	t.Logf("open: %s; the catch-up of %d records: %s", opened, 2*scaleRecords, time.Since(start))
	st, err := s.SyncStream(bg, "a")
	if err != nil {
		t.Fatal(err)
	}

	eq := func(kv ...string) (out []store.SyncCond) {
		for i := 0; i < len(kv); i += 2 {
			out = append(out, store.SyncCond{Col: kv[i], Value: kv[i+1]})
		}
		return out
	}
	queries := []struct {
		name, index string
		q           store.SyncQuery
		where       string // the same filter over the records
	}{
		{"no filter", "ts", store.SyncQuery{}, "true"},
		{"task", "task", store.SyncQuery{Equal: eq(store.SyncColTask, "t-17")}, "j->>'task_id' = 't-17'"},
		{"session", "session", store.SyncQuery{Equal: eq(store.SyncColSession, "s-17")}, "j->>'session' = 's-17'"},
		{"trace", "trace", store.SyncQuery{Equal: eq(store.SyncColTrace, "tr-17")}, "j->>'trace_id' = 'tr-17'"},
		{"change", "change", store.SyncQuery{Equal: eq(store.SyncColChange, "c-17")}, "j->'change'->>'id' = 'c-17'"},
		{"tool", "tool", store.SyncQuery{Equal: eq(store.SyncColTool, "session.open")}, "j->>'tool' = 'session.open'"},
		{"scope", "ts", store.SyncQuery{Equal: eq(store.SyncColScope, "aws:1")}, "j->>'scope' = 'aws:1'"},
		{"scope and tool", "scope_tool", store.SyncQuery{Equal: eq(store.SyncColScope, "aws:1", store.SyncColTool, "observation")},
			"j->>'scope' = 'aws:1' AND j->>'tool' = 'observation'"},
		{"scope and source", "ts", store.SyncQuery{Equal: eq(store.SyncColScope, "aws:1", store.SyncColSource, "src-2")},
			"j->>'scope' = 'aws:1' AND j->'source'->>'name' = 'src-2'"},
		{"agent", "ts", store.SyncQuery{Equal: eq(store.SyncColAgent, "agent-3")}, "j->>'agent' = 'agent-3'"},
		{"app", "ts", store.SyncQuery{Equal: eq(store.SyncColApp, "app-3")}, "j->>'app' = 'app-3'"},
		{"principal", "ts", store.SyncQuery{Equal: eq(store.SyncColPrincipal, "user-3")}, "j->>'principal' = 'user-3'"},
		{"decision", "ts", store.SyncQuery{Equal: eq(store.SyncColDecision, "deny")}, "j->>'decision' = 'deny'"},
		{"rule", "ts", store.SyncQuery{Equal: eq(store.SyncColRule, "rule-3")}, "j->>'rule' = 'rule-3'"},
		{"coverage", "ts", store.SyncQuery{Coverage: []string{"partial", "coverage-unavailable"}}, "j->>'coverage' IN ('partial', 'coverage-unavailable')"},
		{"exceptions", "exception", store.SyncQuery{Exceptions: true}, exception},
		{"exceptions of a kind", "exception", store.SyncQuery{Exceptions: true, Equal: eq(store.SyncColKind, "waiver")}, exception + " AND j->'exception'->>'kind' = 'waiver'"},
		{"nothing, over every record", "ts", store.SyncQuery{Equal: eq(store.SyncColAgent, "nobody")}, "false"},
		{"nothing, by its index", "task", store.SyncQuery{Equal: eq(store.SyncColTask, "nobody")}, "false"},
		{"the oldest hour", "ts", store.SyncQuery{Since: "2026-11-01T00:00:00Z", Until: "2026-11-01T01:00:00Z"}, "seq < 3600"},
		{"an agent in the oldest hour", "ts", store.SyncQuery{Since: "2026-11-01T00:00:00Z", Until: "2026-11-01T01:00:00Z", Equal: eq(store.SyncColAgent, "agent-3")},
			"seq < 3600 AND j->>'agent' = 'agent-3'"},
	}
	for i := range queries {
		c := &queries[i]
		c.q.Limit, c.q.Window = 5000, scaleWindow
		var want []int64
		if err := conn.QueryRow(bg, "SELECT COALESCE(array_agg(seq ORDER BY seq DESC), '{}') FROM want WHERE "+c.where).Scan(&want); err != nil {
			t.Fatal(err)
		}
		if len(want) == 0 && c.where != "false" {
			t.Fatalf("%s: the seed has no match", c.name)
		}
		got, q := []int64{}, c.q
		for pages := 0; ; pages++ {
			hits, err := s.SyncSearch(bg, st, q)
			if err != nil {
				t.Fatalf("%s, page %d: %v", c.name, pages, err)
			}
			got = append(got, hits.Seqs...)
			if hits.Next == nil {
				break
			}
			if pages > 100 {
				t.Fatalf("%s: the pages do not end", c.name)
			}
			q.After = hits.Next
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %d records, want %d", c.name, len(got), len(want))
		}
	}

	// What a statement on one scope for the oldest and the newest hour reads, and the list of names.
	for _, w := range [][2]string{{"2026-11-01T00:00:00Z", "2026-11-01T01:00:00Z"}, {"2026-11-02T02:00:00Z", "2026-11-02T03:00:00Z"}} {
		for _, kind := range []string{"observation", "observation.audit-gap", "observation.health"} {
			hits, err := s.SyncSearch(bg, st, store.SyncQuery{Equal: eq(store.SyncColScope, "aws:1", store.SyncColTool, kind), Since: w[0], Until: w[1], Limit: 1000, Window: 1000})
			if err != nil || len(hits.Seqs) == 0 && kind == "observation" {
				t.Fatalf("%s from %s: %d, %v", kind, w[0], len(hits.Seqs), err)
			}
			recs, err := s.SyncRecordsAt(bg, "a", hits.Seqs[:min(200, len(hits.Seqs))])
			if err != nil || len(recs) != min(200, len(hits.Seqs)) {
				t.Fatalf("%s from %s: %d records, %v", kind, w[0], len(recs), err)
			}
		}
		if _, _, err := s.SyncHealthBefore(bg, st, "aws:1", w[1], scaleWindow); err != nil {
			t.Fatalf("health before %s: %v", w[1], err)
		}
		names, cut, err := s.SyncScopes(bg, st, w[0], w[1], 1000)
		if err != nil || cut || !slices.Equal(names, []string{"aws:0", "aws:1", "aws:2", "aws:3"}) {
			t.Fatalf("names from %s: %v, cut %v, %v", w[0], names, cut, err)
		}
	}
	if seqs, cut, err := s.SyncHealthBefore(bg, st, "aws:1", "2026-11-02T03:00:00Z", scaleWindow); err != nil || cut || len(seqs) == 0 {
		t.Fatalf("health: %d, cut %v, %v", len(seqs), cut, err)
	}

	// The plans, with no statistics of the index and with them.
	plan := func(name, index, sql string, args []any, most int) {
		t.Helper()
		tx, err := conn.Begin(bg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(bg) }()
		if _, err := tx.Exec(bg, syncPlannerSQL); err != nil {
			t.Fatal(err)
		}
		p := explain(t, conn, sql, args...)
		scans := planScan.FindAllStringSubmatch(p, -1)
		if len(scans) == 0 || len(planLed.FindAllString(p, -1)) != len(scans) || strings.Contains(p, "Seq Scan") || strings.Contains(p, "Sort") ||
			strings.Contains(p, "Bitmap") {
			t.Fatalf("%s is not a walk of indexes led by stream:\n%s", name, p)
		}
		if index != "" && (len(scans) != 1 || scans[0][1] != "clearance_sync_index_"+index) {
			t.Fatalf("%s does not read clearance_sync_index_%s:\n%s", name, index, p)
		}
		for _, m := range planRows.FindAllStringSubmatch(p, -1) {
			if n, _ := strconv.Atoi(m[1]); n > most+1 { // the window function looks one row ahead
				t.Fatalf("%s read %d rows, the bound is %d:\n%s", name, n, most, p)
			}
		}
	}
	for _, analyzed := range []bool{false, true} {
		if analyzed {
			run("ANALYZE clearance_sync_index")
		}
		for _, c := range queries {
			sql, args := syncSearchSQL(st, c.q)
			plan(c.name, c.index, sql, args, scaleWindow)
		}
		until := "2026-11-02T03:00:00Z"
		sql, args := syncScopesSQL(st, "2026-11-02T02:00:00Z", until, 1000)
		plan("names", "", sql, args, scaleWindow)
		sql, args = syncHealthSourcesSQL(st, "aws:1", until, 1000)
		plan("health sources", "", sql, args, scaleWindow)
		sql, args = syncHealthRowsSQL(st, "aws:1", until, []string{"src-0", "src-1", "src-2"}, []string{"", "", ""}, 1000)
		plan("health rows", "", sql, args, scaleWindow)
	}
}
