package server_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// A long id from POST /v1/records, which accepts 4 KiB of a session or task id and caps no member of its objects. The
// ids that are index keys do not fit a btree entry past about 2700 bytes: Postgres refuses the insert with SQLSTATE
// 54000, and the caller gets a 400 that names the field. A refused write leaves no record, the next ordinary write and
// batch succeed and the chain verifies.
//
// The call needs a registered provider's own token (CLEARANCE_PROVIDERS: a principal of a provider whose kinds include
// the record's, here autopilot-gateway's and session.open). No other caller gets as far as the ids.

// incompressible is n characters of base64 of seeded random bytes: the same on every run, and nothing for Postgres to
// compress away, as a repeated character would be.
func incompressible(n int) string {
	var seed [32]byte
	copy(seed[:], "clearance long ids")
	b := make([]byte, n)
	_, _ = rand.NewChaCha8(seed).Read(b)
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

// idIndexes are the indexes over a session or task id that are built in the background.
var idIndexes = func() (out []string) {
	for _, ix := range pg.MapIndexes {
		if strings.Contains(ix.DDL, "record->>'session'") || strings.Contains(ix.DDL, "record->>'task_id'") {
			out = append(out, ix.Name)
		}
	}
	return out
}()

// indexStates is the state of each index the core builds in the background: valid, invalid or absent.
func indexStates(t *testing.T, conn *pgx.Conn) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, ix := range pg.MapIndexes {
		n := ix.Name
		var valid bool
		err := conn.QueryRow(context.Background(), "SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = $1", n).Scan(&valid)
		switch {
		case err == pgx.ErrNoRows:
			out[n] = "absent"
		case err != nil:
			t.Fatal(err)
		case valid:
			out[n] = "valid"
		default:
			out[n] = "invalid"
		}
	}
	return out
}

// waitForIndexes waits until every one of them is valid, or the core has said that its build failed. All of them, not only
// those over an id: a build that is still running deadlocks with the DROP INDEX of a test.
func waitForIndexes(t *testing.T, conn *pgx.Conn, log *syncBuffer) map[string]string {
	t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		st, settled := indexStates(t, conn), true
		for n, v := range st {
			settled = settled && (v == "valid" || strings.Contains(log.String(), `build failed; retried at the next start" index=`+n+" "))
		}
		if settled {
			return st
		}
	}
	t.Fatalf("the index build has not settled: %v\n%.2000s", indexStates(t, conn), log.String())
	return nil
}

func sessionOpened(session, task string) map[string]any {
	return map[string]any{"provider": "autopilot-gateway", "kind": "session.open", "record": map[string]any{"session": session, "task_id": task,
		"principal": "autopilot-runs/x", "agent": "x", "result": "opened", "decision": "allow"}}
}

// errorLines are the log's error lines, each cut to a readable length.
func errorLines(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "level=ERROR") {
			out = append(out, fmt.Sprintf("%.500s", l))
		}
	}
	return strings.Join(out, "\n")
}

// postLong posts one record and checks what must hold after it: a 200 and one record when field is "", else a 400 that
// says field (or, when the database names none, just "an identifier") is too long to index, and no record. Then the next
// ordinary write succeeds and the chain verifies.
func postLong(t *testing.T, f *fixture, log *syncBuffer, name, token string, body map[string]any, field string) {
	t.Helper()
	before, logged := len(f.records()), len(log.String())
	a := f.do("POST", "/v1/records", token, body)
	wrote := len(f.records()) - before
	t.Logf("%s: status %d, body %.300v, %d record(s) written\n%s", name, a.status, a.body, wrote, errorLines(log.String()[logged:]))
	status, records := 200, 1
	if field != "" {
		status, records = 400, 0
		if said, _ := a.body["error"].(string); said != field+" is too long to index" {
			t.Errorf("%s: %.300q", name, said)
		}
	}
	if a.status != status || wrote != records {
		t.Errorf("%s: status %d and %d record(s) written, want %d and %d", name, a.status, wrote, status, records)
	}
	if n := f.do("POST", "/v1/records", gw, sessionOpened("s-next", "t-next")); n.status != 200 {
		t.Errorf("%s: the next ordinary write: %d %v", name, n.status, n.body)
	}
	if ok, bad := evidence.Verify(f.records()); !ok {
		t.Errorf("%s: the chain breaks at %d", name, bad)
	}
}

// with is session.open's body with one more member (or one replaced).
func with(k string, v any) map[string]any {
	b := sessionOpened("s-w", "t-w")
	b["record"].(map[string]any)[k] = v
	return b
}

// The code and the index's name, from the server itself: they are what the store maps (internal/store/pg idTooLong).
func TestPostgresRefusesALongIndexKeyWith54000(t *testing.T) {
	conn := pgConn(t, pgDSN(t))
	ctx := context.Background()
	for _, q := range []string{"CREATE TEMP TABLE long_ids (v text)", "CREATE INDEX long_ids_v ON long_ids (v)"} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{4096, 100000} {
		_, err := conn.Exec(ctx, "INSERT INTO long_ids VALUES ($1)", incompressible(n))
		var pe *pgconn.PgError
		if !errors.As(err, &pe) {
			t.Fatalf("%d bytes: %v", n, err)
		}
		t.Logf("%d bytes: SQLSTATE %s, constraint %q, %s: %s", n, pe.Code, pe.ConstraintName, pe.File, pe.Message)
		if pe.Code != "54000" || pe.ConstraintName != "long_ids_v" && pe.File != "indextuple.c" {
			t.Errorf("%d bytes: SQLSTATE %s, constraint %q, %s: %s", n, pe.Code, pe.ConstraintName, pe.File, pe.Message)
		}
	}
}

func TestLongRecordIDsOnPostgres(t *testing.T) {
	dsn := pgDSN(t)
	f, log := loggedFixture(t, config(t, dsn))
	t.Logf("indexes: %v", waitForIndexes(t, pgConn(t, dsn), log))
	if a := f.do("POST", "/v1/records", ci, sessionOpened(incompressible(4096), "t-1")); a.status != 403 || len(f.records()) != 0 {
		t.Errorf("a caller that is no provider: status %d, %d records", a.status, len(f.records()))
	}
	for _, n := range []int{256, 2000, 2600, 2800, 4096} {
		long, session, task := incompressible(n), "", ""
		if n > 2700 {
			session, task = "session", "task_id"
		}
		postLong(t, f, log, fmt.Sprintf("session of %d bytes", n), gw, sessionOpened(long, "t-1"), session)
		postLong(t, f, log, fmt.Sprintf("task_id of %d bytes", n), gw, sessionOpened("s-1", long), task)
	}
	long := incompressible(4096)
	postLong(t, f, log, "source.event_id", gw, with("source", map[string]any{"name": "gw", "event_id": long}), "source.event_id")
	postLong(t, f, log, "principal", gw, with("principal", "app:"+long[4:]), "principal")
	postLong(t, f, log, "effect.repo", gw, with("effect", map[string]any{"repo": long, "pr": 1}), "effect.repo or effect.pr")
	postLong(t, f, log, "change.id", "hangar-prod/argocd/argocd-agent", map[string]any{"provider": "argo-gate", "kind": "deploy.outcome",
		"record": map[string]any{"app": "a", "target": "t", "outcome": map[string]any{}, "change": map[string]any{"id": long}}}, "change.id")
	// Too big for a page as well as for a btree entry: the database may name no index, and the answer then names no field.
	before := len(f.records())
	a := f.do("POST", "/v1/records", gw, with("source", map[string]any{"name": "gw", "event_id": incompressible(100000)}))
	said, _ := a.body["error"].(string)
	t.Logf("source.event_id of 100000 bytes: %d %q", a.status, said)
	if a.status != 400 || !strings.HasSuffix(said, " is too long to index") || len(said) > 100 || len(f.records()) != before {
		t.Errorf("status %d, %.200q, %d record(s) written", a.status, said, len(f.records())-before)
	}
	f.do("POST", "/v1/records", gw, sessionOpened("s-next", "t-next")).want(t, 200, "")
	// A repeated character compresses to fit: what a test with one would have seen.
	postLong(t, f, log, "session of 4096 repeated bytes", gw, sessionOpened(strings.Repeat("a", 4096), "t-1"), "")
	if strings.Contains(log.String(), long[:64]) {
		t.Error("the log quotes the id")
	}
}

// writeLong posts a session.open with the ids and reports the answer, for the states of the indexes in which it may be
// either: a refused write leaves no record, an accepted one leaves one, and the next ordinary write succeeds.
func writeLong(t *testing.T, f *fixture, log *syncBuffer, name, session, task string) (status int) {
	t.Helper()
	before, logged := len(f.records()), len(log.String())
	a := f.do("POST", "/v1/records", gw, sessionOpened(session, task))
	wrote := len(f.records()) - before
	t.Logf("%s: status %d, body %.300v, %d record(s) written\n%s", name, a.status, a.body, wrote, errorLines(log.String()[logged:]))
	if want := map[bool]int{true: 1, false: 0}[a.status == 200]; wrote != want {
		t.Errorf("%s: status %d and %d record(s) written", name, a.status, wrote)
	}
	if n := f.do("POST", "/v1/records", gw, sessionOpened("s-next", "t-next")); n.status != 200 {
		t.Errorf("%s: the next ordinary write: %d %v", name, n.status, n.body)
	}
	if ok, bad := evidence.Verify(f.records()); !ok {
		t.Errorf("%s: the chain breaks at %d", name, bad)
	}
	return a.status
}

// The indexes are built in the background, so a record can be stored before its index is there. The next start builds it.
func TestALongRecordIDStoredBeforeItsIndexOnPostgres(t *testing.T) {
	dsn := pgDSN(t)
	conn := pgConn(t, dsn)
	f, log := loggedFixture(t, config(t, dsn))
	waitForIndexes(t, conn, log)
	for _, n := range idIndexes {
		if _, err := conn.Exec(context.Background(), "DROP INDEX "+n); err != nil {
			t.Fatal(err)
		}
	}
	long := incompressible(4096)
	if st := writeLong(t, f, log, "4096 bytes, no index yet", long, long); st != 200 {
		t.Fatalf("status %d with no index to refuse it", st)
	}
	f.core.Close()

	again := &syncBuffer{}
	c, err := core.Build(context.Background(), config(t, dsn), nil, slog.New(slog.NewTextHandler(again, nil)))
	if err != nil {
		t.Fatalf("the core does not start again: %v", err)
	}
	t.Cleanup(c.Close)
	srv := httptest.NewServer(sizedHandler(t, c, c.Server.Handler()))
	t.Cleanup(srv.Close)
	g := &fixture{t: t, core: c, srv: srv}
	t.Logf("indexes after the next start: %v\n%s", waitForIndexes(t, conn, again), errorLines(again.String()))
	writeLong(t, g, again, "4096 bytes, after the next start", long, long)
}

// A batch on each sync route that holds one such record. Mirrored records have their own table, with no index on an id.
func TestLongRecordIDsInASyncBatchOnPostgres(t *testing.T) {
	dsn := pgDSN(t)
	l := newStreamLab(t, dsn, nil)
	conn := pgConn(t, dsn)
	waitForIndexes(t, conn, &syncBuffer{})
	long := incompressible(4096)
	// A write the database refuses first: the batches after it still land.
	l.do("POST", "/v1/records", gw, sessionOpened(long, "t-1")).want(t, 400, "session is too long to index")

	src := newSender(t, "lab-log").grow(1, "lab")
	head := evidence.Checkpoint{Count: 1, Head: src.recs[0]["hash"].(string)}
	rec, _, err := evidence.Seal(head, map[string]any{"ts": "2026-11-01T11:00:00Z", "tool": "session.open", "session": long, "task_id": long}, senderWriter)
	if err != nil {
		t.Fatal(err)
	}
	src.recs = append(src.recs, rec)
	src.grow(2, "lab")
	l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
	a := l.push("lab", src.batch("lab", 0, 3, 3))
	t.Logf("mirrored batch of 3, the second with ids of 4096 bytes: %d %.400s; the stream holds %d", a.status, a.raw, l.stream("lab").HeadCount)
	if got := l.stream("lab").HeadCount; (a.status == 200) != (got == 3) || got != 0 && got != 3 {
		t.Errorf("status %d and %d of 3 records stored", a.status, got)
	}
	from := int(l.stream("lab").HeadCount)
	if n := l.push("lab", src.batch("lab", from, 4, 4)); n.status != 200 {
		t.Errorf("the next mirrored batch: %d %.400s", n.status, n.raw)
	} else {
		t.Logf("the next mirrored batch: 200; the stream holds %d", l.stream("lab").HeadCount)
		l.verifyOK("lab")
	}

	// An audit.event has no session or task id: its record takes only the fields of its format.
	entries := batch(3, "long")
	entries[1].(map[string]any)["record"].(map[string]any)["session"] = long
	before := len(l.records())
	e := l.post(appender, map[string]any{"provider": provName, "entries": entries})
	t.Logf("entries batch of 3, the second with a session of 4096 bytes: %d %.600s; %d record(s) written", e.status, e.raw, len(l.records())-before)
	if n := l.post(appender, map[string]any{"provider": provName, "entries": batch(2, "after")}); n.status != 200 {
		t.Errorf("the next entries batch: %d %.400s", n.status, n.raw)
	} else {
		t.Log("the next entries batch: 200")
	}
	l.chainOK()
}
