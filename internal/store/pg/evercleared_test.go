package pg

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// CF-45: the changes a core of the release before wrote get ever_cleared from the background backfill, in batches each
// bounded by the batch size (so a table of any size is done in statements that each fit the statement timeout), from the
// row's state and the chain's deploy.clear records. A failed batch is retried at half the size; one of a single row that
// fails stops the backfill, and the next start goes on. Until a row is backfilled LatestModel reads the chain for it, and
// gives the same answer before and after.
func TestEverClearedIsBackfilledInBatches(t *testing.T) {
	dsn := newDB(t)
	// The release before: no ever_cleared column, rows written without it.
	prev, err := Open(bg, dsn, Options{VerifyBatch: 3, Migrations: beforeEverCleared(t)})
	if err != nil {
		t.Fatal(err)
	}
	<-prev.build.done
	const n = 23
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	want := map[string]bool{}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("ch-%02d", i)
		if err := prev.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "deploy.request", "target": "org/repo@" + id,
				"change": map[string]any{"id": id, "app": "a", "env": "prod", "cluster": "c1", "state": "holding"},
				"serving_models": []any{map[string]any{"apiVersion": "serving.kserve.io/v1beta1", "kind": "InferenceService", "namespace": "ns", "name": "llm",
					"values": []any{map[string]any{"field": "/spec/predictor/model/storageUri", "value": id}}}}}, storetest.Writer)
			if err != nil {
				return err
			}
			state := ""
			switch i % 4 {
			case 0: // cleared now
				state, want[id] = store.StateCleared, true
			case 1: // cleared, then superseded: the chain's clear says so
				state, want[id] = "superseded", true
				_, err = tx.Append(bg, store.Event{"tool": "deploy.clear", "change": map[string]any{"id": id, "state": store.StateCleared}}, storetest.Writer)
			case 2: // one of several people cleared it, then it was superseded holding
				state, want[id] = "superseded", false
				_, err = tx.Append(bg, store.Event{"tool": "deploy.clear", "change": map[string]any{"id": id, "state": "holding"}}, storetest.Writer)
			case 3: // held, then denied
				state, want[id] = "denied", false
			}
			if err != nil {
				return err
			}
			return tx.PutChange(bg, store.Change{ID: id, App: "a", Env: "prod", State: state, Repo: "org/repo", Head: id,
				ExpiresAt: expires, Record: []byte(`{}`)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	prev.Close()
	llm := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "llm"}
	// ch-22 (held, one person's clear) never ran; ch-21 (cleared, superseded) did.
	const ran = "ch-21"

	// This release, with a backfill whose every batch fails: it halves the batch down to one row, then stops.
	var mu sync.Mutex
	var sizes []int
	failing, err := Open(bg, dsn, Options{VerifyBatch: 3, backfillBatch: 4, backfillHook: func(size int) error {
		mu.Lock()
		defer mu.Unlock()
		sizes = append(sizes, size)
		return fmt.Errorf("statement timeout (test)")
	}})
	if err != nil {
		t.Fatal(err)
	}
	<-failing.build.done
	<-failing.fill.done
	mu.Lock()
	if !slices.Equal(sizes, []int{4, 2, 1}) {
		t.Fatalf("a failing batch is retried at half the size until one row: %v", sizes)
	}
	mu.Unlock()
	if got := unset(t, failing); got != n {
		t.Fatalf("rows not backfilled: %d, want %d", got, n)
	}
	if got, err := failing.LatestModel(bg, "a", "prod", "c1", llm, ""); err != nil || got["change"].(map[string]any)["id"] != ran {
		t.Fatalf("before the backfill: %v, %v", got, err)
	}
	failing.Close()

	// The next start backfills every row, in batches of at most 4.
	sizes = nil
	s, err := Open(bg, dsn, Options{VerifyBatch: 3, backfillBatch: 4, backfillHook: func(size int) error {
		mu.Lock()
		defer mu.Unlock()
		sizes = append(sizes, size)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	<-s.build.done
	<-s.fill.done
	mu.Lock()
	// ceil(23/4) = 6 batches that set rows, and one that finds none left
	if len(sizes) != (n+3)/4+1 || slices.Max(sizes) != 4 {
		t.Fatalf("batches: %v", sizes)
	}
	mu.Unlock()
	if got := unset(t, s); got != 0 {
		t.Fatalf("rows left unset: %d", got)
	}
	rows, err := s.pool.Query(bg, "SELECT id, ever_cleared FROM clearance_changes")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for rows.Next() {
		var id string
		var v bool
		if err := rows.Scan(&id, &v); err != nil {
			t.Fatal(err)
		}
		got[id] = v
	}
	if rows.Err() != nil || len(got) != n {
		t.Fatalf("%v %v", got, rows.Err())
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: ever_cleared %v, want %v", id, got[id], w)
		}
	}
	if got, err := s.LatestModel(bg, "a", "prod", "c1", llm, ""); err != nil || got["change"].(map[string]any)["id"] != ran {
		t.Fatalf("after the backfill: %v, %v", got, err)
	}
	// A backfilled row moves on as any other: a held change that clears now counts, and stays so when superseded.
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, st := range []string{store.StateCleared, "superseded"} {
			if err := tx.PutChange(bg, store.Change{ID: "ch-22", App: "a", Env: "prod", State: st, Repo: "org/repo", Head: "ch-22", ExpiresAt: expires, Record: []byte(`{}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LatestModel(bg, "a", "prod", "c1", llm, ""); err != nil || got["change"].(map[string]any)["id"] != "ch-22" {
		t.Fatalf("cleared after the backfill: %v, %v", got, err)
	}
}

// beforeEverCleared is the migration list of a core that does not know ever_cleared: every migration before the one that
// adds it, found by name, so the list stays right when that migration is renumbered.
func beforeEverCleared(t *testing.T) []Migration {
	t.Helper()
	i := slices.IndexFunc(migrations, func(m Migration) bool { return m.Name == everClearedMigration })
	if i < 1 {
		t.Fatalf("no migration %s after the first", everClearedMigration)
	}
	return migrations[:i:i]
}

func unset(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.pool.QueryRow(bg, "SELECT count(*) FROM clearance_changes WHERE ever_cleared IS NULL").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// CF-45, a table too large for one statement: under a short, real statement_timeout the server cancels a backfill of every
// row at once (57014), and the core's own backfill, with its default batch and that same timeout, sets every row.
func TestTheBackfillFinishesOnATableOneStatementCannot(t *testing.T) {
	const rows, timeout = 200_000, 400 * time.Millisecond
	pause := backfillPause
	backfillPause = 0 // hundreds of batches: the pause is for a live core, not for this test
	t.Cleanup(func() { backfillPause = pause })
	dsn := newDB(t)
	prev, err := Open(bg, dsn, Options{VerifyBatch: 3, Migrations: beforeEverCleared(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prev.Close)
	<-prev.build.done
	// Every fourth row is cleared; three of the superseded ones were, and only the chain says so.
	exec(t, dsn, fmt.Sprintf(`INSERT INTO clearance_changes (id, app, env, state, repo, pr, head, expires_at, record)
SELECT 'big-' || lpad(i::text, 7, '0'), 'a', 'prod', CASE WHEN i %% 4 = 0 THEN 'cleared' ELSE 'superseded' END, 'org/repo', 0, i::text, now(), '{}'::jsonb
FROM generate_series(1, %d) AS i`, rows))
	onChain := []string{"big-0000001", "big-0100001", "big-0199999"}
	if err := prev.Atomic(bg, func(tx store.Tx) error {
		for _, id := range onChain {
			if _, err := tx.Append(bg, store.Event{"tool": "deploy.clear", "change": map[string]any{"id": id, "state": store.StateCleared}}, storetest.Writer); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	prev.Close()

	// The column exists, and the background backfill is held off, so one statement can be tried on every row.
	held, err := Open(bg, dsn, Options{VerifyBatch: 3, StatementTimeout: timeout, backfillHook: func(int) error { return errors.New("held off (test)") }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(held.Close)
	<-held.build.done
	<-held.fill.done
	_, err = held.pool.Exec(bg, backfillEverClearedSQL, rows)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "57014" {
		t.Fatalf("one statement for %d rows must hit the %s statement timeout: %v", rows, timeout, err)
	}
	held.Close()

	var mu sync.Mutex
	batches := 0
	s, err := Open(bg, dsn, Options{VerifyBatch: 3, StatementTimeout: timeout, backfillHook: func(int) error {
		mu.Lock()
		defer mu.Unlock()
		batches++
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	<-s.build.done
	select {
	case <-s.fill.done:
	case <-time.After(2 * time.Minute):
		t.Fatal("the backfill did not finish")
	}
	s.Close()
	mu.Lock()
	defer mu.Unlock()
	if batches < rows/defaultBackfillBatch {
		t.Fatalf("%d batches for %d rows", batches, rows)
	}
	// counted on a connection with the default timeout: this read is the test's, not the core's
	r, err := OpenReader(bg, dsn, Options{StatementTimeout: time.Minute, CallTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var left, ran, chain int
	if err := r.pool.QueryRow(bg, `SELECT count(*) FILTER (WHERE ever_cleared IS NULL), count(*) FILTER (WHERE ever_cleared),
count(*) FILTER (WHERE ever_cleared AND id = ANY($1)) FROM clearance_changes`, onChain).Scan(&left, &ran, &chain); err != nil {
		t.Fatal(err)
	}
	if left != 0 || ran != rows/4+len(onChain) || chain != len(onChain) {
		t.Fatalf("unset %d, ever cleared %d (%d of them from the chain)", left, ran, chain)
	}
}

// CF-45, a rollback and a return: this release writes a held change (ever_cleared false), the release before clears it
// without touching the column, and this release comes back. The change ran, so it is named while it is cleared, and
// still is once a newer head supersedes it.
func TestAChangeClearedByTheReleaseBeforeCountsOnReturn(t *testing.T) {
	dsn := newDB(t)
	at := func(list []Migration) *Store {
		t.Helper()
		s, err := Open(bg, dsn, Options{VerifyBatch: 3, Migrations: list})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		<-s.build.done
		if s.fill.done != nil {
			<-s.fill.done
		}
		return s
	}
	put := func(s *Store, id, state string) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			return tx.PutChange(bg, store.Change{ID: id, App: "a", Env: "prod", State: state, Repo: "org/repo", Head: id,
				ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Record: []byte(`{}`)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	s := at(nil)
	for _, id := range []string{"v2", "v3"} {
		if err := s.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "deploy.request", "target": "org/repo@" + id,
				"change": map[string]any{"id": id, "app": "a", "env": "prod", "cluster": "c1", "state": "holding"},
				"serving_models": []any{map[string]any{"apiVersion": "serving.kserve.io/v1beta1", "kind": "InferenceService", "namespace": "ns", "name": "llm",
					"values": []any{map[string]any{"field": "/spec/predictor/model/storageUri", "value": id}}}}}, storetest.Writer)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(s, "v2", store.StateCleared)
	put(s, "v3", "holding")
	llm := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "llm"}
	named := func(s *Store, want string) {
		t.Helper()
		if got, err := s.LatestModel(bg, "a", "prod", "c1", llm, ""); err != nil || got["change"].(map[string]any)["id"] != want {
			t.Fatalf("want %s: %v, %v", want, got, err)
		}
	}
	named(s, "v2")
	s.Close()
	prev := at(beforeEverCleared(t))
	put(prev, "v3", store.StateCleared)
	prev.Close()
	back := at(nil)
	var flag *bool
	if err := back.pool.QueryRow(bg, "SELECT ever_cleared FROM clearance_changes WHERE id = 'v3'").Scan(&flag); err != nil || flag == nil || *flag {
		t.Fatalf("the release before left the column alone, so it is still false: %v %v", flag, err)
	}
	named(back, "v3")
	put(back, "v3", "superseded")
	named(back, "v3")
}
