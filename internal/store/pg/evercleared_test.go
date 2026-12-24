package pg

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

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
	prev, err := Open(bg, dsn, Options{VerifyBatch: 3, Migrations: migrations[:6]})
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

func unset(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.pool.QueryRow(bg, "SELECT count(*) FROM clearance_changes WHERE ever_cleared IS NULL").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
