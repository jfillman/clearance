package pg

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
)

// The statements of release 0.76.0 on clearance_sync_streams: they name their columns.
const (
	before7Select = `SELECT id, origin, vkeys, principals, binding, anchor_count, anchor_hash, anchor_frontier, head_count, head_hash,
  frontier, attested_count, diverged, created_at FROM clearance_sync_streams WHERE id = $1 FOR UPDATE`
	before7Insert = `INSERT INTO clearance_sync_streams (id, origin, vkeys, principals, binding, anchor_count, anchor_hash,
  anchor_frontier, head_count, head_hash, frontier) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $6, $7, $8)`
	before7Replace = `UPDATE clearance_sync_streams SET vkeys = $2, principals = $3 WHERE id = $1`
)

// Migration 7 both ways (SC-12): a stream of before it has no readers, a reader of the database older than it reads a
// stream with none, and the previous release's statements work on the new schema and leave the column alone.
func TestSyncReadersOlderAndNewer(t *testing.T) {
	ctx := context.Background()
	dsn := newDB(t)
	old, err := openAt(t, dsn, "0.76.0", migrations[:6]...)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	genesis := "0000000000000000000000000000000000000000000000000000000000000000"
	insert := func(id string) {
		t.Helper()
		if _, err := conn.Exec(ctx, before7Insert, id, "log", []string{}, []string{"a"}, "none", 0, genesis, []string{}); err != nil {
			t.Fatal(err)
		}
	}
	insert("s")

	rd, err := OpenReader(ctx, dsn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	read := func(id string) store.SyncStream {
		t.Helper()
		st, err := rd.SyncStream(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := read("s"); st.Readers != nil || !slices.Equal(st.Principals, []string{"a"}) {
		t.Fatalf("without the column: %+v", st)
	}
	if recs, err := rd.SyncRecords(ctx, "s", 0, 10); err != nil || len(recs) != 0 {
		t.Fatalf("records without the column: %v %v", recs, err)
	}

	st, err := Open(ctx, dsn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := read("s"); got.Readers != nil {
		t.Fatalf("a stream of before the migration has readers: %+v", got)
	}
	replace := func(readers []string) {
		t.Helper()
		if err := st.Atomic(ctx, func(tx store.Tx) error {
			return tx.(store.SyncWriter).ReplaceSyncRegistration(ctx, "s", nil, []string{"a"}, readers)
		}); err != nil {
			t.Fatal(err)
		}
	}
	replace([]string{"r/*"})
	if got := read("s"); !slices.Equal(got.Readers, []string{"r/*"}) {
		t.Fatalf("readers: %+v", got)
	}
	if _, err := conn.Exec(ctx, before7Replace, "s", []string{}, []string{"b"}); err != nil {
		t.Fatal(err)
	}
	insert("t")
	for _, id := range []string{"s", "t"} {
		rows, err := conn.Query(ctx, before7Select, id)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			n++
		}
		if rows.Err() != nil || n != 1 {
			t.Fatalf("the previous release's read of %s: %d %v", id, n, rows.Err())
		}
	}
	if got := read("s"); !slices.Equal(got.Readers, []string{"r/*"}) || !slices.Equal(got.Principals, []string{"b"}) {
		t.Fatalf("after the previous release's update: %+v", got)
	}
	replace([]string{})
	var isNull bool
	if err := conn.QueryRow(ctx, `SELECT readers IS NULL FROM clearance_sync_streams WHERE id = 's'`).Scan(&isNull); err != nil || !isNull {
		t.Fatalf("no readers is NULL: %v %v", isNull, err)
	}
}
