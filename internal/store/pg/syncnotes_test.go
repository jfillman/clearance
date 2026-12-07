package pg

import (
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// rows513 matches the actual row count in an EXPLAIN line (PostgreSQL 18 prints two decimals).
var rows513 = regexp.MustCompile(`rows=513(\.00)? `)

// explain is the plan of sql with the rows it actually read, on a table the planner has statistics for.
func explain(t *testing.T, conn *pgx.Conn, sql string, args ...any) string {
	t.Helper()
	rows, err := conn.Query(bg, "EXPLAIN (ANALYZE, BUFFERS OFF, COSTS OFF, TIMING OFF, SUMMARY OFF) "+sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var l string
		_ = rows.Scan(&l)
		b.WriteString(l + "\n")
	}
	return b.String()
}

// CF-3: the witness re-check's reads of a stream of 10,000 checkpoints and 10,000 attestations are backward range scans of the
// primary keys (stream, size) and (stream, n): no new index, and the rows read are the LIMIT, not the stream.
func TestSyncNotesAreBoundedReadsOfThePrimaryKeys(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	defer s.Close()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	for _, q := range []string{
		`INSERT INTO clearance_sync_streams (id, origin, vkeys, principals, binding, anchor_count, anchor_hash, anchor_frontier, head_count, head_hash, frontier)
		   VALUES ('s', 'o', '{}', '{}', 'checkpoint', 0, '` + syncverify.Genesis + `', '[]', 0, '` + syncverify.Genesis + `', '[]')`,
		`INSERT INTO clearance_sync_checkpoints (stream, size, root, note) SELECT 's', g * 2, repeat('0', 64), 'note ' || g FROM generate_series(1, 10000) g`,
		`INSERT INTO clearance_sync_attestations (stream, n, note, proof) SELECT 's', g * 2 - 1, 'note ' || g, '[]' FROM generate_series(1, 10000) g`,
		`ANALYZE clearance_sync_checkpoints`, `ANALYZE clearance_sync_attestations`,
	} {
		if _, err := conn.Exec(bg, q); err != nil {
			t.Fatal(err)
		}
	}

	c, a, err := s.SyncNoteCounts(bg, "s")
	if err != nil || c != 10000 || a != 10000 {
		t.Fatalf("counts %d, %d: %v", c, a, err)
	}
	for kind, want := range map[string][]int64{store.SyncNoteCheckpoint: {20000, 19998, 19996}, store.SyncNoteAttestation: {19999, 19997, 19995}} {
		got, err := s.SyncNotes(bg, "s", kind, 0, 1<<62, 3)
		if err != nil || len(got) != 3 {
			t.Fatalf("%s: %v %v", kind, got, err)
		}
		for i, n := range got {
			if n.Size != want[i] || n.Note == "" {
				t.Fatalf("%s: %+v", kind, got)
			}
		}
	}
	got, err := s.SyncNotes(bg, "s", store.SyncNoteCheckpoint, 10, 16, 50)
	if err != nil || len(got) != 4 || got[0].Size != 16 || got[3].Size != 10 {
		t.Fatalf("a range: %v %v", got, err)
	}
	if _, err := s.SyncNotes(bg, "s", "nope", 0, 1, 1); err == nil {
		t.Fatal("an unknown kind was read")
	}

	for _, c := range []struct{ name, sql, index string }{
		{"checkpoints", syncNotesCheckpointsSQL, "clearance_sync_checkpoints_pkey"},
		{"attestations", syncNotesAttestationsSQL, "clearance_sync_attestations_pkey"},
	} {
		p := explain(t, conn, c.sql, "s", int64(0), int64(1<<62), 513)
		t.Logf("%s:\n%s", c.name, p)
		if !strings.Contains(p, "Index Scan Backward using "+c.index) || strings.Contains(p, "Seq Scan") || strings.Contains(p, "Sort") {
			t.Fatalf("%s does not read the primary key backward:\n%s", c.name, p)
		}
		if !rows513.MatchString(p) {
			t.Fatalf("%s read more or fewer than the 513 rows asked for:\n%s", c.name, p)
		}
	}
	// The counts are the one part that is not bounded by the budget: an aggregate over the stream's primary-key entries that
	// returns one row and reads no note. The planner may choose a sequential scan on a table that holds one stream; with the
	// choice taken away the plan reads the key (a bitmap or index-only scan, by the table's visibility map).
	if _, err := conn.Exec(bg, "SET enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	p := explain(t, conn, `SELECT count(*) FROM clearance_sync_checkpoints WHERE stream = $1`, "s")
	t.Logf("count:\n%s", p)
	if !strings.Contains(p, "clearance_sync_checkpoints_pkey") || strings.Contains(p, "Seq Scan") {
		t.Fatalf("the count cannot use the primary key:\n%s", p)
	}
}
