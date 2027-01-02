package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/store/pg/chaingen"
)

var (
	createTableRx = regexp.MustCompile(`(?i)^CREATE TABLE (?:IF NOT EXISTS )?(\w+) ?\(`)
	createIndexRx = regexp.MustCompile(`(?i)^CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?(\w+) ON `)
	addColumnRx   = regexp.MustCompile(`(?i)^ALTER TABLE (\w+) ADD COLUMN (?:IF NOT EXISTS )?(\w+) [^,]+$`)
)

// withoutNewestRelease takes the migrations of the newest release that has one off the database: what is left is the
// schema of the release before. It returns how many migrations it left.
func withoutNewestRelease(t *testing.T, dsn string) int {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(context.Background(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	list := pg.Migrations()
	newest := list[len(list)-1].Release
	for len(list) > 1 && list[len(list)-1].Release == newest {
		m := list[len(list)-1]
		stmts := pg.Statements(m.DDL)
		slices.Reverse(stmts)
		for _, s := range stmts {
			if g := createTableRx.FindStringSubmatch(s); g != nil {
				exec("DROP TABLE " + g[1])
			} else if g := createIndexRx.FindStringSubmatch(s); g != nil {
				exec("DROP INDEX " + g[1])
			} else if g := addColumnRx.FindStringSubmatch(s); g != nil {
				exec("ALTER TABLE " + g[1] + " DROP COLUMN " + g[2])
			} else {
				t.Fatalf("migration %d (%s) has a statement that this test cannot take back; teach it: %s", m.Version, m.Name, s)
			}
		}
		exec("DELETE FROM clearance_schema WHERE version = $1", m.Version)
		list = list[:len(list)-1]
	}
	return len(list)
}

// schemaOf is every column and index of the database, and the number of migrations it has. It leaves out the indexes that
// the core builds in the background after it has started (pg.MapIndexes): how many of them exist is a matter of time.
func schemaOf(t *testing.T, dsn string) (shape []string, migrations int) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	later := make([]string, 0, len(pg.MapIndexes))
	for _, ix := range pg.MapIndexes {
		later = append(later, ix.Name)
	}
	rows, err := conn.Query(context.Background(), `SELECT 'column ' || table_name::text || '.' || column_name::text || ' ' || data_type::text FROM information_schema.columns WHERE table_schema = 'public'
UNION ALL SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname <> ALL($1) ORDER BY 1`, later)
	if err != nil {
		t.Fatal(err)
	}
	if shape, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM clearance_schema`).Scan(&migrations); err != nil {
		t.Fatal(err)
	}
	return shape, migrations
}

// A backup from before an upgrade is restored after it: restore verify of this release reads the schema of the release
// before, answers as it does on its own, and changes nothing but the marker. The core then starts on it and migrates it.
func TestRestoreVerifyOnTheSchemaOfTheReleaseBefore(t *testing.T) {
	for _, c := range []struct {
		name string
		lost int // records the witness cosigned and the backup does not hold
		code int
		want string
	}{
		{"at the witnessed head", 0, 0, "PASS:"},
		{"older than the witnessed head", 5, 1, "finding recorded as chain-suspect marker"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRestoreRig(t, 10)
			full, _ := schemaOf(t, r.dsn)
			cp, root := r.signed(r.hashes(10, 0))
			if c.lost > 0 {
				ahead, _ := r.signed(r.hashes(10, c.lost))
				r.witnessFirst(ahead)
			} else {
				cp = r.witnessFirst(cp)
			}
			r.hold(cp, root, 10)
			r.st.Close()
			left := withoutNewestRelease(t, r.dsn)
			before, n := schemaOf(t, r.dsn)
			if n != left || slices.Equal(before, full) {
				t.Fatalf("the database still has the newest schema: %d migrations, want %d", n, left)
			}

			code, out, errb := r.verify()
			if code != c.code || !strings.Contains(out, c.want) || !strings.Contains(out, "chain: ok 10 head ") {
				t.Fatalf("%d, want %d and %q\n%s%s", code, c.code, c.want, out, errb)
			}
			if after, n := schemaOf(t, r.dsn); n != left || !slices.Equal(after, before) {
				t.Fatalf("the check changed the schema: %d migrations, want %d\n%s", n, left, strings.Join(after, "\n"))
			}
			markers := min(c.lost, 1)
			if u, a := unclearedMarkers(t, r.dsn); u != markers || a != markers {
				t.Fatalf("markers: %d of %d, want %d", u, a, markers)
			}

			s, err := pg.Open(context.Background(), r.dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			if err != nil {
				t.Fatalf("the core does not start on the backup: %v", err)
			}
			defer s.Close()
			if after, n := schemaOf(t, r.dsn); n != len(pg.Migrations()) || !slices.Equal(after, full) {
				t.Fatalf("the core did not bring the schema to its own: %d migrations, want %d", n, len(pg.Migrations()))
			}
			suspect := s.ChainSuspect()
			_, err = chaingen.Append(context.Background(), s, 12)
			if got := fmt.Sprint(suspect != nil, err != nil); got != fmt.Sprint(c.lost > 0, c.lost > 0) {
				t.Fatalf("chain-suspect %+v, a write gives %v", suspect, err)
			}
		})
	}
}
