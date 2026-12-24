package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      []string // type/op/change of each statement
	}{
		{"create table", "CREATE TABLE t (id int);", []string{"table/create/create-table"}},
		{"drop table", "drop table if exists t cascade;", []string{"table/delete/drop-table"}},
		{"drop column", "ALTER TABLE t DROP COLUMN note;", []string{"table/update/drop-column"}},
		{"drop column without the word", "ALTER TABLE t DROP note;", []string{"table/update/drop-column"}},
		{"drop default is not a column drop", "ALTER TABLE t ALTER COLUMN a DROP DEFAULT, ALTER COLUMN b DROP NOT NULL;", []string{"table/update/alter-table"}},
		{"drop constraint is not a column drop", "ALTER TABLE t DROP CONSTRAINT t_pk;", []string{"table/update/alter-table"}},
		{"change a column's type", "ALTER TABLE t ALTER COLUMN a TYPE bigint;", []string{"table/update/rewrite-column"}},
		{"set data type", "ALTER TABLE t ALTER a SET DATA TYPE text;", []string{"table/update/rewrite-column"}},
		{"a column named type is not a rewrite", "ALTER TABLE t ADD COLUMN type text;", []string{"table/update/alter-table"}},
		{"index", "CREATE UNIQUE INDEX i ON t (a);", []string{"index/create/create-index"}},
		{"drop index", "DROP INDEX i;", []string{"index/delete/drop-index"}},
		{"grant", "GRANT SELECT ON t TO reader;", []string{"grant/create/grant"}},
		{"grant execute is a grant", "GRANT EXECUTE ON FUNCTION f() TO reader;", []string{"grant/create/grant"}},
		{"revoke", "REVOKE ALL ON t FROM reader;", []string{"grant/delete/revoke"}},
		{"role", "CREATE ROLE reader; ALTER ROLE reader LOGIN; DROP ROLE old;",
			[]string{"role/create/create-role", "role/update/alter-role", "role/delete/drop-role"}},
		{"data", "UPDATE t SET a = 1; DELETE FROM t; TRUNCATE t; INSERT INTO t VALUES (1);",
			[]string{"data/update/update", "data/delete/delete", "data/delete/truncate", "data/create/insert"}},
		{"a DO block is opaque", "DO $$ BEGIN DROP TABLE t; END $$;", []string{"data/update/opaque"}},
		{"a view is anything else", "CREATE OR REPLACE VIEW v AS SELECT 1;", []string{"other/create/statement"}},
		{"a function body is not read", "CREATE FUNCTION f() RETURNS int AS $body$ DROP TABLE t; $body$ LANGUAGE sql;", []string{"other/create/statement"}},
		{"comments and strings are not read", "-- DROP TABLE t;\n/* DROP TABLE t; /* nested */ DROP TABLE u; */ INSERT INTO t VALUES ('a; DROP TABLE t');",
			[]string{"data/create/insert"}},
		{"a quoted identifier", `CREATE TABLE "drop table" (a int);`, []string{"table/create/create-table"}},
		{"an empty file", "-- nothing\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, s := range Classify(tc.sql) {
				got = append(got, s.Type+"/"+s.Op+"/"+s.Change)
			}
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPendingReadsOnlyPendingMigrationsAndNeverTheConnection(t *testing.T) {
	dir := t.TempDir()
	write := func(name, sql string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(sql), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("V1__create.sql", "CREATE TABLE t (a int);")
	write("V2__index.sql", "CREATE INDEX i ON t (a); ALTER TABLE t DROP COLUMN a;")
	write("R__view.sql", "CREATE OR REPLACE VIEW v AS SELECT 1;")
	info := `{"url": "jdbc:postgresql://db/app?password=hunter2", "migrations": [
	  {"category": "Versioned", "version": "1", "description": "create", "state": "Success", "filepath": "/elsewhere/V1__create.sql"},
	  {"category": "Versioned", "version": "2", "description": "index", "state": "Pending", "filepath": "/ci/work/migrations/V2__index.sql"},
	  {"category": "Repeatable", "version": "", "description": "view", "state": "Pending", "filepath": "R__view.sql"}]}`
	out, err := Pending([]byte(info), dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range out.Statements {
		got = append(got, s.ID+" "+s.Type+"/"+s.Op+"/"+s.Change+" "+s.Migration)
	}
	want := []string{"V2:1 index/create/create-index V2", "V2:2 table/update/drop-column V2", "R__view:1 other/create/statement R__view"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want %v", got, want)
	}
	var b strings.Builder
	if err := out.Write(&b); err != nil || strings.Contains(b.String(), "hunter2") || strings.Contains(b.String(), "jdbc") {
		t.Fatalf("the output carries the connection: %v\n%s", err, b.String())
	}
	if _, err := Pending([]byte(`{"migrations": [{"category": "Versioned", "version": "9", "state": "Pending", "filepath": "V9__gone.sql"}]}`), dir); err == nil {
		t.Fatal("a pending migration whose file is missing was accepted")
	}
}
