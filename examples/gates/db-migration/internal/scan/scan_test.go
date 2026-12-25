package scan

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func kinds(sql string) string {
	var got []string
	for _, s := range Classify(sql) {
		got = append(got, s.Type+"/"+s.Op+"/"+s.Change)
	}
	return strings.Join(got, " ")
}

const (
	unrecognised = "unknown/update/unrecognised"
	opaque       = "unknown/update/opaque"
	newTable     = "table/create/create-table"
	dropTable    = "table/delete/drop-table"
	insert       = "data/create/insert"
)

func TestClassify(t *testing.T) {
	for _, tc := range []struct{ name, sql, want string }{
		// ---- the harmless list: tier 1 ----
		{"create table", "CREATE TABLE IF NOT EXISTS s.t (id bigserial PRIMARY KEY, n text DEFAULT now());", newTable},
		{"add column", "ALTER TABLE t ADD COLUMN a text, ADD b numeric(10,2) NOT NULL DEFAULT 0, ADD c timestamp with time zone NULL;", "table/update/add-column"},
		{"add column, literal default", "ALTER TABLE t ADD COLUMN a text NOT NULL DEFAULT 'x';", "table/update/add-column"},
		{"new view", "CREATE VIEW v AS SELECT 1;", "other/create/create-view"},
		{"insert literals", "INSERT INTO t (a, b) VALUES (1, 'x'), (-2, NULL);", insert},
		{"comment", "COMMENT ON TABLE t IS 'people';", "other/create/comment"},
		{"sequence", "CREATE SEQUENCE s START WITH 10 INCREMENT BY 1;", "other/create/create-sequence"},
		{"schema", "CREATE SCHEMA IF NOT EXISTS s;", "other/create/create-schema"},

		// ---- indexes: tier 2 ----
		{"index", "CREATE UNIQUE INDEX i ON t (a);", "index/create/create-index"},
		{"drop index", "DROP INDEX i;", "index/delete/drop-index"},
		{"drop index cascade", "DROP INDEX i CASCADE;", unrecognised},

		// ---- destructive and privileged ----
		{"drop table", "drop table if exists t cascade;", dropTable},
		{"drop column", "ALTER TABLE t DROP COLUMN note;", "table/update/drop-column"},
		{"drop column without the word", `ALTER TABLE t DROP "note";`, "table/update/drop-column"},
		{"change a column's type", "ALTER TABLE t ALTER COLUMN a TYPE bigint;", "table/update/rewrite-column"},
		{"set data type", "ALTER TABLE t ALTER a SET DATA TYPE text;", "table/update/rewrite-column"},
		{"rows", "UPDATE t SET a = 1; DELETE FROM t; TRUNCATE t;", "data/update/update data/delete/delete data/delete/truncate"},
		{"a DO block", "DO $$ BEGIN DROP TABLE t; END $$;", "data/update/opaque"},
		{"grants", "GRANT SELECT ON t TO r; GRANT EXECUTE ON FUNCTION f() TO r; REVOKE ALL ON t FROM r;",
			"grant/create/grant grant/create/grant grant/delete/revoke"},
		{"roles", "CREATE ROLE r; ALTER ROLE r LOGIN; DROP ROLE o;", "role/create/create-role role/update/alter-role role/delete/drop-role"},

		// ---- rewrites the review names: never tier 1 ----
		{"volatile default", "ALTER TABLE t ADD COLUMN a uuid DEFAULT gen_random_uuid();", "table/update/rewrite-table"},
		{"default that is a call after a literal", "ALTER TABLE t ADD a text DEFAULT 'x' || f();", "table/update/rewrite-table"},
		{"serial column", "ALTER TABLE t ADD COLUMN a bigserial;", unrecognised},
		{"column of a user type", "ALTER TABLE t ADD COLUMN a my_domain;", unrecognised},
		{"set logged", "ALTER TABLE t SET LOGGED;", "table/update/rewrite-table"},
		{"set unlogged", "ALTER TABLE t SET UNLOGGED;", "table/update/rewrite-table"},
		{"vacuum full", "VACUUM FULL t; VACUUM (FULL, ANALYZE) t;", "table/update/rewrite-table table/update/rewrite-table"},
		{"cluster", "CLUSTER t USING i;", "table/update/rewrite-table"},
		{"owner to", "ALTER TABLE t OWNER TO r; ALTER VIEW v OWNER TO r;", "grant/update/change-owner grant/update/change-owner"},
		{"disable row security", "ALTER TABLE t DISABLE ROW LEVEL SECURITY;", "grant/update/disable-row-security"},
		{"no force row security", "ALTER TABLE t NO FORCE ROW LEVEL SECURITY;", "grant/update/disable-row-security"},

		// ---- everything else is unrecognised: tier 3 ----
		{"drop owned", "DROP OWNED BY r;", unrecognised},
		{"drop type cascade", "DROP TYPE mood CASCADE;", unrecognised},
		{"with delete", "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d;", unrecognised},
		{"merge", "MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN DELETE;", unrecognised},
		{"call", "CALL purge();", unrecognised},
		{"copy from program", "COPY t FROM PROGRAM 'rm -rf /';", unrecognised},
		{"create function", "CREATE FUNCTION f() RETURNS int AS $body$ DROP TABLE t; $body$ LANGUAGE sql;", unrecognised},
		{"select a function", "SELECT purge();", unrecognised},
		{"insert from a select", "INSERT INTO t SELECT purge();", unrecognised},
		{"insert that calls", "INSERT INTO t VALUES (purge());", unrecognised},
		{"insert on conflict", "INSERT INTO t VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2;", unrecognised},
		{"create table as", "CREATE TABLE u AS SELECT purge();", unrecognised},
		{"replace a view", "CREATE OR REPLACE VIEW v AS SELECT 1;", unrecognised},
		{"add a constraint", "ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0);", unrecognised},
		{"drop constraint", "ALTER TABLE t DROP CONSTRAINT t_pk;", unrecognised},
		{"add column then something", "ALTER TABLE t ADD a text, ENABLE TRIGGER x;", unrecognised},
		{"a non-ascii look-alike", "\u017fELECT 1;", unrecognised},

		// ---- the hiding tricks: the later statement is still seen ----
		{"E string", `SELECT E'\''; DROP TABLE t; SELECT E'\'';`, unrecognised + " " + dropTable + " " + unrecognised},
		{"E string, doubled backslash", `INSERT INTO t VALUES (E'\\'); DROP TABLE t;`, insert + " " + dropTable},
		{"$ in an identifier", "CREATE TABLE a$b$ (id int); DROP TABLE t;", newTable + " " + dropTable},
		{"$$ inside an identifier", "CREATE TABLE a$$ (id int); DROP TABLE t; CREATE TABLE b$$ (id int);", newTable + " " + dropTable + " " + newTable},
		{"dollar tag with digits", "INSERT INTO t VALUES ($a1$ ' $a1$); DROP TABLE t; --'", insert + " " + dropTable},
		{"a parameter is not a tag", "SELECT $1; DROP TABLE t; SELECT $1$;", unrecognised + " " + dropTable + " " + unrecognised},
		{"comments and strings are not read", "-- DROP TABLE t;\n/* DROP TABLE t; */ INSERT INTO t VALUES ('a; DROP TABLE t');", insert},
		{"a carriage return ends a comment", "-- x\rDROP TABLE t;", dropTable},
		{"a quoted identifier", `CREATE TABLE "drop; table" (a int);`, newTable},
		{"byte order mark", "\ufeffDROP TABLE t;", dropTable},

		{"E string, escaped quote inside", `INSERT INTO t VALUES (e'it\'s'); DROP TABLE t;`, insert + " " + dropTable},
		{"U& string", `SELECT U&'d\0061t\+000061 ''x'' y'; DROP TABLE t;`, unrecognised + " " + dropTable},
		{"dollar quote holding a quote", `INSERT INTO t VALUES ($$a'b$$); DROP TABLE t;`, insert + " " + dropTable},
		{"dollar quote holding another tag", `INSERT INTO t VALUES ($q$ $r$ ' $q$); DROP TABLE t;`, insert + " " + dropTable},
		{"nested comment", "/* a /* b */ c */ DROP TABLE t;", dropTable},
		{"plain string, backslash away from a quote", `INSERT INTO t VALUES ('C:\x'); DROP TABLE t;`, insert + " " + dropTable},

		// ---- forms a simpler splitter could cut differently: held ----
		{"E string holding a semicolon", `INSERT INTO t VALUES (E'a\'; DROP TABLE u; '); DROP TABLE t;`, opaque + " " + dropTable},
		{"dollar quote holding a semicolon", "INSERT INTO t VALUES ($q$a; DROP TABLE u$q$);", opaque},
		{"default holding a semicolon", "CREATE TABLE t (a text DEFAULT E'x;');", opaque},
		{"nested comment holding a semicolon", "/* /* */ ; DROP TABLE u; -- */\nCREATE TABLE t (a int);", opaque},
		{"nested comment holding a semicolon, last", "CREATE TABLE t (a int); /* /* */ ; DROP TABLE u; */", newTable + " " + opaque},

		// ---- a server with standard_conforming_strings off reads \ in '...' as an escape: held ----
		{"off: escaped quote hides the end", `INSERT INTO t VALUES ('a\'); DROP TABLE t; --');`, opaque},
		{"off: quote then doubled quote", `INSERT INTO t VALUES ('\''); DROP TABLE t;`, opaque},
		{"off: backslash before the closing quote", `INSERT INTO t VALUES ('a\\'); DROP TABLE t;`, opaque},
		{"U& string, backslash before a quote", `SELECT U&'\'; DROP TABLE t; --'`, opaque},
		{"E string continued on the next line", "SELECT E'x'\n'\\'; DROP TABLE t; --'", opaque},

		// ---- what cannot be read is opaque ----
		{"unterminated string", "INSERT INTO t VALUES (1); SELECT 'x; DROP TABLE t;", insert + " " + opaque},
		{"unterminated E string", `SELECT E'x\'; DROP TABLE t;`, opaque},
		{"unterminated identifier", `CREATE TABLE "x (a int); DROP TABLE t;`, opaque},
		{"unterminated comment", "/* DROP TABLE t;", opaque},
		{"unterminated nested comment", "/* /* */ DROP TABLE t;", opaque},
		{"unterminated dollar quote", "DO $x1$ DROP TABLE t;", opaque},
		{"backslash quote in a plain string", `SELECT '\''; DROP TABLE t; --'`, opaque},
		{"psql command", "\\i other.sql\nCREATE TABLE t (a int);", opaque},
		{"an empty file", "-- nothing\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := kinds(tc.sql); got != tc.want {
				t.Fatalf("%q: got %q, want %q", tc.sql, got, tc.want)
			}
		})
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPendingReadsOnlyPendingMigrationsAndNeverTheConnection(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "V1__create.sql", "CREATE TABLE t (a int);")
	write(t, dir, "V2__index.sql", "CREATE INDEX i ON t (a); ALTER TABLE t DROP COLUMN a;")
	write(t, dir, "R__view.sql", "CREATE VIEW v AS SELECT 1;")
	info := `{"url": "jdbc:postgresql://db/app?password=hunter2", "migrations": [
	  {"category": "Versioned", "version": "1", "description": "create", "state": "Success", "filepath": "/elsewhere/V1__create.sql"},
	  {"category": "Versioned", "version": "2", "description": "index", "state": "Pending", "filepath": "/ci/work/checked/V2__index.sql"},
	  {"category": "Repeatable", "version": "", "description": "view", "state": "Pending", "filepath": "R__view.sql"}]}`
	out, err := Pending([]byte(info), dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range out.Statements {
		got = append(got, s.ID+" "+s.Type+"/"+s.Op+"/"+s.Change+" "+s.Migration)
	}
	want := []string{"V2:1 index/create/create-index V2", "V2:2 table/update/drop-column V2", "R__view:1 other/create/create-view R__view"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want %v", got, want)
	}
	var b strings.Builder
	if err := out.Write(&b); err != nil || strings.Contains(b.String(), "hunter2") || strings.Contains(b.String(), "jdbc") {
		t.Fatalf("the output carries the connection: %v\n%s", err, b.String())
	}
	for _, bad := range []string{
		`{"migrations": [{"category": "Versioned", "version": "9", "state": "Pending", "filepath": "V9__gone.sql"}]}`,
		`{"migrations": [{"category": "Versioned", "version": "1", "state": "Ignored", "filepath": "V1__create.sql"}]}`,
	} {
		if _, err := Pending([]byte(bad), dir); err == nil {
			t.Fatalf("accepted: %s", bad)
		}
	}
}

func TestSnapshotRefusesWhatTheGateDoesNotTier(t *testing.T) {
	for _, tc := range []struct{ name, file, content string }{
		{"a callback", "afterMigrate.sql", "DROP TABLE t;"},
		{"a callback with a description", "beforeEachMigrate__x.sql", "DROP TABLE t;"},
		{"a script configuration", "V1__a.sql.conf", "placeholderReplacement=true"},
		{"a flyway configuration", "flyway.conf", "flyway.initSql=DROP TABLE t"},
		{"a script", "V2__a.sh", "rm -rf /"},
		{"an undo script", "U1__a.sql", "DROP TABLE t;"},
		{"another suffix", "V2__a.SQL", "DROP TABLE t;"},
		{"a placeholder", "V2__a.sql", "CREATE TABLE t (a int); ${cleanup};"},
		{"a subdirectory", "more/V2__a.sql", "DROP TABLE t;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			src := filepath.Join(root, "migrations")
			write(t, src, "V1__a.sql", "CREATE TABLE t (a int);")
			write(t, filepath.Dir(filepath.Join(src, tc.file)), filepath.Base(tc.file), tc.content)
			if err := Snapshot(src, filepath.Join(root, "checked")); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestFlywayIsGivenOnlyTheSnapshotAndNoConfiguration(t *testing.T) {
	root := t.TempDir()
	src, checked := filepath.Join(root, "migrations"), filepath.Join(root, "checked")
	write(t, src, "V1__a.sql", "CREATE TABLE t (a int);")
	write(t, checked, "afterMigrate.sql", "DROP TABLE t;") // left by someone else: the snapshot replaces the directory
	t.Setenv("HOME", t.TempDir())
	var args []string
	run := func(_ context.Context, _ string, a []string) ([]byte, error) {
		args = a
		return []byte(`{"migrations": []}`), nil
	}
	if _, err := Describe(context.Background(), run, "no-such-flyway", src, checked); err != nil {
		t.Fatal(err)
	}
	write(t, src, "V1__a.sql", "DROP TABLE t;") // edited after the check
	if err := Migrate(context.Background(), run, "no-such-flyway", checked); err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{"migrate", "-locations=filesystem:" + checked, "-skipDefaultCallbacks=true", "-placeholderReplacement=false"} {
		if !strings.Contains(line, want) {
			t.Fatalf("flyway was run as %q, without %q", line, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(checked, "V1__a.sql")); string(b) != "CREATE TABLE t (a int);" {
		t.Fatalf("the snapshot is %q", b)
	}
	if err := Snapshot(src, root); err == nil {
		t.Fatal("a snapshot over the migrations was accepted")
	}
	for _, env := range []string{"FLYWAY_INIT_SQL=DROP TABLE t", "FLYWAY_PLACEHOLDERS_X=1", "FLYWAY_LOCATIONS=filesystem:/x", "FLYWAY_CONFIG_FILES=/x", "flyway_callbacks=x"} {
		if err := CheckSetup([]string{env}, nil, "no-such-flyway"); err == nil {
			t.Errorf("%s was accepted", env)
		}
	}
	if err := CheckSetup([]string{"FLYWAY_URL=jdbc:x", "FLYWAY_USER=u", "FLYWAY_PASSWORD=p"}, nil, "no-such-flyway"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env string
		ok  bool
	}{
		{"JAVA_ARGS=-Duser.home=/s3cret", false},
		{"CLASSPATH=/s3cret/x.jar", false},
		{"JAVA_TOOL_OPTIONS=-javaagent:/s3cret/x.jar", false},
		{"JDK_JAVA_OPTIONS=-Duser.home=/s3cret", false},
		{"_JAVA_OPTIONS=-Duser.home=/s3cret", false},
		{"CLASSPATH=", true},
		{"JAVA_HOME=/opt/java", true},
	} {
		err := CheckSetup([]string{tc.env}, nil, "no-such-flyway")
		name, _, _ := strings.Cut(tc.env, "=")
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.env, err)
		} else if err != nil && (!strings.Contains(err.Error(), name+" is set") || strings.Contains(err.Error(), "s3cret")) {
			t.Errorf("%s: the refusal must name the variable and not its value: %v", tc.env, err)
		}
	}
	for _, tc := range []struct {
		conf string
		ok   bool
	}{
		{"", true},
		{"# flyway.initSql=DROP TABLE t\r\n\n  \t# more\n", true},
		{"flyway.initSql=DROP TABLE t\n", false},
		{"# comment\rflyway.initSql=DROP TABLE t\n", false},
		{"flyway.locations=filesystem:sql\n", false},
		{"! another comment style\n", false},
		{"\ufeff# a byte order mark\n", false},
	} {
		h := t.TempDir()
		write(t, h, "flyway.conf", tc.conf)
		if err := CheckSetup(nil, []string{h}, "no-such-flyway"); (err == nil) != tc.ok {
			t.Errorf("flyway.conf %q: %v", tc.conf, err)
		} else if err != nil && !strings.Contains(err.Error(), supportedFlyway) {
			t.Errorf("flyway.conf %q: the refusal does not name the supported Flyway: %v", tc.conf, err)
		}
	}
	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, "flyway.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckSetup(nil, []string{unreadable}, "no-such-flyway"); err == nil {
		t.Error("a flyway.conf that cannot be read was accepted")
	}
}

// installed lays out a Flyway installation and returns its directory and launcher.
func installed(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"conf", filepath.Join("lib", "flyway")} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	launcher := filepath.Join(dir, "flyway")
	if err := os.WriteFile(launcher, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, launcher
}

func TestNoTomlConfigurationWhereFlywayLooks(t *testing.T) {
	writers := map[string]func(path string) error{
		"a file":             func(p string) error { return os.WriteFile(p, nil, 0o644) },
		"an unreadable file": func(p string) error { return os.WriteFile(p, []byte("x"), 0) },
		"a directory":        func(p string) error { return os.Mkdir(p, 0o755) },
		"a link to nothing":  func(p string) error { return os.Symlink(p+".gone", p) },
	}
	for _, name := range []string{"flyway.toml", "flyway.user.toml"} {
		for _, where := range []string{"the first home", "the second home", "the installation's conf"} {
			for kind, put := range writers {
				t.Run(name+" in "+where+" as "+kind, func(t *testing.T) {
					first, second := t.TempDir(), t.TempDir()
					install, launcher := installed(t)
					if err := CheckSetup(nil, []string{first, second}, launcher); err != nil {
						t.Fatal(err)
					}
					d := map[string]string{"the first home": first, "the second home": second, "the installation's conf": filepath.Join(install, "conf")}[where]
					if err := put(filepath.Join(d, name)); err != nil {
						t.Fatal(err)
					}
					err := CheckSetup(nil, []string{first, second}, launcher)
					if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), supportedFlyway) {
						t.Fatalf("got %v", err)
					}
				})
			}
		}
	}
}

func TestTheInstallationBehindTheCommand(t *testing.T) {
	install, launcher := installed(t)
	link := filepath.Join(t.TempDir(), "flyway")
	if err := os.Symlink(launcher, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckSetup(nil, nil, link); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(install, "conf"), "flyway.user.toml", "")
	if err := CheckSetup(nil, nil, link); err == nil {
		t.Error("the configuration of the installation a link leads to was not seen")
	}
	wrapper := t.TempDir()
	if err := os.WriteFile(filepath.Join(wrapper, "flyway"), []byte("#!/bin/sh\nexec "+launcher+" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := CheckSetup(nil, nil, filepath.Join(wrapper, "flyway"))
	if err == nil || !strings.Contains(err.Error(), supportedFlyway) {
		t.Errorf("a wrapper script was accepted: %v", err)
	}
}

func TestTheAccountHomeIsCheckedWhateverHOMESays(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	other := t.TempDir()
	t.Setenv("HOME", other)
	if got := homes(); !slices.Contains(got, other) || !slices.Contains(got, u.HomeDir) {
		t.Fatalf("homes are %v, want %s and %s", got, other, u.HomeDir)
	}
}
