package dbgate

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jfillman/clearance/sdk/gate"
)

// The context of the wait is over by the time Apply runs: the migration must not be bounded by it (db-migration-gate
// -wait). And the migration is given a copy, not the migrations directory.
func TestApplyIsNotBoundedByTheWait(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "migrations", "V1__a.sql"), []byte("CREATE TABLE t (a int);"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := gate.New(gate.Config{Core: gate.ClientOptions{BaseURL: "http://127.0.0.1:1", Provider: "p", Token: gate.ServiceAccountToken(filepath.Join(dir, "none"))},
		OutboxDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	var ran []string
	g, err := New(Config{Dir: dir, Flyway: "no-such-flyway", Provider: "p",
		Target: gate.Target{Scope: "s", Environment: "prod", App: "a"}, Source: gate.Source{Repo: "o/r", Commit: "0123456789abcdef0123456789abcdef01234567"},
		Exec: func(ctx context.Context, _ string, args []string) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				t.Errorf("flyway %s runs under an ended context: %v", args[0], err)
			}
			if _, ok := ctx.Deadline(); ok {
				t.Errorf("flyway %s runs under a deadline", args[0])
			}
			if slices.Contains(args, "-locations=filesystem:"+filepath.Join(dir, "migrations")) {
				t.Error("flyway was given the migrations directory")
			}
			ran = append(ran, args[0])
			return []byte(`{"migrations": []}`), nil
		}}, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Describe(context.Background()); err != nil {
		t.Fatal(err)
	}
	ran = nil
	ended, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	if err := g.Apply(ended, gate.Grant{ChangeID: "ch-1", Claims: &gate.Claims{}}); err != nil {
		t.Logf("apply: %v", err) // the report cannot be sent: there is no core
	}
	if !slices.Equal(ran, []string{"info", "migrate"}) {
		t.Fatalf("flyway ran %v", ran)
	}
}
