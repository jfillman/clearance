package pg

import (
	"slices"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// A core from before the tables of this migration opens a database that has them, works, and leaves their rows alone. The next
// core finds them again.
func TestACoreFromBeforeGrantUseRunsOnADatabaseThatHasIt(t *testing.T) {
	dsn := newDB(t)
	i := slices.IndexFunc(migrations, func(m Migration) bool { return m.Name == grantUseMigration })
	if i < 1 {
		t.Fatal("no migration " + grantUseMigration)
	}
	use := store.GrantUse{ChangeID: "c1", Cluster: "k1", Env: "prod", App: "web", Horizon: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	put := func(s *Store) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			if err := tx.PutGrantUse(bg, use); err != nil {
				return err
			}
			return tx.PutGrantAnswers(bg, "k1", true)
		}); err != nil {
			t.Fatal(err)
		}
	}
	found := func(s *Store, want int) {
		t.Helper()
		us, err := s.GrantUsesOpen(bg, "k1")
		answers, aerr := s.GrantAnswers(bg, "k1")
		if err != nil || aerr != nil || len(us) != want || answers != (want > 0) {
			t.Fatalf("%v %v, answers %v %v, want %d rows", us, err, answers, aerr, want)
		}
	}
	s, err := openAt(t, dsn, "0.82.0", migrations...)
	if err != nil {
		t.Fatal(err)
	}
	put(s)
	found(s, 1)
	s.Close()

	prev, err := openAt(t, dsn, "0.81.0", migrations[:i:i]...)
	if err != nil {
		t.Fatalf("the core before, on the new schema: %v", err)
	}
	appendN(t, prev, 2)
	found(prev, 0)
	prev.Close()

	next, err := openAt(t, dsn, "0.82.0", migrations...)
	if err != nil {
		t.Fatal(err)
	}
	found(next, 1)
}
