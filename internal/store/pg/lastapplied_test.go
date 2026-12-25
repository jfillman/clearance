package pg

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// A database written by the release before gets its rows from the changes and the chain: the last applied change of each
// target, although a later sync of it failed, and whether it has run since before its horizon. Running the fill again
// writes nothing, and it does not put back a row that an outcome recorded since has moved.
func TestLastAppliedIsFilledFromTheChain(t *testing.T) {
	dsn := newDB(t)
	i := slices.IndexFunc(migrations, func(m Migration) bool { return m.Name == lastAppliedMigration })
	if i < 1 {
		t.Fatal("no migration " + lastAppliedMigration)
	}
	prev, err := Open(bg, dsn, Options{VerifyBatch: 50, Migrations: migrations[:i:i]})
	if err != nil {
		t.Fatal(err)
	}
	<-prev.build.done
	<-prev.fill.done
	t0 := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	type sync struct {
		id      string
		applied bool
		at      time.Duration // after the clears
		extra   string        // "unattached"
	}
	wants := map[string]string{}
	for _, c := range []struct {
		app   string
		syncs []sync
		more  string // more members of the change records
		want  string // change id and in_time; "" is no row
	}{
		{app: "plain", syncs: []sync{{id: "p1", applied: true, at: day}}, want: "p1 true"},
		{app: "failed", syncs: []sync{{id: "f1", applied: true, at: day}, {id: "f1", at: 2 * day}}, want: "f1 true"},
		{app: "newer", syncs: []sync{{id: "n1", applied: true, at: day}, {id: "n2", applied: true, at: 2 * day}}, want: "n2 true"},
		{app: "resync", syncs: []sync{{id: "r1", applied: true, at: day}, {id: "r1", applied: true, at: 9 * day}}, want: "r1 true"},
		{app: "late", syncs: []sync{{id: "l1", applied: true, at: 8 * day}}, want: "l1 false"},
		{app: "lateback", syncs: []sync{{id: "b1", applied: true, at: day}, {id: "b2", applied: true, at: 2 * day}, {id: "b1", applied: true, at: 9 * day}}, want: "b1 false"},
		{app: "back", syncs: []sync{{id: "k1", applied: true, at: day}, {id: "k2", applied: true, at: 2 * day}, {id: "k1", applied: true, at: 3 * day}}, want: "k1 true"},
		{app: "never", syncs: []sync{{id: "v1", at: day}}},
		{app: "detached", syncs: []sync{{id: "d1", applied: true, at: day, extra: "unattached"}, {id: "d1", at: 2 * day}}},
		{app: "plan", syncs: []sync{{id: "t1", applied: true, at: day}}, more: `,"subject":{"kind":"terraform-plan"}`},
		{app: "pack", syncs: []sync{{id: "g1", applied: true, at: day}}, more: `,"description":{"subject":{"kind":"x"}}`},
	} {
		for _, y := range c.syncs {
			ev := store.Event{"tool": "deploy.outcome", "change": map[string]any{"id": y.id}, "outcome": map[string]any{"applied": y.applied}}
			if y.extra != "" {
				ev[y.extra] = "why"
			}
			var seq any
			if err := prev.Atomic(bg, func(tx store.Tx) error {
				rec, err := tx.Append(bg, ev, storetest.Writer)
				if err != nil {
					return err
				}
				seq = rec["seq"]
				outcome := ""
				if y.extra == "" {
					outcome = fmt.Sprintf(`,"outcome":{"seq":%v,"applied":%t}`, seq, y.applied)
				}
				return tx.PutChange(bg, store.Change{ID: y.id, App: c.app, Env: "prod", State: "cleared", Repo: "o/r", Head: y.id, ExpiresAt: t0.Add(7 * day),
					Record: []byte(`{"cluster":"k1","created_at":"2026-11-01T12:00:00+00:00","decided_at":"2026-11-01T12:00:00+00:00","expires_at":"2026-11-08T12:00:00+00:00"` + c.more + outcome + `}`)})
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := prev.pool.Exec(bg, "UPDATE clearance_evidence SET written_at = $1 WHERE seq = $2::bigint", t0.Add(y.at), fmt.Sprint(seq)); err != nil {
				t.Fatal(err)
			}
		}
		wants[c.app] = c.want
	}
	prev.Close()

	s, err := Open(bg, dsn, Options{VerifyBatch: 50, backfillBatch: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	<-s.fill.done
	rows := 0
	for app, want := range wants {
		l, err := s.LastApplied(bg, "k1", "prod", app)
		got := ""
		if err == nil {
			rows++
			got = l.ChangeID + " unknown"
			if l.InTime != nil {
				got = fmt.Sprintf("%s %t", l.ChangeID, *l.InTime)
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q (%v)", app, got, want, err)
		}
	}
	if rows != 7 {
		t.Errorf("%d rows, want 7", rows)
	}
	if n, err := s.FillLastApplied(bg); err != nil || n != 0 {
		t.Fatalf("a second fill wrote %d rows, %v", n, err)
	}
	// A row written since, with a newer outcome, stays; one that does not know in_time gets it.
	yes := true
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutLastApplied(bg, store.LastApplied{Cluster: "k1", Env: "prod", App: "plain", ChangeID: "p2", Seq: 900, At: t0, InTime: &yes}); err != nil {
			return err
		}
		return tx.PutLastApplied(bg, store.LastApplied{Cluster: "k1", Env: "prod", App: "resync", ChangeID: "r1", Seq: 901, At: t0})
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.FillLastApplied(bg); err != nil || n != 1 {
		t.Fatalf("the fill wrote %d rows, %v, want the one without in_time", n, err)
	}
	if l, err := s.LastApplied(bg, "k1", "prod", "plain"); err != nil || l.ChangeID != "p2" || l.Seq != 900 {
		t.Fatalf("%+v %v", l, err)
	}
	if l, err := s.LastApplied(bg, "k1", "prod", "resync"); err != nil || l.Seq != 901 || l.InTime == nil || !*l.InTime {
		t.Fatalf("%+v %v", l, err)
	}
}
