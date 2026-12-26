package pg

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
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
	var again int64
	if err := s.Atomic(bg, func(tx store.Tx) error {
		rec, err := tx.Append(bg, store.Event{"tool": "deploy.outcome", "change": map[string]any{"id": "r1"}, "outcome": map[string]any{"applied": true}}, storetest.Writer)
		if err != nil {
			return err
		}
		if _, err := fmt.Sscan(fmt.Sprint(rec["seq"]), &again); err != nil {
			return err
		}
		if err := tx.PutLastApplied(bg, store.LastApplied{Cluster: "k1", Env: "prod", App: "plain", ChangeID: "p2", Seq: 900, At: t0, InTime: &yes}); err != nil {
			return err
		}
		return tx.PutLastApplied(bg, store.LastApplied{Cluster: "k1", Env: "prod", App: "resync", ChangeID: "r1", Seq: again, At: t0})
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.FillLastApplied(bg); err != nil || n != 1 {
		t.Fatalf("the fill wrote %d rows, %v, want the one without in_time", n, err)
	}
	if l, err := s.LastApplied(bg, "k1", "prod", "plain"); err != nil || l.ChangeID != "p2" || l.Seq != 900 {
		t.Fatalf("%+v %v", l, err)
	}
	if l, err := s.LastApplied(bg, "k1", "prod", "resync"); err != nil || l.Seq != again || l.InTime == nil || !*l.InTime {
		t.Fatalf("%+v %v", l, err)
	}
	// Issue 753: the target was synced again between the fill's read and its write. The answer is of the earlier run, so the
	// row stays as it is, and the next fill judges the run that is in it.
	if err := s.Atomic(bg, func(tx store.Tx) error {
		return tx.PutLastApplied(bg, store.LastApplied{Cluster: "k1", Env: "prod", App: "resync", ChangeID: "r1", Seq: again + 1, At: t0})
	}); err != nil {
		t.Fatal(err)
	}
	tag, err := s.pool.Exec(bg, fillPutSQL, "k1", "prod", "resync", "r1", again, true)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatalf("the fill wrote its answer onto a newer run: %v %v", tag, err)
	}
	if l, err := s.LastApplied(bg, "k1", "prod", "resync"); err != nil || l.Seq != again+1 || l.InTime != nil {
		t.Fatalf("%+v %v", l, err)
	}
}

// The fill runs at every start, so its cost on a large table matters: 100,000 changes of about 3 KB on 500 targets (2,000 on
// 20 with -short). The first run writes every row, the second only reads.
func TestLastAppliedFillAtScale(t *testing.T) {
	changes, targets := 100_000, 500
	if testing.Short() {
		changes, targets = 2_000, 20
	}
	dsn := newDB(t)
	s := open(t, dsn)
	defer s.Close()
	<-s.fill.done
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for i := range targets { // seq i applies the newest change of target i
			if _, err := tx.Append(bg, store.Event{"tool": "deploy.outcome", "change": map[string]any{"id": fmt.Sprintf("ch-%07d", i)},
				"outcome": map[string]any{"applied": true}}, storetest.Writer); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	// The other changes were applied before (seq -1); every tenth one's last sync failed, so the chain is asked for it.
	for _, q := range []string{fmt.Sprintf(`INSERT INTO clearance_changes (id, app, env, state, repo, pr, head, expires_at, record)
	  SELECT 'ch-' || lpad(g::text, 7, '0'), 'app-' || g %% %[2]d, 'prod', 'cleared', 'o/r', g, 'h' || g, now(),
	    jsonb_build_object('cluster', 'k1', 'created_at', now(), 'decided_at', now(), 'expires_at', now() + interval '7 days',
	      'pad', (SELECT string_agg(md5(g::text || i::text), '') FROM generate_series(1, 90) i),
	      'outcome', jsonb_build_object('seq', CASE WHEN g < %[2]d THEN g ELSE -1 END, 'applied', g < %[2]d OR g %% 10 <> 0))
	  FROM generate_series(0, %[1]d - 1) g`, changes, targets), "ANALYZE clearance_changes"} {
		if _, err := conn.Exec(bg, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{targets, 0} {
		start := time.Now()
		n, err := s.FillLastApplied(bg)
		took := time.Since(start)
		t.Logf("%d changes on %d targets: %d rows in %s", changes, targets, n, took)
		if err != nil || n != want {
			t.Fatalf("%d rows, want %d: %v", n, want, err)
		}
		if took > time.Minute {
			t.Errorf("the fill took %s, over a minute", took)
		}
	}
}

// syncAs records what a core of an earlier release leaves of a sync: the outcome in the chain and on the change, and no row
// in clearance_last_applied. The change was decided an hour ago and holds for 7 days. It returns the outcome's seq.
func syncAs(t *testing.T, s *Store, app, id string) int64 {
	t.Helper()
	var seq int64
	now := time.Now().UTC()
	if err := s.Atomic(bg, func(tx store.Tx) error {
		rec, err := tx.Append(bg, store.Event{"tool": "deploy.outcome", "change": map[string]any{"id": id}, "outcome": map[string]any{"applied": true}}, storetest.Writer)
		if err != nil {
			return err
		}
		if _, err := fmt.Sscan(fmt.Sprint(rec["seq"]), &seq); err != nil {
			return err
		}
		decided, expires := now.Add(-time.Hour).Format(time.RFC3339), now.Add(7*24*time.Hour-time.Hour)
		return tx.PutChange(bg, store.Change{ID: id, App: app, Env: "prod", State: "cleared", Repo: "o/r", Head: id, ExpiresAt: expires,
			Record: fmt.Appendf(nil, `{"cluster":"k1","created_at":%q,"decided_at":%q,"expires_at":%q,"outcome":{"seq":%d,"applied":true}}`,
				decided, decided, expires.Format(time.RFC3339), seq)})
	}); err != nil {
		t.Fatal(err)
	}
	return seq
}

// loseWriter ends the backend of the writer connection, as a restart of Postgres does.
func loseWriter(t *testing.T, s *Store, dsn string) {
	t.Helper()
	exec(t, dsn, fmt.Sprintf("SELECT pg_terminate_backend(%d)", s.conn.PgConn().PID()))
}

// Issue 754: a core that lost the writer lock and took it again fills the table again, because the core that held the lock
// meanwhile may have been one that does not write it. It does so while it runs, not only at its next start.
func TestLastAppliedIsFilledAgainAfterTheLockIsRetaken(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	<-s.fill.done
	seq := syncAs(t, s, "web", "w1")
	if l, err := s.LastApplied(bg, "k1", "prod", "web"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a row before the lock was lost, so this test shows nothing: %+v %v", l, err)
	}
	loseWriter(t, s, dsn)
	var err error
	for range 3 { // the first write may fail on the dead connection
		if err = s.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "after"}, storetest.Writer)
			return err
		}); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var l store.LastApplied
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if l, err = s.LastApplied(bg, "k1", "prod", "web"); err == nil {
			break
		}
	}
	if err != nil || l.ChangeID != "w1" || l.Seq != seq || l.InTime == nil || !*l.InTime {
		t.Fatalf("%+v %v", l, err)
	}
	s.Close()
	select {
	case <-s.fill.stopped:
	default:
		t.Fatal("the fill still runs after Close")
	}
}

// A core that retakes the lock and then finds the chain damaged does not start the fill: it writes nothing more.
func TestNoFillWhenTheChainDoesNotVerifyAfterTheLockIsRetaken(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	<-s.fill.done
	syncAs(t, s, "web", "w1")
	appendN(t, s, 1)
	s.mu.Lock()
	s.headMu.Lock()
	s.committed = evidence.Checkpoint{Count: 1, Head: s.committed.Head} // wrong on purpose: the head of another count
	s.headMu.Unlock()
	s.mu.Unlock()
	loseWriter(t, s, dsn)
	var bad *evidence.BadRecord
	for i := 0; ; i++ {
		err := s.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "after"}, storetest.Writer)
			return err
		})
		if err == nil {
			t.Fatal("a write on a chain that does not verify")
		}
		if errors.As(err, &bad) {
			break
		}
		if i == 4 {
			t.Fatalf("no refusal of the chain: %v", err)
		}
	}
	s.mu.Lock()
	due, waiting := s.fill.due, len(s.fill.wake)
	s.mu.Unlock()
	if !due || waiting != 0 {
		t.Fatalf("the fill was started: due %t, waiting %d", due, waiting)
	}
	if l, err := s.LastApplied(bg, "k1", "prod", "web"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%+v %v", l, err)
	}
}

// Issue 758: a target whose running version another tree ended has a row that says false at the seq of its change's own last
// applied outcome (gate's endsRun). The fill keeps it. At an older seq the fill takes that outcome for a later apply and
// replaces the row, and it does the same for a newer outcome of another version.
func TestTheFillKeepsARowThatAnotherTreeEnded(t *testing.T) {
	s := open(t, newDB(t))
	<-s.fill.done
	at := syncAs(t, s, "level", "a1")
	older := syncAs(t, s, "older", "b1")
	first := syncAs(t, s, "newer", "c1")
	second := syncAs(t, s, "newer", "c2")
	no := false
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, l := range []store.LastApplied{{App: "level", ChangeID: "a1", Seq: at}, {App: "older", ChangeID: "b1", Seq: older - 1}, {App: "newer", ChangeID: "c1", Seq: first}} {
			l.Cluster, l.Env, l.At, l.InTime = "k1", "prod", time.Now().UTC(), &no
			if err := tx.PutLastApplied(bg, l); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.FillLastApplied(bg); err != nil || n != 2 {
		t.Fatalf("the fill wrote %d rows, %v, want 2", n, err)
	}
	for _, w := range []struct {
		app, id string
		seq     int64
		in      bool
	}{{"level", "a1", at, false}, {"older", "b1", older, true}, {"newer", "c2", second, true}} {
		l, err := s.LastApplied(bg, "k1", "prod", w.app)
		if err != nil || l.ChangeID != w.id || l.Seq != w.seq || l.InTime == nil || *l.InTime != w.in {
			t.Errorf("%s: %+v %v, want %s at %d, in time %t", w.app, l, err, w.id, w.seq, w.in)
		}
	}
}
