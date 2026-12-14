package pg

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg/chaingen"
)

// A checkpoint over a backlog that one UPDATE could not mark within the statement timeout is still recorded, the
// records under it are marked in batches over several rounds, and marking again marks nothing twice.
func TestLedgerCheckpointOverABacklogLargerThanOneStatement(t *testing.T) {
	const (
		backlog = 1200 // records waiting for the first checkpoint
		batch   = 100  // rows per marking statement: 12 batches
		budget  = 3    // batches per round, as the ledger service paces them
	)
	dsn := newDB(t)
	s, err := Open(bg, dsn, Options{StatementTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	<-s.build.done
	if _, err := chaingen.Append(bg, s, backlog); err != nil {
		t.Fatal(err)
	}

	// Each row changed to checkpointed costs 2 ms here, so one UPDATE over the whole backlog (about 2.4 s) overruns the
	// 1 s statement timeout, as it did on a large chain, while a batch (about 0.2 s) does not.
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	if _, err := conn.Exec(bg, `
		CREATE FUNCTION clr_test_slow_mark() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM pg_sleep(0.002); RETURN NEW; END $$;
		CREATE TRIGGER clr_test_slow_mark BEFORE UPDATE OF assurance ON clearance_evidence FOR EACH ROW
		WHEN (OLD.assurance IS DISTINCT FROM NEW.assurance) EXECUTE FUNCTION clr_test_slow_mark();`); err != nil {
		t.Fatal(err)
	}
	_, err = s.pool.Exec(bg, `UPDATE clearance_evidence SET assurance = 'checkpointed'
		WHERE seq < $1 AND assurance = 'recorded-not-checkpointed'`, int64(backlog))
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "57014" {
		t.Fatalf("one UPDATE over the backlog should be cancelled by the statement timeout, got %v", err)
	}

	cp := store.LedgerCheckpoint{Origin: "o", Size: backlog, Root: strings.Repeat("a", 64), Note: []byte("note"), At: time.Now().UTC()}
	if err := s.PutLedgerCheckpoint(bg, cp); err != nil {
		t.Fatalf("the checkpoint over the backlog was not recorded: %v", err)
	}
	if held, err := s.LedgerCheckpoint(bg); err != nil || held.Size != backlog {
		t.Fatalf("held %+v %v", held, err)
	}
	if a, _ := s.Assurance(bg, 0); a != store.AssuranceRecorded {
		t.Fatalf("recording the checkpoint marked record 0 %s: marking is the drain's", a)
	}

	total, rounds := 0, 0
	for done := false; !done; rounds++ {
		if rounds > 20 {
			t.Fatal("the backlog does not drain")
		}
		for i := 0; i < budget; i++ {
			n, err := s.MarkCheckpointed(bg, backlog, batch)
			if err != nil {
				t.Fatalf("round %d: %v", rounds, err)
			}
			total += n
			if n < batch {
				done = true
				break
			}
		}
	}
	if total != backlog || rounds < backlog/batch/budget {
		t.Fatalf("marked %d records in %d rounds, want %d over at least %d", total, rounds, backlog, backlog/batch/budget)
	}
	var left int
	if err := s.pool.QueryRow(bg, `SELECT count(*) FROM clearance_evidence
		WHERE seq < $1 AND assurance = 'recorded-not-checkpointed'`, int64(backlog)).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d records under the checkpoint are not checkpointed (%v)", left, err)
	}

	// Marking again, with the cursor this store kept and with one found afresh (a restarted core), marks nothing.
	for _, fresh := range []bool{false, true} {
		if fresh {
			s.mark.known = false
		}
		if n, err := s.MarkCheckpointed(bg, backlog, batch); err != nil || n != 0 {
			t.Fatalf("marking again (fresh cursor %v): %d %v", fresh, n, err)
		}
	}

	// A restart in the middle of a drain finds where it stopped: a later checkpoint marks only what is left.
	if _, err := chaingen.Append(bg, s, backlog+250); err != nil {
		t.Fatal(err)
	}
	cp.Size, cp.Root = backlog+250, strings.Repeat("b", 64)
	if err := s.PutLedgerCheckpoint(bg, cp); err != nil {
		t.Fatal(err)
	}
	if n, err := s.MarkCheckpointed(bg, cp.Size, batch); err != nil || n != batch {
		t.Fatalf("first batch of the second checkpoint: %d %v", n, err)
	}
	s.mark.known = false
	total = batch
	for {
		n, err := s.MarkCheckpointed(bg, cp.Size, batch)
		if err != nil {
			t.Fatal(err)
		}
		total += n
		if n < batch {
			break
		}
	}
	if total != 250 {
		t.Fatalf("the second checkpoint marked %d records, want 250", total)
	}
}
