package ledger

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// stateRig drives recordState over a memory chain with a clock and a state the test sets.
type stateRig struct {
	t     *testing.T
	s     *Service
	chain *memory.Store
	now   time.Time
	fail  error
}

func (r *stateRig) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	if r.fail != nil {
		return r.fail
	}
	return r.chain.Atomic(ctx, fn)
}

func newStateRig(t *testing.T) *stateRig {
	r := &stateRig{t: t, chain: memory.New(), now: time.Unix(1_700_000_000, 0)}
	t.Cleanup(r.chain.Close)
	r.s = &Service{cfg: Config{StallAfter: time.Minute, Tier3Wait: true, Records: r, Version: "test"}, lg: &Log{origin: "example"},
		clock: func() time.Time { return r.now }, log: slog.New(slog.NewTextHandler(io.Discard, nil)), witness: map[string]WitnessStatus{}}
	return r
}

// to moves the clock by d, puts the ledger in state and ends a round.
func (r *stateRig) to(d time.Duration, state string) {
	r.t.Helper()
	r.now = r.now.Add(d)
	s := r.s
	s.witness = map[string]WitnessStatus{}
	s.chainN, s.witnessed, s.progress = 7, 5, r.now
	switch state {
	case StateCurrent:
		s.witnessed = 7
	case StateStalled:
		s.progress = r.now.Add(-2 * time.Minute)
	case StateWitnessUnavailable:
		s.witness["https://w.example.com/add-checkpoint"] = WitnessStatus{State: "unavailable"}
	case StateWitnessRejected:
		s.witness["https://w.example.com/add-checkpoint"] = WitnessStatus{State: "rejected", Detail: "HTTP 403"}
	}
	if got := s.Status(context.Background()).State; got != state {
		r.t.Fatalf("the fixture is in %s, want %s", got, state)
	}
	s.recordState(context.Background())
}

// moves are the from>to of each ledger.state record, after checking that each is an audit.event the entries route's own
// rules accept and that the chain verifies.
func (r *stateRig) moves() string {
	r.t.Helper()
	recs, err := r.chain.Records(context.Background(), 0, 100)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	chain := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		chain = append(chain, rec)
		a, _ := rec[evidence.AuditField].(map[string]any)
		if rec["tool"] != evidence.KindAuditEvent || a["action"] != ActionState {
			r.t.Fatalf("not a ledger.state record: %v", rec)
		}
		if f := syncverify.CheckEntry(0, syncverify.Entry{Key: "k", Kind: evidence.KindAuditEvent, TS: rec["ts"].(string), Record: a}, syncverify.Limits{}); f != nil {
			r.t.Fatalf("not a valid audit.event: %s\n%v", f.Message, a)
		}
		d := a["detail"].(map[string]any)
		out = append(out, d["from"].(string)+">"+d["to"].(string))
	}
	if ok, bad := evidence.Verify(chain); !ok {
		r.t.Fatalf("the chain does not verify: record %d", bad)
	}
	return strings.Join(out, " ")
}

func (r *stateRig) want(want string) {
	r.t.Helper()
	if got := r.moves(); got != want {
		r.t.Fatalf("records %q, want %q", got, want)
	}
}

func TestStateRecordsOneStallAndItsRecovery(t *testing.T) {
	r := newStateRig(t)
	r.to(0, StateCurrent)
	r.to(time.Second, StateCheckpointing)
	r.want("")
	r.to(2*time.Minute, StateStalled)
	r.to(time.Second, StateStalled)
	r.to(2*time.Minute, StateStalled)
	r.want("checkpointing>stalled")
	r.to(time.Second, StateCurrent)
	r.to(time.Second, StateCheckpointing)
	r.to(time.Second, StateCurrent)
	r.want("checkpointing>stalled stalled>current")

	recs, _ := r.chain.Records(context.Background(), 0, 1)
	d := recs[0][evidence.AuditField].(map[string]any)["detail"].(map[string]any)
	for k, want := range map[string]string{"pending": "2", "witnessed": "5", "tier3_wait": "true", "detail": "2 records have waited 2m0s for a witnessed checkpoint"} {
		if d[k] != want {
			t.Errorf("detail.%s = %v, want %s", k, d[k], want)
		}
	}
}

func TestStateFlappingInsideAMinuteIsOneRecord(t *testing.T) {
	r := newStateRig(t)
	r.to(0, StateCurrent)
	r.to(time.Second, StateStalled)
	for i := 0; i < 5; i++ {
		r.to(5*time.Second, StateCurrent)
		r.to(5*time.Second, StateStalled)
	}
	r.want("current>stalled")
	// when the minute has passed the state of that moment is recorded: the same one is nothing new, another one is
	r.to(10*time.Second, StateStalled)
	r.want("current>stalled")
	r.to(time.Second, StateWitnessUnavailable)
	r.to(time.Second, StateStalled)
	r.to(time.Second, StateWitnessRejected)
	r.to(time.Minute, StateWitnessRejected)
	r.want("current>stalled stalled>witness-unavailable witness-unavailable>witness-rejected")
}

func TestStateAtAStartIsRecordedOnlyWhenUnhealthy(t *testing.T) {
	r := newStateRig(t)
	r.to(0, StateStalled)
	r.want("unknown>stalled")
}

// A record that cannot be written is not lost from sight and not tried on every round: the next try is a minute later.
func TestStateRecordThatFailsIsTriedAgain(t *testing.T) {
	r := newStateRig(t)
	r.to(0, StateCurrent)
	r.fail = errors.New("database down")
	r.to(time.Second, StateStalled)
	r.fail = nil
	r.to(30*time.Second, StateStalled)
	r.want("")
	r.to(30*time.Second, StateStalled)
	r.want("current>stalled")
}

func TestClipDetail(t *testing.T) {
	for in, want := range map[string]string{"abc": "abc", "abcdef": "abcd", "abcé": "abc", "a\x00b\xffc": "abc"} {
		if got := clipDetail(in, 4); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
