package ledger_test

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/ledger"
)

// metric is the value of the series line `name` (labels included) in the service's metrics; -1 when absent.
func metric(t testing.TB, s *ledger.Service, name string) int64 {
	t.Helper()
	var b strings.Builder
	if err := s.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			return n
		}
	}
	return -1
}

func failures(reason string) string {
	return fmt.Sprintf("clearance_ledger_checkpoint_failures_total{reason=%q}", reason)
}

// Every reason's series starts at 0, and each moves when its failure happens: storing the checkpoint, marking a batch, a
// witness that is down, a witness that refuses.
func TestMetricsFailureCounterMovesForEachReason(t *testing.T) {
	reasons := []string{ledger.FailureWitnessUnavailable, ledger.FailureWitnessRejected, ledger.FailureStore, ledger.FailureMark}

	t.Run("store", func(t *testing.T) {
		k := newKey(t, origin)
		lab := newLab(t, k)
		st := newSvcFlaky(t)
		appendN(t, st.Store, "a", 2)
		s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), st, st, nil, quiet())
		if err != nil {
			t.Fatal(err)
		}
		defer closeSvc(t, s)
		for _, r := range reasons {
			if v := metric(t, s, failures(r)); v != 0 {
				t.Fatalf("%s starts at %d, want 0", r, v)
			}
		}
		boom := errors.New("statement timeout")
		st.putErr.Store(&boom)
		run(t, s, "a failed store", func() bool { return metric(t, s, failures(ledger.FailureStore)) > 0 })
		if v := metric(t, s, failures(ledger.FailureMark)); v != 0 {
			t.Fatalf("mark moved with store failures: %d", v)
		}
	})

	t.Run("mark", func(t *testing.T) {
		k := newKey(t, origin)
		lab := newLab(t, k)
		chain := newChain(t)
		appendN(t, chain, "a", 3)
		st := &svcMarking{Store: chain, fail: errors.New("mark boom")}
		s, err := ledger.Open(bg, lab.config(logDir(t), logKey(k)), chain, st, nil, quiet())
		if err != nil {
			t.Fatal(err)
		}
		defer closeSvc(t, s)
		run(t, s, "3 witnessed", witnessedAll(s, chain))
		s.Step(bg)
		if v := metric(t, s, failures(ledger.FailureMark)); v < 1 {
			t.Fatalf("mark = %d after failed batches", v)
		}
		if v := metric(t, s, failures(ledger.FailureStore)); v != 0 {
			t.Fatalf("store moved with mark failures: %d", v)
		}
	})

	for _, tc := range []struct {
		name, reason string
		code         int // 0: the witness never answers, and the round's WitnessTimeout ends the request
	}{{"5xx", ledger.FailureWitnessUnavailable, http.StatusServiceUnavailable}, {"timeout", ledger.FailureWitnessUnavailable, 0},
		{"refused", ledger.FailureWitnessRejected, http.StatusForbidden}} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKey(t, origin)
			stop := make(chan struct{})
			sw := newSvcWitness(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.code == 0 {
					select { // the server does not see the client give up on an unread body: the test ends the wait
					case <-r.Context().Done():
					case <-stop:
					}
					return
				}
				http.Error(w, "no", tc.code)
			})
			t.Cleanup(func() { close(stop) }) // runs before the server's Close, registered earlier
			st := newSvcFlaky(t)
			appendN(t, st.Store, "a", 3)
			cfg := ledger.Config{Log: ledger.LogConfig{Dir: logDir(t), Key: logKey(k), Policy: sw.policy,
				CheckpointInterval: 200 * time.Millisecond, WitnessTimeout: 300 * time.Millisecond, BatchAge: 20 * time.Millisecond},
				Tier3Wait: true, StallAfter: time.Hour, PollEvery: 50 * time.Millisecond}
			s, err := ledger.Open(bg, cfg, st, st, nil, quiet())
			if err != nil {
				t.Fatal(err)
			}
			defer closeSvc(t, s)
			run(t, s, tc.reason+" counted", func() bool { return metric(t, s, failures(tc.reason)) > 0 })
			for _, r := range reasons {
				if v := metric(t, s, failures(r)); r != tc.reason && v != 0 {
					t.Fatalf("%s moved (%d) on a %s", r, v, tc.reason)
				}
			}
			if v := metric(t, s, `clearance_ledger_state{state="`+tc.reason+`"}`); v != 1 {
				t.Fatalf("the state %s is %d", tc.reason, v)
			}
			if v := metric(t, s, "clearance_ledger_tier3_wait"); v != 1 {
				t.Fatalf("tier3_wait = %d with Tier3Wait on", v)
			}
		})
	}
}

// The last-witnessed gauge is 0 with no stored checkpoint, the stored checkpoint's time once one is stored, and after a
// restart it is read from the store: the same time, not the restart's.
func TestMetricsLastWitnessedSurvivesARestart(t *testing.T) {
	k := newKey(t, origin)
	lab := newLab(t, k)
	st := newChain(t)
	dir := logDir(t)
	appendN(t, st, "a", 3)
	then := time.Unix(1_700_000_000, 0)
	cfg := lab.config(dir, logKey(k))
	cfg.Tier3Wait = false
	s, err := ledger.Open(bg, cfg, st, st, func() time.Time { return then }, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if v := metric(t, s, "clearance_ledger_last_witnessed_timestamp_seconds"); v != 0 {
		t.Fatalf("no checkpoint yet, gauge %d", v)
	}
	if v := metric(t, s, "clearance_ledger_tier3_wait"); v != 0 {
		t.Fatalf("tier3_wait = %d with Tier3Wait off", v)
	}
	run(t, s, "3 witnessed", witnessedAll(s, st))
	cp, err := st.LedgerCheckpoint(bg)
	if err != nil {
		t.Fatal(err)
	}
	if v := metric(t, s, "clearance_ledger_last_witnessed_timestamp_seconds"); v != cp.At.Unix() || v != then.Unix() {
		t.Fatalf("gauge %d, stored checkpoint at %d", v, cp.At.Unix())
	}
	closeSvc(t, s)

	s2, err := ledger.Open(bg, lab.config(dir, logKey(k)), st, st, func() time.Time { return then.Add(48 * time.Hour) }, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s2)
	if v := metric(t, s2, "clearance_ledger_last_witnessed_timestamp_seconds"); v != then.Unix() {
		t.Fatalf("after a restart the gauge is %d, want the stored checkpoint's %d", v, then.Unix())
	}
	if v := metric(t, s2, "clearance_ledger_pending_records"); v != 0 {
		t.Fatalf("pending %d after a restart with everything witnessed", v)
	}
}
