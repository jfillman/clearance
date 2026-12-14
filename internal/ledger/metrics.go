package ledger

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// The reasons of clearance_ledger_checkpoint_failures_total, in its reason label.
const (
	// FailureWitnessUnavailable: a witness request failed (down, past the round's WitnessTimeout, 5xx, 429, 408). A request
	// the core cancelled (a stop, or the round ending once other witnesses met the policy) is not counted.
	FailureWitnessUnavailable = "witness-unavailable"
	// FailureWitnessRejected: a witness refused a checkpoint.
	FailureWitnessRejected = "witness-rejected"
	// FailureStore: storing a witnessed checkpoint failed (a statement timeout, the database down).
	FailureStore = "store"
	// FailureMark: a batch marking the records under the stored checkpoint failed.
	FailureMark = "mark"
)

// The index of each reason in Service.failures.
const (
	failWitnessUnavailable = iota
	failWitnessRejected
	failStore
	failMark
)

// failureReasons are the reason label values, by index: every one is written from the start, at 0.
var failureReasons = [...]string{FailureWitnessUnavailable, FailureWitnessRejected, FailureStore, FailureMark}

// States are the ledger's states, in the order clearance_ledger_state writes them.
var States = []string{StateCurrent, StateCheckpointing, StateWitnessUnavailable, StateWitnessRejected, StateStalled}

func (s *Service) countFailure(i int) { s.failures[i].Add(1) }

// WriteMetrics writes the ledger's gauges and counter as Prometheus text, beside StartProgress.WriteMetrics on the core's
// metrics listener. It takes the service's lock once (Status) and reads nothing from the store. Every series below is
// always written while the ledger is on; the core writes none of them when it is off.
//
//	clearance_ledger_state{state}                            gauge    1 for the current state, 0 for the four others
//	clearance_ledger_pending_records                         gauge    chain records not yet under a witnessed checkpoint
//	clearance_ledger_last_witnessed_timestamp_seconds        gauge    when the last witnessed checkpoint was stored, Unix seconds (0: none)
//	clearance_ledger_tier3_wait                              gauge    1 when CLEARANCE_LEDGER_TIER3_WAIT is on
//	clearance_ledger_checkpoint_failures_total{reason}       counter  witness-unavailable, witness-rejected, store, mark
func (s *Service) WriteMetrics(w io.Writer) error {
	st := s.Status(context.Background())
	s.mu.Lock()
	var last int64
	if !s.lastWitnessed.IsZero() {
		last = s.lastWitnessed.Unix()
	}
	s.mu.Unlock()
	var b strings.Builder
	b.WriteString("# HELP clearance_ledger_state The evidence ledger's state: 1 for the current one, 0 for the others.\n" +
		"# TYPE clearance_ledger_state gauge\n")
	for _, name := range States {
		v := 0
		if name == st.State {
			v = 1
		}
		fmt.Fprintf(&b, "clearance_ledger_state{state=%q} %d\n", name, v)
	}
	tier3 := 0
	if st.Tier3Wait {
		tier3 = 1
	}
	fmt.Fprintf(&b, "# HELP clearance_ledger_pending_records Evidence chain records not yet under a witnessed checkpoint.\n"+
		"# TYPE clearance_ledger_pending_records gauge\nclearance_ledger_pending_records %d\n"+
		"# HELP clearance_ledger_last_witnessed_timestamp_seconds When the last witnessed checkpoint was stored, in Unix seconds (0: none).\n"+
		"# TYPE clearance_ledger_last_witnessed_timestamp_seconds gauge\nclearance_ledger_last_witnessed_timestamp_seconds %d\n"+
		"# HELP clearance_ledger_tier3_wait 1 when a tier 3 change waits while evidence cannot be checkpointed (CLEARANCE_LEDGER_TIER3_WAIT).\n"+
		"# TYPE clearance_ledger_tier3_wait gauge\nclearance_ledger_tier3_wait %d\n",
		max(0, st.Chain-st.Witnessed), last, tier3)
	b.WriteString("# HELP clearance_ledger_checkpoint_failures_total Failures on the way to a stored, marked witnessed checkpoint, by reason.\n" +
		"# TYPE clearance_ledger_checkpoint_failures_total counter\n")
	for i, reason := range failureReasons {
		fmt.Fprintf(&b, "clearance_ledger_checkpoint_failures_total{reason=%q} %d\n", reason, s.failures[i].Load())
	}
	_, err := io.WriteString(w, b.String())
	return err
}
