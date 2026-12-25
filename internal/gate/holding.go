package gate

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

// The reasons of clearance_gate_holding, in its reason label.
const (
	// HoldingEvidenceWait: a held change with evidence_wait (its approvals are in; it waits for the evidence ledger).
	HoldingEvidenceWait = "evidence-wait"
	// HoldingApprovals: every other held change (it waits for approvals; that includes a change with no owner group, which nobody can
	// clear until the app's owner is set and the change is registered again, DG-NO-OWNER).
	HoldingApprovals = "approvals"
)

// HoldingEvery is how often the core's holdingLoop refreshes the holding counts (RefreshHolding).
const HoldingEvery = 30 * time.Second

// holdingCounts is the cache clearance_gate_holding is written from: a scrape reads it and never the store.
type holdingCounts struct {
	evidence, approvals atomic.Int64
}

// RefreshHolding reads the changes in holding from the store and caches how many wait for the evidence ledger and how
// many for approvals (a change with no owner group counts as approvals). The core's holdingLoop calls it every HoldingEvery; on an error the cache keeps the last counts.
func (s *Service) RefreshHolding(ctx context.Context) error {
	held, err := loadAll(s.Store.ChangesHolding(ctx))
	if err != nil {
		return err
	}
	var ev, ap int64
	for _, c := range held {
		if c.State != StateHolding {
			continue
		}
		if c.EvidenceWait != nil {
			ev++
		} else {
			ap++
		}
	}
	s.holding.evidence.Store(ev)
	s.holding.approvals.Store(ap)
	return nil
}

// WriteMetrics writes the cached holding counts (0 for both until the first RefreshHolding), the clears and the grant feeds'
// sizes as Prometheus text:
//
//	clearance_gate_holding{reason}         gauge    changes in holding now: evidence-wait (with evidence_wait) or approvals (the rest)
//	clearance_gate_clears_total{names}     counter  approvals recorded by this process: compared, not-comparable or no-person (compareNames)
//	clearance_grant_feed_entries{cluster}  gauge    live clearance tokens on the cluster (none until its feed is signed)
//	clearance_grant_feed_max_entries       gauge    the most a feed lists
func (s *Service) WriteMetrics(w io.Writer) error {
	_, err := fmt.Fprintf(w, "# HELP clearance_gate_holding Changes in holding now, by what they wait for (refreshed every %ds).\n"+
		"# TYPE clearance_gate_holding gauge\n"+
		"clearance_gate_holding{reason=%q} %d\nclearance_gate_holding{reason=%q} %d\n",
		int(HoldingEvery/time.Second), HoldingEvidenceWait, s.holding.evidence.Load(), HoldingApprovals, s.holding.approvals.Load())
	if err != nil {
		return err
	}
	if err := s.clears.write(w); err != nil {
		return err
	}
	return s.entries.write(w)
}
