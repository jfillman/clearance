package server

import (
	"context"

	"github.com/jfillman/clearance/internal/store"
)

// SetWitnessRecheckBudget lowers the per-read budget of witness re-verification for a test; the returned func restores it.
func SetWitnessRecheckBudget(n int) (restore func()) {
	prev := witnessRecheckBudget
	witnessRecheckBudget = n
	return func() { witnessRecheckBudget = prev }
}

// AfterForeignGuard runs f between a foreign evaluation's truncation guard and its decision.
func (s *Server) AfterForeignGuard(f func()) { s.afterForeignGuard = f }

// HoldRecordSlots takes n of POST /v1/records' write slots (SC-9) for a test; release gives them back.
func (s *Server) HoldRecordSlots(n int) (release func()) {
	var rel []func()
	for range n {
		r, err := s.admission.enter(context.Background())
		if err != nil {
			panic(err)
		}
		rel = append(rel, r)
	}
	return func() {
		for _, r := range rel {
			r()
		}
	}
}

// HoldEventLock takes the lock around the duplicate lookup and the append (eventMu) for a test.
func (s *Server) HoldEventLock() (release func()) {
	if err := s.eventMu.Lock(context.Background()); err != nil {
		panic(err)
	}
	return s.eventMu.Unlock
}

// SwapStore replaces the server's store for a test (a wrapper that counts its calls) and returns the one it had.
// It waits until the background index reads (startWarm), which read the store, are done.
func (s *Server) SwapStore(st store.Store) store.Store {
	<-s.receiptWarm()
	old := s.opt.Store
	s.opt.Store = st
	return old
}

// UnscopedReporters is unscopedReporters.
func UnscopedReporters(ps []Provider) (named, anyKind []string) { return unscopedReporters(ps) }
