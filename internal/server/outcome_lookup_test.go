package server_test

import (
	"net/http"
	"sync"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
)

// FS-2: the one-outcome-per-decision rule is answered by the database, so it holds across a restart (the core keeps no index of
// outcomes) and under concurrent posts for one decision.
func TestASecondOutcomeIsRefusedAfterARestartOnTheSameDatabase(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		if dsn == "" {
			t.Skip("a memory store does not outlive its core")
		}
		cfg := config(t, dsn)
		f := newFixture(t, cfg)
		id := decisionID(t, f.evaluate(prOpenAllowed, nil))
		f.do("POST", "/v1/decisions/"+id+"/outcome", gw, effectBody()).want(t, 200, "")
		f.core.Close()

		f2 := newFixture(t, cfg)
		f2.do("POST", "/v1/decisions/"+id+"/outcome", gw, effectBody()).want(t, 409, "already has an outcome")
		// Another decision on the restarted core still takes its one outcome.
		id2 := decisionID(t, f2.evaluate(prOpenAllowed, nil))
		f2.do("POST", "/v1/decisions/"+id2+"/outcome", gw, effectBody()).want(t, 200, "")
		f2.do("POST", "/v1/decisions/"+id2+"/outcome", gw, effectBody()).want(t, 409, "already has an outcome")
		if ok, bad := evidence.Verify(f2.records()); !ok {
			t.Fatalf("the chain does not verify: %v", bad)
		}
	})
}

func TestConcurrentOutcomesForOneDecisionRecordExactlyOne(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		f := newFixture(t, config(t, dsn))
		id := decisionID(t, f.evaluate(prOpenAllowed, nil))
		const n = 12
		codes := make([]int, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes[i] = f.do("POST", "/v1/decisions/"+id+"/outcome", gw, effectBody()).status
			}()
		}
		wg.Wait()
		ok, conflict := 0, 0
		for _, c := range codes {
			switch c {
			case http.StatusOK:
				ok++
			case http.StatusConflict:
				conflict++
			}
		}
		if ok != 1 || conflict != n-1 {
			t.Fatalf("statuses %v: want one 200 and %d 409", codes, n-1)
		}
		outs := 0
		for _, r := range f.records() {
			if r["outcome_of"] != nil {
				outs++
			}
		}
		if outs != 1 {
			t.Fatalf("%d outcome records", outs)
		}
	})
}
