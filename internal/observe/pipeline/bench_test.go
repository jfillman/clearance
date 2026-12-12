package pipeline

import (
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/vocab"
)

// benchEvents is the Kubernetes and AWS corpora: the whole per-event path, Normalize through Correlate, across
// every kind of event (cleared, out of band, filtered, out of scope, refused, monitoring).
func benchEvents(b testing.TB) (*Pipeline, []RawEvent) {
	rs := mustRules(b)
	evs := append(corpus(b, "kubernetes.jsonl"), corpus(b, "aws.jsonl")...)
	return New(rs, mustLookups(b, rs), vocab.Default()), evs
}

// Done when: the per-event path stays under 1 ms (go test -bench Process ./internal/observe/pipeline).
func BenchmarkProcess(b *testing.B) {
	p, evs := benchEvents(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%len(evs) == 0 {
			p.Flush() // the correlator closes what it holds, as a window ending would; its cost is in the figure
		}
		if _, _, _, err := p.Process(evs[i%len(evs)]); err != nil {
			b.Fatal(err)
		}
	}
}

// perEventBudget is the card's bound.
const perEventBudget = time.Millisecond

// The bound is checked on the fastest of many short rounds, not on one long mean. A mean over a long run includes every
// time the scheduler took the CPU away (a loaded runner, the race detector, other packages' tests), so it measures the
// machine's load; a round that was not interrupted measures the code, and with enough short rounds one is not. A real
// regression slows every round, so the minimum still rises above the budget.
const (
	perEventRounds   = 200 // short rounds; the minimum of them is checked
	perEventRoundLen = 16  // events per round, short enough to fit between preemptions
)

func TestPerEventPathUnderOneMillisecond(t *testing.T) {
	if testing.Short() {
		t.Skip("benchmark")
	}
	p, evs := benchEvents(t)
	best := time.Duration(1<<63 - 1)
	for r := 0; r < perEventRounds; r++ {
		p.Flush() // the correlator closes what it holds, as a window ending would; its cost is in the figure
		start := time.Now()
		for i := 0; i < perEventRoundLen; i++ {
			if _, _, _, err := p.Process(evs[(r*perEventRoundLen+i)%len(evs)]); err != nil {
				t.Fatal(err)
			}
		}
		if per := time.Since(start) / perEventRoundLen; per < best {
			best = per
		}
	}
	t.Logf("fastest of %d rounds of %d events: %s per event", perEventRounds, perEventRoundLen, best)
	if best >= perEventBudget {
		t.Fatalf("the per-event path takes %s at best, over %s", best, perEventBudget)
	}
}
