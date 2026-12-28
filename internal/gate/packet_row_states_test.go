package gate_test

import (
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/packet"
)

func (s step) degraded(decision, id string) {
	s.t.Helper()
	s.clock.advance(time.Minute)
	s.report(s.t, degradedOf(s.fixture, decision, nil, id))
}

func (s step) refused(id string) {
	s.t.Helper()
	s.clock.advance(time.Minute)
	s.report(s.t, exceptionOf(s.fixture, "attempted-refused", id))
}

func (s step) deny(id string) {
	s.t.Helper()
	s.clock.advance(time.Minute)
	if _, err := s.svc.Deny(s.ctx, principals["erin"], id, "not today", ""); err != nil {
		s.t.Fatal(err)
	}
}

// lapse lets the time of every waiting change run out.
func (s step) lapse() {
	s.t.Helper()
	s.clock.advance(30 * 24 * time.Hour)
	if _, err := s.svc.Expire(s.ctx); err != nil {
		s.t.Fatal(err)
	}
}

func (s step) state(id, want string) string {
	s.t.Helper()
	if got := s.get(s.t, id).State; got != want {
		s.t.Fatalf("the gate has %s, want %s", got, want)
	}
	return id
}

// A report about a change gives its row the state that the gate gave the change, and changes nothing of what the assertions count.
func TestAPacketsRowHasTheGatesStateAfterAReport(t *testing.T) {
	for _, tc := range []struct {
		name   string
		do     func(s step) string
		want   string
		failed int // rows that deploy-cleared-before-apply counts as not cleared
	}{
		{"refused attempt, cleared", func(s step) string {
			id := s.register("a", "1", imageBump)
			s.refused(id)
			return s.state(id, "cleared")
		}, "cleared", 0},
		{"refused attempt, waiting", func(s step) string {
			id := s.register("a", "1", replicas)
			s.refused(id)
			return s.state(id, "holding")
		}, "holding", 0},
		{"refused attempt, applied", func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.refused(id)
			return s.state(id, "cleared")
		}, "applied", 0},
		{"exception, refused attempt", func(s step) string {
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.refused(id)
			return s.state(id, "exception")
		}, "exception", 0},
		{"exception, waiting", func(s step) string {
			id := s.register("a", "1", replicas)
			s.exception(id)
			return s.state(id, "exception")
		}, "exception", 0},
		{"denied, exception", func(s step) string {
			id := s.register("a", "1", replicas)
			s.deny(id)
			s.exception(id)
			return s.state(id, "denied")
		}, "denied", 0},
		{"denied, applied, exception", func(s step) string {
			id := s.register("a", "1", replicas)
			s.deny(id)
			s.apply(id, "1")
			s.exception(id)
			return s.state(id, "denied")
		}, "exception", 1},
		{"superseded, exception", func(s step) string {
			id := s.register("a", "1", replicas)
			s.register("b", "2", replicas)
			s.exception(id)
			return s.state(id, "superseded")
		}, "expired", 0},
		{"cleared, superseded, exception", func(s step) string {
			id := s.register("a", "1", imageBump)
			s.register("b", "2", replicas)
			s.exception(id)
			return s.state(id, "superseded")
		}, "revoked", 0},
		{"applied without a clearance, let through in an outage", func(s step) string {
			id := s.register("a", "1", replicas)
			s.apply(id, "1")
			s.degraded("allow", id)
			return s.state(id, "degraded")
		}, "applied", 1},
		{"let through in an outage", func(s step) string {
			id := s.register("a", "1", replicas)
			s.degraded("allow", id)
			return s.state(id, "degraded")
		}, "degraded", 0},
		{"let through in an outage, exception", func(s step) string {
			id := s.register("a", "1", replicas)
			s.degraded("allow", id)
			s.exception(id)
			return s.state(id, "degraded")
		}, "degraded", 0},
		{"let through in an outage, applied", func(s step) string {
			id := s.register("a", "1", replicas)
			s.degraded("allow", id)
			s.apply(id, "1")
			return s.state(id, "degraded")
		}, "applied", 1},
		{"held in an outage", func(s step) string {
			id := s.register("a", "1", replicas)
			s.degraded("deny", id)
			return s.state(id, "holding")
		}, "holding", 0},
		{"cleared, let through in an outage", func(s step) string {
			id := s.register("a", "1", imageBump)
			s.degraded("allow", id)
			return s.state(id, "cleared")
		}, "cleared", 0},
		{"waited, cleared, let through in an outage", func(s step) string {
			id := s.register("a", "1", replicas)
			s.clearedBy(s.t, id, "erin")
			s.degraded("allow", id)
			return s.state(id, "cleared")
		}, "cleared", 0},
		{"applied, let through in an outage", func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.degraded("allow", id)
			return s.state(id, "cleared")
		}, "applied", 0},
		{"denied, let through in an outage", func(s step) string {
			id := s.register("a", "1", replicas)
			s.deny(id)
			s.degraded("allow", id)
			return s.state(id, "denied")
		}, "denied", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := withTokens(t)
			id := tc.do(step{f, t})
			pk := f.packetNow(t)
			if row := rowOf(t, pk, id); row.State != tc.want {
				t.Errorf("the row's state is %s, want %s", row.State, tc.want)
			}
			if a := assertion(t, pk, "deploy-cleared-before-apply"); a.Failed != tc.failed || a.ClaimedOnly != 0 {
				t.Errorf("assertion %+v, want %d failed", a, tc.failed)
			}
		})
	}
}

// The row of a change whose own records are before the window starts at what the gate made of it by then.
func TestAPacketsRowStartsAtTheGatesState(t *testing.T) {
	waits := func(s step) string { return s.register("a", "1", replicas) }
	clears := func(s step) string { return s.register("a", "1", imageBump) }
	then := func(do func(step) string, after func(step, string)) func(step) string {
		return func(s step) string {
			id := do(s)
			after(s, id)
			return id
		}
	}
	refused := func(s step, id string) { s.refused(id) }
	exception := func(s step, id string) { s.exception(id) }
	allowed := func(s step, id string) { s.degraded("allow", id) }
	for _, tc := range []struct {
		name   string
		before func(s step) string
		in     func(s step, id string)
		gate   string
		want   string
	}{
		{"waiting, refused attempt", waits, refused, "holding", "holding"},
		{"waiting, exception", waits, exception, "exception", "exception"},
		{"waiting, let through in an outage", waits, allowed, "degraded", "degraded"},
		{"one of two approvals, refused attempt", then(func(s step) string { return s.register("a", "1", secret) },
			func(s step, id string) { s.clearedBy(s.t, id, "erin") }), refused, "holding", "holding"},
		{"cleared by a person, refused attempt", then(waits, func(s step, id string) { s.clearedBy(s.t, id, "erin") }), refused, "cleared", "cleared"},
		{"cleared, refused attempt", clears, refused, "cleared", "cleared"},
		{"cleared, exception", clears, exception, "exception", "exception"},
		{"cleared, let through in an outage", clears, allowed, "cleared", "cleared"},
		{"cleared, held in an outage", clears, func(s step, id string) { s.degraded("deny", id) }, "cleared", "cleared"},
		{"cleared, superseded", clears, func(s step, id string) { s.register("b", "2", replicas) }, "superseded", "revoked"},
		{"cleared, applied", clears, func(s step, id string) { s.apply(id, "1") }, "cleared", "applied"},
		{"applied, refused attempt", then(clears, func(s step, id string) { s.apply(id, "1") }), refused, "cleared", "cleared"},
		{"denied, exception", then(waits, func(s step, id string) { s.deny(id) }), exception, "denied", "denied"},
		{"expired, exception", then(waits, func(s step, id string) { s.lapse() }), exception, "expired", "expired"},
		{"superseded, exception", then(waits, func(s step, id string) { s.register("b", "2", replicas) }), exception, "superseded", "expired"},
		{"exception, refused attempt", then(clears, exception), refused, "exception", "exception"},
		{"let through in an outage, exception", then(waits, allowed), exception, "degraded", "degraded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := withTokens(t)
			s := step{f, t}
			id := tc.before(s)
			f.clock.advance(time.Minute)
			from := f.clock.now()
			tc.in(s, id)
			s.state(id, tc.gate)
			f.clock.advance(time.Minute)
			res, err := packet.Build(f.ctx, f.st, packet.Params{From: from, To: f.clock.now(), Now: f.clock.now(), Version: "test"})
			if err != nil {
				t.Fatal(err)
			}
			if row := rowOf(t, res.Packet, id); row.State != tc.want || row.Request != nil {
				t.Errorf("the row's state is %s, want %s (request %v)", row.State, tc.want, row.Request)
			}
		})
	}
}
