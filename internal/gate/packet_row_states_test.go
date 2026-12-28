package gate_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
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

// Whether a change still waited when an outage let it through can lie before the window.
func TestAPacketOfAnOutageAfterTheChangesOwnRecords(t *testing.T) {
	f, _ := withTokens(t)
	s := step{f, t}
	waits := s.register("a", "1", replicas)
	cleared := s.fixture.register(t, "ci", change(map[string]any{"objects": imageBump, "head": strings.Repeat("b", 40), "pr": 99})).ID
	f.clock.advance(time.Hour)
	from := f.clock.now()
	s.degraded("allow", waits)
	s.degraded("allow", cleared)
	s.degraded("allow", waits)
	s.state(waits, "degraded")
	s.state(cleared, "cleared")
	f.clock.advance(time.Minute)
	res, err := packet.Build(f.ctx, f.st, packet.Params{From: from, To: f.clock.now(), Now: f.clock.now(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if got := rowOf(t, res.Packet, waits).State; got != gate.StateDegraded {
		t.Errorf("the waiting change is %s", got)
	}
	if got := rowOf(t, res.Packet, cleared).State; got == gate.StateDegraded {
		t.Errorf("the cleared change is %s", got)
	}
}
