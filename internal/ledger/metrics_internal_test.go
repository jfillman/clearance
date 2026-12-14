package ledger

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Each ledger state gives exactly one 1 in clearance_ledger_state, on its own series, with all five series written.
func TestMetricsOneStateAtATime(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for _, tc := range []struct {
		want string
		set  func(s *Service)
	}{
		{StateCurrent, func(s *Service) { s.chainN, s.witnessed = 5, 5 }},
		{StateCheckpointing, func(s *Service) { s.chainN, s.witnessed, s.progress = 7, 5, now }},
		{StateStalled, func(s *Service) { s.chainN, s.witnessed, s.progress = 7, 5, now.Add(-2*time.Minute) }},
		{StateWitnessUnavailable, func(s *Service) {
			s.chainN, s.witnessed = 7, 5
			s.witness["https://w.example.com/add-checkpoint"] = WitnessStatus{State: "unavailable"}
		}},
		{StateWitnessRejected, func(s *Service) {
			s.chainN, s.witnessed = 7, 5
			s.witness["https://w.example.com/add-checkpoint"] = WitnessStatus{State: "rejected", Detail: "HTTP 403"}
		}},
	} {
		t.Run(tc.want, func(t *testing.T) {
			s := &Service{cfg: Config{StallAfter: time.Minute}, lg: &Log{origin: "example"}, clock: func() time.Time { return now },
				witness: map[string]WitnessStatus{}, progress: now}
			tc.set(s)
			if got := s.Status(context.Background()).State; got != tc.want {
				t.Fatalf("the fixture is in %s, want %s", got, tc.want)
			}
			var b strings.Builder
			if err := s.WriteMetrics(&b); err != nil {
				t.Fatal(err)
			}
			ones := 0
			for _, state := range States {
				line := `clearance_ledger_state{state="` + state + `"} `
				switch {
				case strings.Contains(b.String(), line+"1\n"):
					ones++
					if state != tc.want {
						t.Errorf("%s is 1 in state %s", state, tc.want)
					}
				case !strings.Contains(b.String(), line+"0\n"):
					t.Errorf("no series for %s:\n%s", state, b.String())
				}
			}
			if ones != 1 {
				t.Fatalf("%d states are 1, want exactly one:\n%s", ones, b.String())
			}
			if !strings.Contains(b.String(), "clearance_ledger_pending_records "+map[bool]string{true: "0", false: "2"}[tc.want == StateCurrent]+"\n") {
				t.Errorf("pending records:\n%s", b.String())
			}
		})
	}
}
