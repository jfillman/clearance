package gate_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/packet"
)

// step registers, applies and reports a minute apart, so that each record has a time of its own.
type step struct {
	*fixture
	t *testing.T
}

func (s step) register(head, tree string, objects any) string {
	s.t.Helper()
	s.clock.advance(time.Minute)
	return s.fixture.register(s.t, "ci", change(map[string]any{"objects": objects, "treeDigest": treeOf(tree), "head": strings.Repeat(head, 40)})).ID
}

func (s step) apply(id, tree string) {
	s.t.Helper()
	s.applied(id, tree, "")
}

// applied reports an apply of tree for id, with the start time the provider gives, if any.
func (s step) applied(id, tree, started string) {
	s.t.Helper()
	s.clock.advance(time.Minute)
	o := map[string]any{"applied": true, "digests": map[string]any{"sha256": treeOf(tree)}}
	if started != "" {
		o["started_at"] = started
	}
	s.outcome(id, tree, o)
}

func (s step) outcome(id, tree string, o map[string]any) {
	s.t.Helper()
	s.send(id, tree, "hangar-prod", "", o)
}

// send reports an outcome for a cluster; unattached, when set, is why the core does not count it.
func (s step) send(id, tree, cluster, unattached string, o map[string]any) {
	s.t.Helper()
	ev := map[string]any{"ts": evidence.ISO(s.clock.now()), "tool": "deploy.outcome", "boundary": "deployment", "app": "gate-api",
		"destination": map[string]any{"cluster": cluster, "environment": "prod"},
		"target":      "t", "principal": "p", "change": map[string]any{"id": id},
		"subject": map[string]any{"kind": "manifest-tree", "digests": map[string]any{"sha256": treeOf(tree)}}, "outcome": o}
	if unattached != "" {
		ev[gate.Unattached] = unattached
	}
	if _, err := s.svc.RecordOutcome(s.ctx, ev, evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}}); err != nil {
		s.t.Fatal(err)
	}
}

func (s step) exception(id string) {
	s.t.Helper()
	s.clock.advance(time.Minute)
	s.report(s.t, exceptionOf(s.fixture, "out-of-band", id))
}

func (s step) now() string { return evidence.ISO(s.clock.now()) }

// The row of a change, and the assertion on it, by what ended its clearance and what was applied before and after that.
func TestAPacketOfAnApplyAndTheEndOfItsClearance(t *testing.T) {
	const cleared, claimed, not = "cleared", "claimed", "not cleared"
	for _, tc := range []struct {
		name     string
		noTokens bool
		do       func(s step) string
		want     string
		state    string
		others   int // other rows that fail the assertion
	}{
		{"exception, applied", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.apply(id, "1")
			return id
		}, not, "exception", 0},
		{"exception, applied, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.apply(id, "1")
			return id
		}, not, "exception", 0},
		{"applied, exception", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.exception(id)
			return id
		}, cleared, "exception", 0},
		{"applied, exception, synced again", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.exception(id)
			s.apply(id, "1")
			return id
		}, not, "exception", 0},
		{"applied, exception, synced again, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.exception(id)
			s.apply(id, "1")
			return id
		}, not, "exception", 0},
		{"refused attempt, applied", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.report(s.t, exceptionOf(s.fixture, "attempted-refused", id))
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},
		{"applied, synced again", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},
		{"superseded, applied", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, not, "revoked", 0},
		{"applied, superseded, synced again twice", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.register("b", "2", secret)
			s.apply(id, "1")
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},
		{"applied, superseded, exception, synced again", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.register("b", "2", secret)
			s.exception(id)
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},
		{"applied, successor applied", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.apply(s.register("b", "2", imageBump), "2")
			return id
		}, cleared, "applied", 0},
		{"applied, successor applied, applied again", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.apply(s.register("b", "2", imageBump), "2")
			s.apply(id, "1")
			return id
		}, not, "revoked", 0},
		{"applied, superseded, another tree applied, applied again", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.register("b", "2", secret)
			s.apply("ch-0123456789abcdef", "3")
			s.apply(id, "1")
			return id
		}, not, "revoked", 1},
		{"plan applied, digest mismatch", false, func(s step) string {
			c := s.fixture.register(s.t, "ci", tfChange(plan(nil, res("aws_subnet.a", "aws_subnet", create)), nil))
			if c.State != "cleared" {
				s.clearedBy(s.t, c.ID, "erin")
			}
			if _, err := s.svc.Outcome(s.ctx, principals["ci"], c.ID, applied(strings.Repeat("9", 64))); err != nil {
				s.t.Fatal(err)
			}
			return c.ID
		}, cleared, "exception", 0},
		{"horizon passed, applied", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(9 * 24 * time.Hour)
			if _, _, err := s.svc.Refresh(s.ctx); err != nil {
				s.t.Fatal(err)
			}
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},

		{"started before the end, reported after", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(time.Minute)
			started := s.now()
			s.exception(id)
			s.applied(id, "1", started)
			return id
		}, claimed, "applied", 0},
		{"started before the end, reported after, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(time.Minute)
			started := s.now()
			s.register("b", "2", secret)
			s.applied(id, "1", started)
			return id
		}, claimed, "applied", 0},
		{"started before the clear", false, func(s step) string {
			started := s.now()
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.applied(id, "1", started)
			return id
		}, not, "exception", 0},
		{"started in the second of the clear", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			started := strings.TrimSuffix(s.now(), "Z") + ".9Z"
			s.exception(id)
			s.applied(id, "1", started)
			return id
		}, not, "exception", 0},
		{"started in the second of the end", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.applied(id, "1", s.now())
			return id
		}, not, "exception", 0},
		{"started after the end", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.clock.advance(time.Minute)
			s.applied(id, "1", s.now())
			return id
		}, not, "exception", 0},
		{"started at no time", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.exception(id)
			s.applied(id, "1", "yesterday")
			return id
		}, not, "exception", 0},

		{"superseded, applied, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, not, "expired", 0},
		{"applied, superseded, synced again twice, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.register("b", "2", secret)
			s.apply(id, "1")
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},
		{"applied, successor applied, applied again, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.apply(s.register("b", "2", imageBump), "2")
			s.apply(id, "1")
			return id
		}, not, "expired", 0},
		{"applied out of the window's dates, superseded, synced again, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(-3 * time.Hour)
			s.apply(id, "1")
			s.clock.advance(3 * time.Hour)
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, claimed, "applied", 0},
		{"applied out of the window's dates, superseded, synced again", false, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(-3 * time.Hour)
			s.apply(id, "1")
			s.clock.advance(3 * time.Hour)
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, cleared, "applied", 0},
		{"an outcome that does not say, superseded, synced again, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.outcome(id, "1", map[string]any{"phase": "Unknown"})
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, claimed, "applied", 0},
		{"applied, an outcome of its successor that does not say, applied again, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.apply(id, "1")
			s.outcome(s.register("b", "2", imageBump), "2", map[string]any{"phase": "Unknown"})
			s.apply(id, "1")
			return id
		}, claimed, "applied", 0},
		{"a report of another destination out of the window's dates, superseded, applied, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(-3 * time.Hour)
			s.send(id, "1", "elsewhere", "the outcome's "+evidence.NotTheChangesDestination+" (hangar-prod/prod, gate-api): the outcome is recorded, not attached", map[string]any{"applied": true})
			s.clock.advance(3 * time.Hour)
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, not, "expired", 0},
		{"a report that does not count out of the window's dates, superseded, applied, no tokens", true, func(s step) string {
			id := s.register("a", "1", imageBump)
			s.clock.advance(-3 * time.Hour)
			s.send(id, "1", "hangar-prod", evidence.NotTheSendersCluster+" (x): recorded, not counted", map[string]any{"applied": true})
			s.clock.advance(3 * time.Hour)
			s.register("b", "2", secret)
			s.apply(id, "1")
			return id
		}, not, "expired", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := withTokens(t)
			if tc.noTokens {
				f = newGate(t)
			}
			id := tc.do(step{f, t})
			pk := f.packetNow(t)
			row, a := rowOf(t, pk, id), assertion(t, pk, "deploy-cleared-before-apply")
			got := cleared
			switch listed := slices.Contains(a.Seqs, row.Outcome.Seq); {
			case listed && a.ClaimedOnly == 1 && a.Failed == tc.others:
				got = claimed
			case listed && a.ClaimedOnly == 0 && a.Failed == tc.others+1:
				got = not
			case listed || a.ClaimedOnly != 0 || a.Failed != tc.others:
				t.Errorf("assertion %+v", a)
			}
			if got != tc.want || row.State != tc.state {
				t.Errorf("the apply at %d is %s and the state %s, want %s and %s (%+v)", row.Outcome.Seq, got, row.State, tc.want, tc.state, a)
			}
			if row.Clear == nil || !row.ClearVerified {
				t.Errorf("the row's clear is %v, verified %v: the record of the clearance stays", row.Clear, row.ClearVerified)
			}
			if says := strings.Contains(a.Note, "Applied after the clearance ended"); says != (tc.want == not) {
				t.Errorf("note: %s", a.Note)
			}
			if says := strings.Contains(a.Note, "Claimed only."); says != (tc.want == claimed) {
				t.Errorf("note: %s", a.Note)
			}
		})
	}
}

// A later report whose start time fits does not take the place of an apply that was not cleared, and the note says whose claim a start time is.
func TestAPacketOfTwoAppliesAfterTheEnd(t *testing.T) {
	f, _ := withTokens(t)
	s := step{f, t}
	id := s.register("a", "1", imageBump)
	s.clock.advance(time.Minute)
	started := s.now()
	s.exception(id)
	s.applied(id, "1", started)
	if a := assertion(t, f.packetNow(t), "deploy-cleared-before-apply"); a.Status != "claimed-only" || !strings.Contains(a.Note, "the start time is the provider's claim") {
		t.Errorf("%+v", a)
	}
	s.apply(id, "1")
	bad := rowOf(t, f.packetNow(t), id).Outcome.Seq
	s.applied(id, "1", started)
	pk := f.packetNow(t)
	if a := assertion(t, pk, "deploy-cleared-before-apply"); a.Status != "not-met" || !slices.Equal(a.Seqs, []int64{bad}) {
		t.Errorf("%+v, want the apply at %d", a, bad)
	}
	if got := rowOf(t, pk, id).State; got != "exception" {
		t.Errorf("state %s", got)
	}
}

// An apply that the window does not show can leave the last apply's clearance open. It does not undo the uncleared one before it.
func TestAnUnclearedApplyStaysBesideAnUnknownOrder(t *testing.T) {
	f := newGate(t)
	s := step{f, t}
	id := s.register("a", "1", imageBump)
	s.register("b", "2", secret)
	s.apply(id, "1")
	bad := rowOf(t, f.packetNow(t), id).Outcome.Seq
	s.clock.advance(-3 * time.Hour)
	s.apply(id, "1")
	s.clock.advance(3 * time.Hour)
	s.apply(id, "1")
	pk := f.packetNow(t)
	if a := assertion(t, pk, "deploy-cleared-before-apply"); a.Status != "not-met" || !slices.Equal(a.Seqs, []int64{bad}) {
		t.Errorf("%+v, want the apply at %d", a, bad)
	}
	if got := rowOf(t, pk, id).State; got != "expired" {
		t.Errorf("state %s", got)
	}
}

// An approver without an approval_seq is on the row's printed line, with the reason.
func TestAPacketSaysWhyAnApprovalHasNoRecord(t *testing.T) {
	const before, none = "approval recorded before this packet's window, so its record is not named: ", "no single record of this packet fits the approval, so none is named: "
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, f *fixture)
		want string
	}{
		{"both named", func(t *testing.T, f *fixture) {
			f.clearedBy(t, f.register(t, "ci", change(map[string]any{"objects": secret})).ID, "erin", "root")
		}, ""},
		{"before the window", func(t *testing.T, f *fixture) {
			f.clock.advance(-2 * time.Hour)
			id := f.register(t, "ci", change(map[string]any{"objects": secret})).ID
			f.clearedBy(t, id, "erin")
			f.clock.advance(2 * time.Hour)
			f.clearedBy(t, id, "root")
		}, before + "user:erin"},
		{"two records fit", func(t *testing.T, f *fixture) {
			id := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": treeOf("1")})).ID
			f.clearedBy(t, id, "erin")
			f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": treeOf("2")}))
			f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": treeOf("1")}))
			f.clearedBy(t, id, "erin", "root")
		}, none + "user:erin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGate(t)
			tc.do(t, f)
			pk := f.packetNow(t)
			h := pk.HumanCleared[0]
			want := h.Statement
			if tc.want != "" {
				want += "; " + tc.want
			}
			if h.Printed != want {
				t.Errorf("printed %q, want %q", h.Printed, want)
			}
		})
	}
}

// An apply before the clear that ended the change's wait, and what a later clearance and a later sync leave of it.
func TestAPacketOfAnApplyBeforeItsClearance(t *testing.T) {
	twoPeople := func(s step) string { return s.register("a", "1", secret) }
	clear := func(s step, id string, people ...string) {
		s.clock.advance(time.Minute)
		s.clearedBy(s.t, id, people...)
	}
	for _, tc := range []struct {
		name  string
		do    func(s step) string
		bad   int // which deploy.outcome of the chain is not cleared, from 1; 0 for none
		notes bool
		state string
	}{
		{"applied, cleared, synced again", func(s step) string {
			id := twoPeople(s)
			s.apply(id, "1")
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 1, true, "applied"},
		{"one approval, applied, the other, synced again", func(s step) string {
			id := twoPeople(s)
			clear(s, id, "erin")
			s.apply(id, "1")
			clear(s, id, "root")
			s.apply(id, "1")
			return id
		}, 1, true, "applied"},
		{"applied twice, cleared, synced again", func(s step) string {
			id := twoPeople(s)
			s.apply(id, "1")
			s.apply(id, "1")
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 1, true, "applied"},
		{"applied, cleared", func(s step) string {
			id := twoPeople(s)
			s.apply(id, "1")
			clear(s, id, "erin", "root")
			return id
		}, 1, true, "cleared"},
		{"applied, not cleared", func(s step) string {
			id := twoPeople(s)
			s.apply(id, "1")
			return id
		}, 1, false, "applied"},
		{"applied in a wait for the ledger, synced again", func(s step) string {
			s.clock.advance(time.Minute)
			id := waiting(s.t, s.fixture, "")
			s.apply(id, "1")
			s.svc.Evidence.(*holdKnob).on.Store(false)
			s.clock.advance(time.Minute)
			if ids, err := s.svc.SettleEvidence(s.ctx); err != nil || len(ids) != 1 {
				s.t.Fatal(ids, err)
			}
			s.apply(id, "1")
			return id
		}, 1, true, "applied"},
		{"registered before the window, applied, cleared, synced again", func(s step) string {
			s.clock.advance(-2 * time.Hour)
			id := twoPeople(s)
			s.clock.advance(2 * time.Hour)
			s.apply(id, "1")
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 1, true, "applied"},
		{"cleared before the window, applied, synced again", func(s step) string {
			s.clock.advance(-2 * time.Hour)
			id := twoPeople(s)
			clear(s, id, "erin", "root")
			s.clock.advance(2 * time.Hour)
			s.apply(id, "1")
			s.apply(id, "1")
			return id
		}, 2, false, "applied"},
		{"failed, cleared, applied", func(s step) string {
			id := twoPeople(s)
			s.outcome(id, "1", map[string]any{"applied": false})
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 0, false, "rolled-back"},
		{"an outcome that does not say, cleared, applied", func(s step) string {
			id := twoPeople(s)
			s.outcome(id, "1", map[string]any{"phase": "Unknown"})
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 0, false, "applied"},
		{"a report that does not count, cleared, applied", func(s step) string {
			id := twoPeople(s)
			s.send(id, "1", "hangar-prod", evidence.NotTheSendersCluster+" (hangar-prod)", map[string]any{"applied": true})
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 0, false, "applied"},
		{"a report of another destination, cleared, applied", func(s step) string {
			id := twoPeople(s)
			s.send(id, "1", "hangar-dev", "", map[string]any{"applied": true})
			clear(s, id, "erin", "root")
			s.apply(id, "1")
			return id
		}, 0, false, "applied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := withTokens(t)
			id := tc.do(step{f, t})
			var outcomes []int64
			for _, r := range f.records(t, "deploy.outcome") {
				seq, _ := gate.SeqInt(r["seq"])
				outcomes = append(outcomes, seq)
			}
			pk := f.packetNow(t)
			row, a := rowOf(t, pk, id), assertion(t, pk, "deploy-cleared-before-apply")
			if tc.bad > 0 {
				if want := outcomes[tc.bad-1]; a.Failed != 1 || a.Supported != 0 || !slices.Equal(a.Seqs, []int64{want}) {
					t.Errorf("%+v, want the apply at %d not cleared", a, want)
				}
			} else if a.Supported != 1 || a.ClaimedOnly != 0 || slices.Contains(a.Seqs, row.Outcome.Seq) {
				t.Errorf("%+v, want the apply at %d cleared", a, row.Outcome.Seq)
			}
			if row.State != tc.state {
				t.Errorf("state %s, want %s", row.State, tc.state)
			}
			if says := strings.Contains(a.Note, "Applied before the clearance"); says != tc.notes || strings.Contains(a.Note, "Applied after the clearance ended") {
				t.Errorf("note: %s", a.Note)
			}
			if row.Clear != nil && !slices.Contains(sampled(t, pk), *row.Clear) {
				t.Errorf("the change's clear %d is not in the sampling frame", *row.Clear)
			}
			csvs, err := packet.CSVs(pk)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range strings.Split(string(csvs["changes.csv"]), "\n") {
				if strings.HasPrefix(l, id+",") && !strings.Contains(l, ","+tc.state+",") {
					t.Errorf("changes.csv: %s", l)
				}
			}
			if want := fmt.Sprintf(",%s,%d,%d,%d,%d,", a.Status, a.Population, a.Supported, a.ClaimedOnly, a.Failed); !strings.Contains(string(csvs["assertions.csv"]), want) {
				t.Errorf("assertions.csv does not have %s", want)
			}
		})
	}
}

// An apply before the clearance and one after its end are two reasons, and both are named.
func TestAPacketOfAnApplyBeforeAndAfterItsClearance(t *testing.T) {
	f, _ := withTokens(t)
	s := step{f, t}
	id := s.register("a", "1", secret)
	s.apply(id, "1")
	first := rowOf(t, f.packetNow(t), id).Outcome.Seq
	f.clearedBy(t, id, "erin", "root")
	s.exception(id)
	s.apply(id, "1")
	pk := f.packetNow(t)
	row, a := rowOf(t, pk, id), assertion(t, pk, "deploy-cleared-before-apply")
	if a.Population != 1 || a.Failed != 1 || !slices.Equal(a.Seqs, []int64{first, row.Outcome.Seq}) || row.State != "exception" ||
		!strings.Contains(a.Note, "Applied before the clearance") || !strings.Contains(a.Note, "Applied after the clearance ended") {
		t.Errorf("state %s, %+v", row.State, a)
	}
}
