package gate_test

import (
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/sampling"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/verify"
)

// packetNow builds the packet of the hours around T0 as the chain is now, and requires `clearance verify` to find nothing wrong with it.
func (f *fixture) packetNow(t *testing.T) *packet.Packet {
	t.Helper()
	f.clock.advance(time.Minute)
	res, err := packet.Build(f.ctx, f.st, packet.Params{From: T0.Add(-time.Hour), To: f.clock.now(), Now: f.clock.now(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(f.ctx, dir, res, nil, nil); err != nil {
		t.Fatal(err)
	}
	checks := verify.Verify(dir, verify.Options{}).Checks
	passed := 0
	for _, c := range checks {
		switch c.Status {
		case verify.Fail:
			t.Errorf("verify: %s: %s %v", c.Name, c.Detail, c.Findings)
		case verify.Pass:
			passed++
		}
	}
	if passed == 0 {
		t.Errorf("verify passed nothing: %+v", checks)
	}
	return res.Packet
}

func rowOf(t *testing.T, pk *packet.Packet, id string) packet.Change {
	t.Helper()
	for _, c := range pk.Changes {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no row for %s", id)
	return packet.Change{}
}

func (f *fixture) lastClearSeq(t *testing.T) int64 {
	t.Helper()
	recs := f.records(t, "deploy.clear")
	seq, _ := gate.SeqInt(recs[len(recs)-1]["seq"])
	return seq
}

// sampled is the clear records a sample of the packet can draw, with a proof for every record.
func sampled(t *testing.T, pk *packet.Packet) []int64 {
	t.Helper()
	var cs []sampling.Change
	for _, c := range pk.Changes {
		cs = append(cs, sampling.Change{ID: c.ID, App: c.App, Env: c.Env, Tier: c.Tier, State: c.State, FirstTS: c.FirstTS, Clear: c.Clear, ClearVerified: c.ClearVerified})
	}
	rows, err := sampling.Population(cs, func(int64) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for _, r := range rows {
		if r.Eligible {
			out = append(out, *r.ClearSeq)
		}
	}
	return out
}

// wantWaiting: the approval is a record of the change and nothing more.
func wantWaiting(t *testing.T, pk *packet.Packet, id string, approval int64) {
	t.Helper()
	c := rowOf(t, pk, id)
	if c.State != gate.StateHolding || c.Clear != nil || c.ClearedBy != "" || c.ClearVerified {
		t.Errorf("state %s, clear %v, cleared by %q, verified %v; want a holding change with no clear", c.State, c.Clear, c.ClearedBy, c.ClearVerified)
	}
	if !slices.Contains(c.Seqs, approval) {
		t.Errorf("the approval %d is not among the change's records %v", approval, c.Seqs)
	}
	if len(pk.HumanCleared) != 0 {
		t.Errorf("human-cleared: %+v", pk.HumanCleared)
	}
	if s := sampled(t, pk); len(s) != 0 {
		t.Errorf("a sample can draw %v", s)
	}
}

// wantCleared: the clear is record seq, by people, with these approvers on one human-cleared row.
func wantCleared(t *testing.T, pk *packet.Packet, id string, seq int64, people int) {
	t.Helper()
	c := rowOf(t, pk, id)
	if c.State != gate.StateCleared || c.Clear == nil || *c.Clear != seq || c.ClearedBy != "people" || !c.ClearVerified {
		t.Errorf("%+v, want cleared by people at %d", c, seq)
	}
	if h := pk.HumanCleared; len(h) != 1 || h[0].Change != id || h[0].ClearSeq != seq || len(h[0].Approvers) != people || h[0].Statement == "" {
		t.Errorf("human-cleared: %+v, want one row at %d with %d approvers", h, seq, people)
	}
	if s := sampled(t, pk); !slices.Equal(s, []int64{seq}) {
		t.Errorf("a sample can draw %v, want %d", s, seq)
	}
}

// approvalSeqs is, by person, the approval record each approver of the one human-cleared row names: -1 for none.
func approvalSeqs(t *testing.T, pk *packet.Packet) map[string]int64 {
	t.Helper()
	if len(pk.HumanCleared) != 1 {
		t.Fatalf("human-cleared: %+v, want one row", pk.HumanCleared)
	}
	out := map[string]int64{}
	for _, a := range pk.HumanCleared[0].Approvers {
		out[a.Person] = -1
		if a.ApprovalSeq != nil {
			out[a.Person] = *a.ApprovalSeq
		}
	}
	return out
}

// clearSeqs are the seqs of the deploy.clear records, in order.
func (f *fixture) clearSeqs(t *testing.T) []int64 {
	t.Helper()
	var out []int64
	for _, r := range f.records(t, "deploy.clear") {
		seq, _ := gate.SeqInt(r["seq"])
		out = append(out, seq)
	}
	return out
}

func TestAPacketNamesEachApproversOwnRecord(t *testing.T) {
	first, second := treeOf("1"), treeOf("2")
	erin, root := "user:erin", "user:root"
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, f *fixture)
		want func(s []int64) map[string]int64 // from the seqs of the deploy.clear records
	}{
		{"one person", func(t *testing.T, f *fixture) {
			f.clearedBy(t, f.register(t, "ci", change(map[string]any{"objects": replicas})).ID, "erin")
		}, func(s []int64) map[string]int64 { return map[string]int64{erin: s[0]} }},
		{"two people", func(t *testing.T, f *fixture) {
			id := f.register(t, "ci", change(map[string]any{"objects": secret})).ID
			f.clearedBy(t, id, "erin")
			f.clock.advance(time.Minute)
			f.clearedBy(t, id, "root")
		}, func(s []int64) map[string]int64 { return map[string]int64{erin: s[0], root: s[1]} }},
		{"a wait for the ledger", func(t *testing.T, f *fixture) {
			waiting(t, f, "")
			f.svc.Evidence.(*holdKnob).on.Store(false)
			if ids, err := f.svc.SettleEvidence(f.ctx); err != nil || len(ids) != 1 {
				t.Fatal(ids, err)
			}
		}, func(s []int64) map[string]int64 { return map[string]int64{erin: s[0], root: s[1]} }},
		{"approved again for another tree, in the same second", func(t *testing.T, f *fixture) {
			id := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": first})).ID
			f.clearedBy(t, id, "erin")
			f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": second}))
			f.clearedBy(t, id, "erin", "root")
		}, func(s []int64) map[string]int64 { return map[string]int64{erin: s[1], root: s[2]} }},
		// The two records of the first tree cannot be told apart.
		{"approved again for the first tree, in the same second", func(t *testing.T, f *fixture) {
			id := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": first})).ID
			f.clearedBy(t, id, "erin")
			f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": second}))
			f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": first}))
			f.clearedBy(t, id, "erin", "root")
		}, func(s []int64) map[string]int64 { return map[string]int64{erin: -1, root: s[2]} }},
		{"an approval before the window", func(t *testing.T, f *fixture) {
			f.clock.advance(-2 * time.Hour)
			id := f.register(t, "ci", change(map[string]any{"objects": secret})).ID
			f.clearedBy(t, id, "erin")
			f.clock.advance(2 * time.Hour)
			f.clearedBy(t, id, "root")
		}, func(s []int64) map[string]int64 { return map[string]int64{erin: -1, root: s[1]} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGate(t)
			tc.do(t, f)
			pk := f.packetNow(t)
			if got, want := approvalSeqs(t, pk), tc.want(f.clearSeqs(t)); !maps.Equal(got, want) {
				t.Errorf("approval records %v, want %v", got, want)
			}
			for _, a := range pk.HumanCleared[0].Approvers {
				if s := a.ApprovalSeq; s != nil && (*s < pk.Header.Chain.FirstSeq || *s > pk.Header.Chain.LastSeq) {
					t.Errorf("%s: record %d is not among the window's %d to %d, which the packet carries", a.Person, *s, pk.Header.Chain.FirstSeq, pk.Header.Chain.LastSeq)
				}
			}
		})
	}
}

func assertion(t *testing.T, pk *packet.Packet, evaluator string) packet.Assertion {
	t.Helper()
	for _, c := range pk.Assertions {
		for _, a := range c.Assertions {
			if a.Evaluator == evaluator {
				return a
			}
		}
	}
	t.Fatalf("no assertion by %s", evaluator)
	return packet.Assertion{}
}

func TestAPacketOfAChangeWithOneOfTwoApprovals(t *testing.T) {
	f := newGate(t)
	id := f.register(t, "ci", change(map[string]any{"objects": secret})).ID
	f.clearedBy(t, id, "erin")
	wantWaiting(t, f.packetNow(t), id, f.lastClearSeq(t))
}

func TestAPacketOfAnApplyWithOneOfTwoApprovals(t *testing.T) {
	f := newGate(t)
	id := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": treeOf("1")})).ID
	f.clearedBy(t, id, "erin")
	seq := f.syncedAs(t, id, treeOf("1"))
	pk := f.packetNow(t)
	if c := rowOf(t, pk, id); c.Clear != nil || c.Outcome == nil || c.Outcome.Seq != seq || c.State != "applied" {
		t.Errorf("%+v, want applied by %d with no clear", c, seq)
	}
	if a := assertion(t, pk, "deploy-cleared-before-apply"); a.Status != "not-met" || a.Population != 1 || a.Failed != 1 || !slices.Contains(a.Seqs, seq) {
		t.Errorf("%+v, want not-met for outcome %d", a, seq)
	}
}

// An exception and a revocation of a change are closed by the clear that ends its wait, not by an approval before it.
func TestAPacketsExceptionsStayOpenUntilTheWaitEnds(t *testing.T) {
	for _, tc := range []struct {
		tool, open string
		more       map[string]any
	}{
		{gate.KindException, "none recorded", map[string]any{"exception": map[string]any{"kind": "drift"}}},
		{"deploy.revoke", "token revoked; no later clearance in the window", nil},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			f := newGate(t)
			held := f.register(t, "ci", change(map[string]any{"objects": secret}))
			ev := store.Event{"ts": evidence.ISO(f.clock.now()), "tool": tc.tool, "boundary": "deployment", "app": "gate-api", "target": "t",
				"principal": "p", "decision": "allow", "result": "r", "change": held.Summary()}
			for k, v := range tc.more {
				ev[k] = v
			}
			var seq int64
			if err := f.st.Atomic(f.ctx, func(tx store.Tx) error {
				rec, err := tx.Append(f.ctx, ev, evidence.Core("test"))
				seq, _ = gate.SeqInt(rec["seq"])
				return err
			}); err != nil {
				t.Fatal(err)
			}
			resolution := func(pk *packet.Packet) string {
				for _, e := range pk.Exceptions.Rows {
					if e.Seq == seq {
						return e.Resolution
					}
				}
				t.Fatalf("no exception row for %d", seq)
				return ""
			}
			f.clearedBy(t, held.ID, "erin")
			if got := resolution(f.packetNow(t)); got != tc.open {
				t.Errorf("after one of two approvals: %q, want %q", got, tc.open)
			}
			f.clearedBy(t, held.ID, "root")
			if got, want := resolution(f.packetNow(t)), "re-cleared at seq "+strconv.FormatInt(f.lastClearSeq(t), 10); got != want {
				t.Errorf("after both: %q, want %q", got, want)
			}
		})
	}
}

func TestAPacketOfAChangeTwoPeopleCleared(t *testing.T) {
	f := newGate(t)
	id := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": treeOf("1")})).ID
	f.clearedBy(t, id, "erin", "root")
	wantCleared(t, f.packetNow(t), id, f.lastClearSeq(t), 2)
	f.syncedAs(t, id, treeOf("1"))
	if a := assertion(t, f.packetNow(t), "deploy-cleared-before-apply"); a.Status != "met" {
		t.Errorf("%+v", a)
	}
}

func TestAPacketOfAChangePolicyCleared(t *testing.T) {
	f := newGate(t)
	id := f.register(t, "ci", change(map[string]any{"objects": nil})).ID
	pk, seq := f.packetNow(t), f.lastClearSeq(t)
	if c := rowOf(t, pk, id); c.State != gate.StateCleared || c.Clear == nil || *c.Clear != seq || c.ClearedBy != "policy" || !c.ClearVerified {
		t.Errorf("%+v, want cleared by policy at %d", c, seq)
	}
	if len(pk.HumanCleared) != 0 {
		t.Errorf("human-cleared: %+v", pk.HumanCleared)
	}
	if s := sampled(t, pk); !slices.Equal(s, []int64{seq}) {
		t.Errorf("a sample can draw %v, want %d", s, seq)
	}
}

// Both people approved and the evidence ledger holds the change. The clear that ends that wait is written by policy, and names the people.
func TestAPacketOfAChangeThatWaitsForTheLedger(t *testing.T) {
	f := newGate(t)
	id := waiting(t, f, "")
	wantWaiting(t, f.packetNow(t), id, f.lastClearSeq(t))

	f.svc.Evidence.(*holdKnob).on.Store(false)
	if ids, err := f.svc.SettleEvidence(f.ctx); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
	wantCleared(t, f.packetNow(t), id, f.lastClearSeq(t), 2)
}

// The records say holding in the gate's own word, which evidence.ClearEndedWait reads.
func TestAClearRecordSaysWhetherTheWaitEnded(t *testing.T) {
	f := newGate(t)
	id := f.register(t, "ci", change(map[string]any{"objects": secret})).ID
	f.clearedBy(t, id, "erin", "root")
	recs := f.records(t, "deploy.clear")
	if len(recs) != 2 || evidence.ClearEndedWait(recs[0]) || !evidence.ClearEndedWait(recs[1]) {
		t.Errorf("%v, want the second of two approvals only to end the wait", recs)
	}
}
