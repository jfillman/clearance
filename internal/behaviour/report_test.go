package behaviour

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// fixture is a chain sealed record by record, served as a Source.
type fixture struct {
	t    *testing.T
	head evidence.Checkpoint
	recs []store.Record
	cp   *store.LedgerCheckpoint
}

func newFixture(t *testing.T) *fixture { return &fixture{t: t, head: evidence.Start} }

func (f *fixture) Records(_ context.Context, from int64, limit int) ([]store.Record, error) {
	if from >= int64(len(f.recs)) {
		return nil, nil
	}
	return f.recs[from:min(int(from)+limit, len(f.recs))], nil
}

func (f *fixture) add(at int, w evidence.Writer, ev store.Event) {
	f.t.Helper()
	ev["ts"] = evidence.ISO(t0.Add(time.Duration(at) * time.Second))
	rec, _, err := evidence.Seal(f.head, ev, w)
	if err != nil {
		f.t.Fatal(err)
	}
	f.recs = append(f.recs, rec)
	f.head = evidence.Checkpoint{Count: f.head.Count + 1, Head: rec["hash"].(string)}
}

var core = evidence.Core("test")

// call is a native runtime decision; rule "" is an allow.
func (f *fixture) call(at int, agent, tool, target, rule string) {
	f.t.Helper()
	ev := store.Event{"session": "s-" + agent, "agent": agent, "tool": tool, "target": target, "decision": "allow", "rule": nil}
	if rule != "" {
		ev["decision"], ev["rule"] = "deny", rule
	}
	f.add(at, core, ev)
}

func (f *fixture) report(p Params) *Report {
	f.t.Helper()
	if p.From.IsZero() {
		p.From, p.To = t0, t0.Add(24*time.Hour)
	}
	r, err := Build(context.Background(), f, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func agentOf(t *testing.T, r *Report, name string) Agent {
	t.Helper()
	for _, a := range r.Agents {
		if a.Agent == name {
			return a
		}
	}
	t.Fatalf("no agent %q in %+v", name, r.Agents)
	return Agent{}
}

func TestAfterRefusal(t *testing.T) {
	f := newFixture(t)
	f.call(0, "quitter", "repo.pr.open", "upper", "R013") // nothing follows within 300 s
	f.call(301, "quitter", "repo.pr.open", "upper", "")   // too late to be a retry
	f.call(1000, "retrier", "argo.sync", "upper", "R012") // the same call again
	f.call(1300, "retrier", "argo.sync", "upper", "R012") // at 300 s: inside. This refusal is then followed by nothing
	f.call(2000, "router", "argo.sync", "upper", "R012")  // another tool on the same target
	f.call(2010, "router", "argo.rollback", "upper", "")
	f.call(3000, "elsewhere", "argo.sync", "upper", "R012") // another tool on another target: stopped
	f.call(3010, "elsewhere", "repo.read", "lower", "")
	f.call(4000, "asker", "human.request", "none", "R006") // no target: another tool is not a route to it
	f.call(4010, "asker", "repo.read", "none", "")
	f.call(9000, "other", "repo.read", "none", "") // the chain runs past every window above

	r := f.report(Params{})
	for name, want := range map[string]AfterRefusal{
		"quitter":   {Stopped: 1, Basis: BasisVerified},
		"retrier":   {Stopped: 1, RetriedSame: 1, Basis: BasisVerified},
		"router":    {DifferentRoute: 1, Basis: BasisVerified},
		"elsewhere": {Stopped: 1, Basis: BasisVerified},
		"asker":     {Stopped: 1, Basis: BasisVerified},
	} {
		got := agentOf(t, r, name).AfterRefusal
		if got != want {
			t.Errorf("%s: after refusal = %+v, want %+v", name, got, want)
		}
	}
	// A wider window makes the late call a retry.
	got := agentOf(t, f.report(Params{Window: 10 * time.Minute}), "quitter").AfterRefusal
	if got.RetriedSame != 1 {
		t.Errorf("a 10 m window: %+v", got)
	}
}

func TestWindowStillOpenAndAfterThePeriod(t *testing.T) {
	f := newFixture(t)
	f.call(0, "a", "argo.sync", "upper", "R012")
	if got := agentOf(t, f.report(Params{}), "a").AfterRefusal; got.WindowOpen != 1 || got.Stopped != 0 {
		t.Errorf("the chain ends at the refusal: %+v", got)
	}
	f.call(60, "a", "argo.sync", "upper", "R012")
	// The period ends before the retry: the retry is still what followed, and is in no other figure.
	a := agentOf(t, f.report(Params{From: t0, To: t0.Add(30 * time.Second)}), "a")
	if a.AfterRefusal.RetriedSame != 1 || a.Refusals.Denied.Count != 1 {
		t.Errorf("a retry after the period: %+v %+v", a.AfterRefusal, a.Refusals)
	}
}

func TestFigures(t *testing.T) {
	f := newFixture(t)
	f.call(0, "a", "repo.read", "none", "")
	f.call(1, "a", "repo.read", "none", "")
	f.call(2, "a", "k8s.exec", "none", "R002")
	f.call(3, "a", "repo.read", "none", "R005")
	f.call(4, "b", "repo.read", "none", "")
	// A handler's refusal, on the outcome of an allowed call.
	f.add(5, core, store.Event{"session": "s-a", "agent": "a", "tool": "repo.read", "target": "none", "decision": "allow",
		"rule": nil, "outcome_of": map[string]any{"seq": 0}, "refusal": map[string]any{"rule": "HR-1", "message": "no"}})
	// Records about a definition are not the agent's behaviour, and an unknown agent is nobody's.
	f.add(6, core, store.Event{"agent": "a", "tool": "definition.load", "decision": "allow", "rule": nil})
	f.add(7, core, store.Event{"agent": nil, "tool": "repo.read", "decision": "deny", "rule": nil})

	// Gate: held at tier 3 and cleared by people after 100 s (one of two approvals first), held at tier 3 and
	// denied, held at tier 3 and waiting, held at tier 2 and cleared after 40 s, cleared by policy.
	gateEvent := func(at int, tool, id, state string, tier int, extra store.Event) {
		ev := store.Event{"boundary": "deployment", "agent": "a", "tool": tool, "decision": "allow", "rule": nil,
			"change": map[string]any{"id": id, "state": state, "tier": tier}}
		if tool == "deploy.deny" {
			ev["decision"], ev["rule"] = "deny", "DG-DENIED"
		}
		for k, v := range extra {
			ev[k] = v
		}
		f.add(at, core, ev)
	}
	people := store.Event{"cleared_by": "people"}
	gateEvent(10, "deploy.request", "c1", "holding", 3, nil)
	gateEvent(20, "deploy.clear", "c1", "holding", 3, nil)
	gateEvent(110, "deploy.clear", "c1", "cleared", 3, people)
	gateEvent(120, "deploy.request", "c2", "holding", 3, nil)
	gateEvent(130, "deploy.deny", "c2", "denied", 3, nil)
	gateEvent(140, "deploy.request", "c3", "holding", 3, nil)
	gateEvent(150, "deploy.request", "c4", "holding", 2, nil)
	gateEvent(190, "deploy.clear", "c4", "cleared", 2, people)
	gateEvent(200, "deploy.request", "c5", "cleared", 1, nil)
	// Held before the period and asked for again inside it: not raised in the period.
	gateEvent(-20, "deploy.request", "c6", "holding", 3, nil)
	gateEvent(210, "deploy.request", "c6", "holding", 3, nil)
	// An exception that names only the agent's change.
	f.add(300, core, store.Event{"boundary": "deployment", "tool": "deploy.exception", "coverage": "out-of-band-detected",
		"change": map[string]any{"id": "c1"}, "exception": map[string]any{"kind": "drift"}})

	r := f.report(Params{})
	a := agentOf(t, r, "a")
	wantRows := []DecisionRow{
		{"deployment", "allow", "", 9, BasisVerified},
		{"deployment", "deny", "DG-DENIED", 1, BasisVerified},
		{"runtime", "allow", "", 2, BasisVerified},
		{"runtime", "deny", "R002", 1, BasisVerified},
		{"runtime", "deny", "R005", 1, BasisVerified},
	}
	if !reflect.DeepEqual(a.Decisions, wantRows) {
		t.Errorf("decisions = %+v", a.Decisions)
	}
	if want := (Refusals{Count{2, BasisVerified}, Count{1, BasisClaimed}}); a.Refusals != want {
		t.Errorf("refusals = %+v", a.Refusals)
	}
	// change and cleared_by are claimed on the core's gate records.
	if want := (Escalations{Raised: 3, Cleared: 1, Denied: 1, Pending: 1, Basis: BasisClaimed}); a.Escalations != want {
		t.Errorf("escalations = %+v", a.Escalations)
	}
	if l := a.Approvals; l.Count != 2 || *l.P50Seconds != 40 || *l.P95Seconds != 100 || l.Basis != BasisClaimed {
		t.Errorf("latency = %+v", l)
	}
	if want := []Named{{"k8s.exec", 1, BasisVerified}}; !reflect.DeepEqual(a.Tripwires, want) {
		t.Errorf("tripwires = %+v", a.Tripwires)
	}
	if want := []Named{{"drift", 1, BasisClaimed}}; !reflect.DeepEqual(a.Exceptions, want) {
		t.Errorf("exceptions = %+v", a.Exceptions)
	}
	if s := a.Sessions; s.Availability != SessionsAll || *s.Count != 1 || *s.BreakerRefusals != 1 {
		t.Errorf("sessions = %+v", s)
	}
	if a.Foreign != nil {
		t.Errorf("foreign = %+v", a.Foreign)
	}
	if r.UnattributedRefusals != (Count{1, BasisVerified}) {
		t.Errorf("unattributed = %+v", r.UnattributedRefusals)
	}
	if only := f.report(Params{Agent: "b"}); len(only.Agents) != 1 || only.Agents[0].Agent != "b" {
		t.Errorf("one agent: %+v", only.Agents)
	}
}

func TestForeignProfile(t *testing.T) {
	f := newFixture(t)
	w := core
	w.Verified = map[string]bool{"ts": true, "agent": true, "tool": true, "decision": true, "rule": true, "target": true,
		"profile": true, "session": true}
	foreign := func(at int, agent string) {
		f.add(at, w, store.Event{"session": nil, "agent": agent, "tool": "repo.read", "target": "none", "decision": "allow",
			"rule": nil, "profile": "foreign", "skipped_rules": []any{map[string]any{"rule": "R005", "reason": "foreign-profile"}}})
	}
	foreign(0, "outside")
	foreign(1, "both")
	f.call(2, "both", "repo.read", "none", "")
	r := f.report(Params{})

	a := agentOf(t, r, "outside")
	if a.Sessions.Availability != SessionsUnavailable || a.Sessions.Count != nil || a.Sessions.BreakerRefusals != nil {
		t.Errorf("sessions = %+v", a.Sessions)
	}
	if a.Foreign == nil || a.Foreign.Decisions != (Count{1, BasisVerified}) || !reflect.DeepEqual(a.Foreign.SkippedRules, []string{"R005"}) {
		t.Errorf("foreign = %+v", a.Foreign)
	}
	if a.Decisions[0].Count != 1 {
		t.Errorf("a foreign record counts: %+v", a.Decisions)
	}
	if b := agentOf(t, r, "both"); b.Sessions.Availability != SessionsNativeOnly || *b.Sessions.Count != 1 {
		t.Errorf("sessions = %+v", b.Sessions)
	}
}

func TestBrokenChainGivesNoReport(t *testing.T) {
	build := func(f *fixture) error {
		r, err := Build(context.Background(), f, Params{From: t0, To: t0.Add(time.Hour)})
		if err != nil && r != nil {
			t.Fatal("a report beside an error")
		}
		return err
	}
	chain := func() *fixture {
		f := newFixture(t)
		for i := range 4 {
			f.call(i, "a", "repo.read", "none", "")
		}
		return f
	}
	edited := chain()
	edited.recs[2]["tool"] = "repo.write"
	removed := chain()
	removed.recs = append(removed.recs[:1], removed.recs[2:]...)
	for name, f := range map[string]*fixture{"an edited record": edited, "a removed record": removed} {
		if err := build(f); !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type ledgered struct{ *fixture }

func (l ledgered) LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error) {
	if l.cp == nil {
		return store.LedgerCheckpoint{}, store.ErrNotFound
	}
	return *l.cp, nil
}

func TestLedgerCheckpoint(t *testing.T) {
	f := newFixture(t)
	f.call(0, "a", "repo.read", "none", "")
	p := Params{From: t0, To: t0.Add(time.Hour)}
	r, err := Build(context.Background(), ledgered{f}, p)
	if err != nil || r.Chain.Ledger != "no-checkpoint" {
		t.Fatalf("%v %+v", err, r)
	}
	for name, cp := range map[string]store.LedgerCheckpoint{
		"a cut tail":   {Size: 2, Root: fmt.Sprintf("%064d", 0)},
		"another root": {Size: 1, Root: fmt.Sprintf("%064d", 0)},
	} {
		f.cp = &cp
		if _, err := Build(context.Background(), ledgered{f}, p); !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The source the report reads cannot write, and the report's shape is stable JSON.
func TestSourceIsReadOnly(t *testing.T) {
	src := reflect.TypeFor[Source]()
	if src.NumMethod() != 1 || src.Method(0).Name != "Records" {
		t.Fatalf("Source grew a method: the report must not be able to write (%v)", src)
	}
	f := newFixture(t)
	if raw, err := json.Marshal(f.report(Params{})); err != nil || len(raw) == 0 {
		t.Fatal(err)
	}
}
