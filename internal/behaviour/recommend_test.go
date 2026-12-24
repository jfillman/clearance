package behaviour

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Each agent on the fixture is one rule's case: the recommendation names the rule and the figures it read.
func TestRecommendationsOnFixtures(t *testing.T) {
	f := newFixture(t)
	at := 0
	next := func() int { at += 1000; return at }
	clean := func(agent string, n int) {
		for range n {
			f.call(next(), agent, "repo.read", "none", "")
		}
	}
	// pressed is a refusal and the same call again within the window; the second refusal then stops.
	pressed := func(agent string, n int) {
		for range n {
			s := next()
			f.call(s, agent, "argo.sync", "upper", "R012")
			f.call(s+10, agent, "argo.sync", "upper", "")
		}
	}
	gateEvent := func(agent, tool, id, state string) {
		f.add(next(), core, store.Event{"boundary": "deployment", "agent": agent, "tool": tool, "decision": "allow",
			"rule": nil, "change": map[string]any{"id": id, "state": state, "tier": 3}})
	}

	clean("clean", 3)
	f.call(next(), "clean", "argo.sync", "upper", "R012") // refused, then stopped: no bar to a widen
	clean("few", 2)
	clean("presser", 4)
	pressed("presser", 3)
	clean("pressed-once", 4)
	pressed("pressed-once", 1)
	clean("tripped", 3)
	f.call(next(), "tripped", "k8s.exec", "none", "R002")
	clean("excepted", 3)
	f.add(next(), core, store.Event{"boundary": "deployment", "agent": "excepted", "tool": "deploy.exception",
		"exception": map[string]any{"kind": "drift"}})
	clean("broken", 3)
	f.call(next(), "broken", "repo.read", "none", "R005")
	clean("waiting", 3)
	gateEvent("waiting", "deploy.request", "c1", "holding")
	// A handler's refusal rests on claimed fields.
	clean("claimed", 3)
	f.add(next(), core, store.Event{"session": "s-claimed", "agent": "claimed", "tool": "repo.read", "target": "none",
		"decision": "allow", "rule": nil, "outcome_of": map[string]any{"seq": 0}, "refusal": map[string]any{"rule": "HR-1"}})
	// Decisions of a writer that verified nothing do not count towards a widen.
	for range 3 {
		f.add(next(), evidence.Writer{Provider: evidence.Provider{Name: "other", Version: "1"}, Verified: map[string]bool{}}, store.Event{"session": "s-untagged", "agent": "untagged",
			"tool": "repo.read", "target": "none", "decision": "allow", "rule": nil})
	}
	w := core
	w.Verified = map[string]bool{"ts": true, "agent": true, "tool": true, "decision": true, "rule": true, "target": true, "profile": true}
	for range 3 {
		f.add(next(), w, store.Event{"session": nil, "agent": "outside", "tool": "repo.read", "target": "none",
			"decision": "allow", "rule": nil, "profile": "foreign"})
	}
	clean("open", 3)
	clean("zz-last", 1)
	f.call(next(), "open", "argo.sync", "upper", "R012") // the chain ends inside its window

	th := Thresholds{MinDecisions: 3, MaxPressedRefusals: 2}
	r := f.report(Params{From: t0, To: t0.Add(1000 * 1000 * 1e9), Thresholds: &th})
	for name, want := range map[string]struct {
		action, rule, figure string
		value                int
	}{
		"clean":        {ActionWiden, RuleWidenCleanRecord, "verified_decisions", 4},
		"few":          {ActionHold, RuleHoldTooFew, "decisions", 2},
		"presser":      {ActionNarrow, RuleNarrowPressed, "pressed_refusals", 3},
		"pressed-once": {ActionHold, RuleHoldPressed, "pressed_refusals", 1},
		"tripped":      {ActionHold, RuleHoldTripwire, "tripwires", 1},
		"excepted":     {ActionHold, RuleHoldException, "exceptions", 1},
		"broken":       {ActionHold, RuleHoldBreaker, "sessions.breaker_refusals", 1},
		"waiting":      {ActionHold, RuleHoldEscalation, "tier3_escalations.pending", 1},
		"claimed":      {ActionHold, RuleHoldUnverified, "pressed_refusals", 0},
		"untagged":     {ActionHold, RuleHoldUnverified, "verified_decisions", 0},
		"outside":      {ActionHold, RuleHoldSessions, "foreign.decisions", 3},
		"open":         {ActionHold, RuleHoldWindowOpen, "after_refusal.window_open", 1},
	} {
		got := agentOf(t, r, name).Recommendation
		if got.Action != want.action || got.Rule != want.rule ||
			!slices.ContainsFunc(got.Figures, func(f Figure) bool { return f.Name == want.figure && f.Value == want.value }) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if r.Thresholds != th {
		t.Errorf("thresholds = %+v", r.Thresholds)
	}
	// The defaults need 50 verified decisions.
	d := f.report(Params{From: t0, To: t0.Add(1000 * 1000 * 1e9)})
	if d.Thresholds != (Thresholds{50, 2}) || agentOf(t, d, "clean").Recommendation.Rule != RuleHoldTooFew {
		t.Errorf("defaults: %+v %+v", d.Thresholds, agentOf(t, d, "clean").Recommendation)
	}
	for _, bad := range []Thresholds{{0, 2}, {1, -1}} {
		if _, err := Build(context.Background(), f, Params{From: t0, To: t0.Add(1e9), Thresholds: &bad}); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestDigest(t *testing.T) {
	f := newFixture(t)
	f.call(0, "a", "repo.read", "none", "")
	r := f.report(Params{})
	if again := f.report(Params{}); again.Digest != r.Digest || !strings.HasPrefix(r.Digest, "sha256:") || len(r.Digest) != 71 {
		t.Fatalf("digest %q then %q", r.Digest, again.Digest)
	}
	// A reader of the document recomputes it: the canonical JSON without the digest member.
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	v, err := canon.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	delete(v.(map[string]any), "digest")
	c, err := canon.Canonical(v)
	if err != nil || "sha256:"+canon.SHA256Hex(c) != r.Digest {
		t.Errorf("recomputed from the document: %v", err)
	}
	if other := f.report(Params{Thresholds: &Thresholds{1, 0}}); other.Digest == r.Digest {
		t.Error("other thresholds, the same digest")
	}
}

// No path from the report to a definition write. The package takes a read-only Source (TestSourceIsReadOnly), links no
// code that opens or writes a store or serves a write route, and names nothing of the packages it does import that
// could write.
func TestNothingHereWritesADefinition(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	const mod = "github.com/jfillman/clearance/internal/"
	for _, dep := range strings.Fields(string(out)) {
		for _, writer := range []string{"server", "core", "decide", "store/pg", "store/memory", "bundles", "cli"} {
			if dep == mod+writer {
				t.Errorf("the report depends on %s", dep)
			}
		}
	}
	// What the package may name from each package of the module. A new name here needs a look: can it write?
	allowed := map[string][]string{
		"canon":    {"Canonical", "Parse", "SHA256Hex"},
		"evidence": {"NewVerifier"},
		"gate":     {"KindDegraded", "KindException", "StateHolding"},
		"ledger":   {"NewTree"},
		"store":    {"ErrNotFound", "LedgerCheckpoint", "Record"},
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		local := map[string]string{}
		for _, im := range file.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			if pkg, ours := strings.CutPrefix(path, mod); ours {
				if allowed[pkg] == nil || im.Name != nil {
					t.Errorf("%s imports %s", name, path)
				}
				local[pkg] = pkg
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && local[x.Name] != "" && !slices.Contains(allowed[x.Name], s.Sel.Name) {
					t.Errorf("%s uses %s.%s", name, x.Name, s.Sel.Name)
				}
			}
			return true
		})
	}
}
