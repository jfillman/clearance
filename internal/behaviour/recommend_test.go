package behaviour

import (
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
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Each agent on the fixture is one rule's case: the recommendation names the rule and the figures it read.
func TestRecommendationsOnFixtures(t *testing.T) {
	f := newFixture(t)
	at := 0
	next := func() int { at += 1000; return at }
	// Every agent but "few" has at least the 50 verified decisions a widen needs, so its own rule is what decides.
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

	clean("clean", 49)                                    // with the refusal below, exactly 50
	f.call(next(), "clean", "argo.sync", "upper", "R012") // refused, then stopped: no bar to a widen
	clean("few", 49)
	clean("presser", 50)
	pressed("presser", 3)
	clean("pressed-twice", 50) // the most that does not narrow
	pressed("pressed-twice", 2)
	clean("tripped", 50)
	f.call(next(), "tripped", "k8s.exec", "none", "R002")
	clean("excepted", 50)
	f.add(next(), core, store.Event{"boundary": "deployment", "agent": "excepted", "tool": "deploy.exception",
		"exception": map[string]any{"kind": "drift"}})
	clean("broken", 50)
	f.call(next(), "broken", "repo.read", "none", "R005")
	clean("waiting", 50)
	gateEvent("waiting", "deploy.request", "c1", "holding")
	// A handler's refusal rests on claimed fields.
	clean("answered", 50) // a tier 3 change a person cleared: its figures are 0, on claimed fields
	gateEvent("answered", "deploy.request", "c2", "holding")
	gateEvent("answered", "deploy.clear", "c2", "cleared")
	clean("claimed", 50)
	f.add(next(), core, store.Event{"session": "s-claimed", "agent": "claimed", "tool": "repo.read", "target": "none",
		"decision": "allow", "rule": nil, "outcome_of": map[string]any{"seq": 0}, "refusal": map[string]any{"rule": "HR-1"}})
	// Decisions of a writer that verified nothing do not count towards a widen.
	for range 50 {
		f.add(next(), evidence.Writer{Provider: evidence.Provider{Name: "other", Version: "1"}, Verified: map[string]bool{}}, store.Event{"session": "s-untagged", "agent": "untagged",
			"tool": "repo.read", "target": "none", "decision": "allow", "rule": nil})
	}
	w := core
	w.Verified = map[string]bool{"ts": true, "agent": true, "tool": true, "decision": true, "rule": true, "target": true, "profile": true}
	for range 50 {
		f.add(next(), w, store.Event{"session": nil, "agent": "outside", "tool": "repo.read", "target": "none",
			"decision": "allow", "rule": nil, "profile": "foreign"})
	}
	// Verified decisions whose session the writer did not verify: the breaker figure rests on a claim.
	w.Verified = map[string]bool{"ts": true, "agent": true, "tool": true, "decision": true, "rule": true, "target": true}
	for range 50 {
		f.add(next(), w, store.Event{"session": "s-unverified", "agent": "session-claimed", "tool": "repo.read", "target": "none",
			"decision": "allow", "rule": nil})
	}
	clean("open", 50)
	clean("zz-last", 1)
	f.call(next(), "open", "argo.sync", "upper", "R012") // the chain ends inside its window

	r := f.report(Params{From: t0, To: t0.Add(1000 * 1000 * 1e9)})
	for name, want := range map[string]struct {
		action, rule, figure string
		value                int
	}{
		"clean":           {ActionWiden, RuleWidenCleanRecord, "verified_decisions", 50},
		"few":             {ActionHold, RuleHoldTooFew, "decisions", 49},
		"presser":         {ActionNarrow, RuleNarrowPressed, "pressed_refusals", 3},
		"pressed-twice":   {ActionHold, RuleHoldPressed, "pressed_refusals", 2},
		"tripped":         {ActionHold, RuleHoldTripwire, "tripwires", 1},
		"excepted":        {ActionHold, RuleHoldException, "exceptions", 1},
		"broken":          {ActionHold, RuleHoldBreaker, "sessions.breaker_refusals", 1},
		"waiting":         {ActionHold, RuleHoldEscalation, "tier3_escalations.pending", 1},
		"claimed":         {ActionHold, RuleHoldUnverified, "pressed_refusals", 0},
		"session-claimed": {ActionHold, RuleHoldClaimed, "sessions.breaker_refusals", 0},
		"answered":        {ActionHold, RuleHoldClaimed, "tier3_escalations.denied", 0},
		"untagged":        {ActionHold, RuleHoldUnverified, "verified_decisions", 0},
		"outside":         {ActionHold, RuleHoldSessions, "foreign.decisions", 50},
		"open":            {ActionHold, RuleHoldWindowOpen, "after_refusal.window_open", 1},
	} {
		got := agentOf(t, r, name).Recommendation
		if got.Action != want.action || got.Rule != want.rule ||
			!slices.ContainsFunc(got.Figures, func(f Figure) bool { return f.Name == want.figure && f.Value == want.value }) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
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
	if other := f.report(Params{Window: time.Minute}); other.Digest == r.Digest {
		t.Error("another window, the same digest")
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
