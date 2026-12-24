package kinds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	gocel "github.com/google/cel-go/cel"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/pycompat"
)

// ErrBuiltin is Evaluate's answer for a kind that says builtin (manifest-tree): its tiers are the core's Go
// (internal/gate), not rules. terraform-plan has rules, and evaluates (SDK-6).
var ErrBuiltin = errors.New("a built-in kind's tiers are the core's code, not rules")

// Firing is one rule that fired: the rule, what it fired on (an item's type and id, or "the change"), the tier it
// gives and the classes it names. A rule whose CEL failed at run time fires at tier 3 with Error set: a rule that
// cannot be evaluated raises, never lowers.
type Firing struct {
	Rule    string   `json:"rule"`
	Subject string   `json:"subject"`
	Tier    int      `json:"tier"`
	Class   []string `json:"class,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// ItemResult is one item's tier and the item rules that fired on it.
type ItemResult struct {
	Type   string   `json:"type"`
	ID     string   `json:"id"`
	Tier   int      `json:"tier"`
	Firing []Firing `json:"firing"`
}

// Evaluation is a description tiered by a kind's rules: each item's tier (the highest firing item rule's, or
// defaultTier), then the change's (the items' maximum, raised by the change rules).
type Evaluation struct {
	Tier   int          `json:"tier"`
	Items  []ItemResult `json:"items"`
	Change []Firing     `json:"change"`
}

// Rules are the names of every rule that fired, sorted, each once.
func (e *Evaluation) Rules() []string {
	seen := map[string]bool{}
	for _, it := range e.Items {
		for _, f := range it.Firing {
			seen[f.Rule] = true
		}
	}
	for _, f := range e.Change {
		seen[f.Rule] = true
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// Classes are the operational classes the firing rules name, sorted, each once.
func (e *Evaluation) Classes() []string {
	seen := map[string]bool{}
	add := func(fs []Firing) {
		for _, f := range fs {
			for _, c := range f.Class {
				seen[c] = true
			}
		}
	}
	for _, it := range e.Items {
		add(it.Firing)
	}
	add(e.Change)
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Evaluate tiers a description by the kind's rules. The description must bind (Bind, DG-UNBOUND otherwise) and
// satisfy every consistency check (DG-CONSISTENCY, with the check's message). A rule that errors at run time, or
// returns something that is not a boolean, fires at tier 3. This is the rules alone: the repository's overrides and
// the core's invariants run after it, in the core. A builtin kind (manifest-tree) is ErrBuiltin.
func (c *Compiled) Evaluate(d *describe.Description) (*Evaluation, error) {
	if c.Builtin {
		return nil, ErrBuiltin
	}
	if err := c.Bind(d); err != nil {
		return nil, err
	}
	change, err := jsonMap(d)
	if err != nil {
		return nil, malformed("the description is not JSON: %v", err)
	}
	for i, ch := range c.Consistency {
		ok, rerr := run(c.checkProgs[i], map[string]any{"item": map[string]any{}, "change": change})
		switch {
		case rerr != nil:
			return nil, &Error{"DG-CONSISTENCY", fmt.Sprintf("%s: %s (the check could not be evaluated: %v)", ch.Name, ch.Message, rerr)}
		case !ok:
			return nil, &Error{"DG-CONSISTENCY", ch.Name + ": " + ch.Message}
		}
	}
	items, _ := change["items"].([]any)
	out := &Evaluation{Items: make([]ItemResult, 0, len(d.Items))}
	for i, it := range d.Items {
		res := ItemResult{Type: it.Type, ID: it.ID, Tier: c.DefaultTier, Firing: []Firing{}}
		fired := false
		for j, r := range c.itemRules {
			if len(r.Types) > 0 && !pycompat.MatchAny(it.Type, r.Types) {
				continue
			}
			ok, rerr := run(c.itemProgs[j], map[string]any{"item": items[i], "change": change})
			f := Firing{Rule: r.Name, Subject: it.Type + " " + it.ID, Tier: *r.Tier, Class: slices.Clone(r.Class), Reason: r.Reason}
			switch {
			case rerr != nil:
				f.Tier, f.Error = 3, rerr.Error()
			case !ok:
				continue
			}
			res.Firing = append(res.Firing, f)
			if !fired || f.Tier > res.Tier {
				res.Tier = f.Tier
			}
			fired = true
		}
		out.Tier = max(out.Tier, res.Tier)
		out.Items = append(out.Items, res)
	}
	raise, floor := 0, 0
	out.Change = []Firing{}
	for j, r := range c.changeRules {
		ok, rerr := run(c.changeProgs[j], map[string]any{"item": map[string]any{}, "change": change})
		f := Firing{Rule: r.Name, Subject: "the change", Class: slices.Clone(r.Class), Reason: r.Reason}
		switch {
		case rerr != nil:
			f.Tier, f.Error = 3, rerr.Error()
			out.Tier = 3
		case !ok:
			continue
		case r.Tier != nil:
			f.Tier = *r.Tier
			out.Tier = max(out.Tier, f.Tier)
		default:
			raise, floor = max(raise, *r.Raise), max(floor, ptr0(r.Floor))
			f.Tier = 0 // a raise rule lifts the change; its tier is what the lift gives, set below
		}
		out.Change = append(out.Change, f)
	}
	if raise > 0 {
		out.Tier = min(3, max(out.Tier+raise, floor))
		for i := range out.Change {
			if out.Change[i].Tier == 0 && out.Change[i].Error == "" {
				out.Change[i].Tier = out.Tier
			}
		}
	}
	return out, nil
}

func ptr0(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// run evaluates one rule: its boolean, or the error that stopped it (a CEL error, the cost limit, a non-boolean).
func run(p gocel.Program, vars map[string]any) (bool, error) {
	v, _, err := p.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	if !ok {
		return false, fmt.Errorf("the rule gave %s, not a boolean", v.Type().TypeName())
	}
	return b, nil
}

// jsonMap is the description as the plain JSON object the rules read as change: numbers integral where they can be.
func jsonMap(d *describe.Description) (map[string]any, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return numbers(m).(map[string]any), nil
}

func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i, e := range x {
			x[i] = numbers(e)
		}
	case map[string]any:
		for k, e := range x {
			x[k] = numbers(e)
		}
	}
	return v
}

// TestResult is one fixture test's outcome: Problem says what differed, empty when it passed.
type TestResult struct {
	Name    string `json:"name"`
	Problem string `json:"problem,omitempty"`
}

// OK says whether the fixture passed.
func (r TestResult) OK() bool { return r.Problem == "" }

// RunTests runs the kind's fixture tests. A fixture that expects a refusal must be refused with that code (by the
// description's own checks, Bind or a consistency rule); one that expects a tier must tier exactly so, and when it
// names rules, with exactly those rules firing. A builtin kind's tiers are the core's code: its fixtures that
// expect a tier cannot be run here and are reported as such.
func (c *Compiled) RunTests() []TestResult {
	out := make([]TestResult, 0, len(c.Tests))
	for _, t := range c.Tests {
		out = append(out, TestResult{t.Name, c.runTest(t)})
	}
	return out
}

func (c *Compiled) runTest(t Test) string {
	d, perr := describe.Parse(t.Description)
	var ev *Evaluation
	err := perr
	if err == nil {
		ev, err = c.Evaluate(d)
	}
	if t.Expect.Refused != "" {
		var e *Error
		switch {
		case err == nil:
			return fmt.Sprintf("expected %s, but the description was accepted", t.Expect.Refused)
		case perr != nil:
			if t.Expect.Refused != "DG-DESCRIPTION" {
				return fmt.Sprintf("expected %s, got DG-DESCRIPTION: %v", t.Expect.Refused, err)
			}
		case errors.As(err, &e):
			if e.Code != t.Expect.Refused {
				return fmt.Sprintf("expected %s, got %s", t.Expect.Refused, err)
			}
		default:
			return fmt.Sprintf("expected %s, got: %v", t.Expect.Refused, err)
		}
		return ""
	}
	if errors.Is(err, ErrBuiltin) {
		return "the kind is built in: its tiers are the core's code, so this fixture cannot be run here"
	}
	if err != nil {
		return fmt.Sprintf("expected tier %d, got a refusal: %v", *t.Expect.Tier, err)
	}
	if ev.Tier != *t.Expect.Tier {
		return fmt.Sprintf("expected tier %d, got tier %d (rules fired: %v)", *t.Expect.Tier, ev.Tier, ev.Rules())
	}
	if t.Expect.Rules != nil {
		want := slices.Clone(t.Expect.Rules)
		sort.Strings(want)
		want = slices.Compact(want)
		if got := ev.Rules(); !slices.Equal(got, want) {
			return fmt.Sprintf("expected rules %v, got %v", want, got)
		}
	}
	return ""
}
