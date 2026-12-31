// Package docscope is field scope over a structured document an agent changes: which JSON pointers of a YAML file
// an agent may change (open), may only tighten (tighten, along an order), may never change (human), or may change only in a
// pull request a person must merge (propose, optionally only for some kinds of change: proposeOn), plus
// structural invariants over keyed collections and counted items that a pointer diff alone cannot see.
//
// It is generic: the file it applies to, the pointer rules, the invariants, every rule id and hint are a policy
// bundle's data (internal/decide's bundle format, "documents"), and the pointer rules are typically read from the
// owning system's published contract at load time. The diff, the rule lookup and the messages reproduce a Python
// reference implementation exactly (dict order, ==, repr and str of values, PyYAML's safe_load), so a deployment
// that moves a check from Python into a bundle decides identically.
package docscope

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"path"
	"strings"

	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/pyyaml"
	"github.com/jfillman/clearance/internal/scope"
)

// Problem is one finding: the pointer it is about ("" for the whole file), the rule id, the message and the hint.
type Problem struct {
	Pointer string `json:"pointer"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Finding is the rule id and hint a class of problem is reported under.
type Finding struct {
	Rule string `json:"rule"`
	Hint string `json:"hint"`
}

// Template is a structural problem's message and hint. Message may name {key} (the item's key), {before} and
// {after} (the values compared) and {what} (added, removed or changed).
type Template struct {
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Keyed is a keyed-collection invariant: the list at At, its items keyed by Key (items that are not mappings, or
// whose key is not a string, are not in it). When At is not a list the collection is Default. An item whose
// Attribute changes between two present items is a problem (Changed); an item whose Attribute is, before or after,
// one of Protected, and that is added, removed or changed at all, is a problem (ProtectedChange). A key that is in
// the list more than once, before or after, is a problem unless all its items stay as they are (listedTwice): one item
// would hide the other from a reader that takes the first, or the last.
type Keyed struct {
	Rule            string          `json:"rule"`
	At              string          `json:"at"`
	Key             string          `json:"key"`
	Default         json.RawMessage `json:"default,omitempty"`
	Attribute       string          `json:"attribute"`
	Changed         Template        `json:"changed"`
	Protected       []any           `json:"protected,omitempty"`
	ProtectedChange Template        `json:"protected_change"`

	def any
}

// Counted is a counted-items invariant: the mapping at At, each entry's items (the entry's Items key when the entry
// is a mapping, else the entry itself), each item counted under the first Counter whose conditions all hold. A
// counter that counts fewer items after the change than before, for an entry present before, is a problem.
type Counted struct {
	Rule     string    `json:"rule"`
	At       string    `json:"at"`
	Items    string    `json:"items"`
	Counters []Counter `json:"counters"`
}

// Counter is one count of a Counted invariant.
type Counter struct {
	Name  string      `json:"name"`
	When  []Condition `json:"when"`
	Fewer Template    `json:"fewer"`
}

// Condition is a test on one item: the first of Field's keys whose value is truthy (the last one's value when none
// is, as Python's `a or b`), compared with Equals (the same value) or IsNot (another value; a missing key is not anything, and a
// null does not hold: a reader may take it for the value that is named).
type Condition struct {
	Field  []string `json:"field"`
	Equals any      `json:"equals,omitempty"`
	IsNot  any      `json:"is_not,omitempty"`
}

// Config is one document check.
type Config struct {
	// File is the file name (base name) the check applies to; any other file is not its business.
	File string
	// Rules are the pointer rules, first match wins.
	Rules []Rule
	// WholeFile is reported when the file cannot be reasoned about (it does not parse, is not a mapping, the check
	// cannot be evaluated); Human for a human-only or uncovered field (the rule's own `why` is the hint when it has
	// one); Loosened for a tighten-only field moved the other way. Propose is reported for a change to a propose field:
	// this check cannot mark the pull request human-merge, so it refuses it and the hint names the tool that can. It is
	// required when any rule is propose.
	WholeFile, Human, Loosened, Propose Finding
	Keyed                               []Keyed
	Counted                             []Counted
}

// Rule is one pointer rule: a JSON-pointer pattern (`*` one segment, `**` any number), its scope (human, open, tighten
// or propose), why it is human-only, for tighten its order ("bool", "int" for any number, or a list loosest first) and
// the value an unset field has (null: none), and for propose the kinds of change ("added", "changed", "removed") that are propose (empty: every
// kind); any other kind of change to the field is human.
type Rule struct {
	Pattern    string
	AgentScope string
	Why        string
	ProposeOn  []string
	Order      any
	Default    any
	hasDefault bool
	segs       []string
}

// ParseRules decodes a list of pointer rules ({pattern, agentScope, why?, order?, default?}); an unknown key, an
// empty pattern or an unknown agentScope is an error.
func ParseRules(data []byte) ([]Rule, error) {
	var raw []map[string]json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("docscope: rules: %w", err)
	}
	var out []Rule
	for i, r := range raw {
		var sr Rule
		var err error
		for k, v := range r {
			switch k {
			case "pattern":
				err = json.Unmarshal(v, &sr.Pattern)
			case "agentScope":
				err = json.Unmarshal(v, &sr.AgentScope)
			case "why":
				err = json.Unmarshal(v, &sr.Why)
			case "proposeOn":
				err = json.Unmarshal(v, &sr.ProposeOn)
			case "order":
				sr.Order, err = pycompat.DecodeJSON(v)
			case "default":
				sr.Default, err = pycompat.DecodeJSON(v)
				sr.hasDefault = true
			default:
				err = fmt.Errorf("unknown key %q", k)
			}
			if err != nil {
				return nil, fmt.Errorf("docscope: rule %d: %w", i, err)
			}
		}
		if sr.Pattern == "" || (sr.AgentScope != "human" && sr.AgentScope != "open" && sr.AgentScope != "tighten" && sr.AgentScope != "propose") {
			return nil, fmt.Errorf("docscope: rule %d: bad pattern or agentScope", i)
		}
		for _, k := range sr.ProposeOn {
			if k != "added" && k != "changed" && k != "removed" {
				return nil, fmt.Errorf("docscope: rule %d: proposeOn names %q, not added, changed or removed", i, k)
			}
		}
		if len(sr.ProposeOn) > 0 && sr.AgentScope != "propose" {
			return nil, fmt.Errorf("docscope: rule %d: proposeOn is for a propose rule", i)
		}
		sr.segs = segments(sr.Pattern)
		out = append(out, sr)
	}
	return out, nil
}

// Prepare checks the invariants and decodes their defaults; call it once before Problems.
func (c *Config) Prepare() error {
	if c.File == "" {
		return errors.New("docscope: file is required")
	}
	for _, f := range []Finding{c.WholeFile, c.Human, c.Loosened} {
		if f.Rule == "" || f.Hint == "" {
			return errors.New("docscope: whole_file, human and loosened each need a rule and a hint")
		}
	}
	for _, r := range c.Rules {
		if r.AgentScope == "propose" && (c.Propose.Rule == "" || c.Propose.Hint == "") {
			return errors.New("docscope: a propose rule needs the document's propose finding (a rule and a hint)")
		}
	}
	for i := range c.Keyed {
		k := &c.Keyed[i]
		if k.Rule == "" || k.At == "" || k.Key == "" || k.Attribute == "" || k.Changed.Message == "" ||
			(len(k.Protected) > 0 && k.ProtectedChange.Message == "") {
			return fmt.Errorf("docscope: keyed invariant %d: rule, at, key, attribute and messages are required", i)
		}
		if len(k.Default) > 0 {
			d, err := pycompat.DecodeJSON(k.Default)
			if err != nil {
				return fmt.Errorf("docscope: keyed invariant %d: default: %w", i, err)
			}
			if _, ok := d.([]any); !ok {
				return fmt.Errorf("docscope: keyed invariant %d: default must be a list", i)
			}
			k.def = d
		}
		for j, p := range k.Protected {
			k.Protected[j] = fromJSON(p)
		}
	}
	for i := range c.Counted {
		ci := &c.Counted[i]
		if ci.Rule == "" || ci.At == "" || len(ci.Counters) == 0 {
			return fmt.Errorf("docscope: counted invariant %d: rule, at and counters are required", i)
		}
		for j := range ci.Counters {
			ct := &ci.Counters[j]
			if ct.Fewer.Message == "" {
				return fmt.Errorf("docscope: counted invariant %d counter %d: a message is required", i, j)
			}
			for k := range ct.When {
				cd := &ct.When[k]
				if len(cd.Field) == 0 || (cd.Equals == nil) == (cd.IsNot == nil) {
					return fmt.Errorf("docscope: counted invariant %d counter %d: a condition names a field and exactly one of equals, is_not", i, j)
				}
				cd.Equals, cd.IsNot = fromJSON(cd.Equals), fromJSON(cd.IsNot)
			}
		}
	}
	return nil
}

// fromJSON is a value encoding/json decoded, as a pycompat value (numbers: an int when integral).
func fromJSON(v any) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	out, err := pycompat.DecodeJSON(b)
	if err != nil {
		return v
	}
	return out
}

// missing is cicd_scope.MISSING.
type missingT struct{}

var missing = missingT{}

// pyErr is a Python exception the scope check raises; Problems turns it into a whole-file problem naming its
// class.
type pyErr struct{ class string }

func (e *pyErr) Error() string { return e.class }

var (
	errAttr = &pyErr{"AttributeError"}
	errType = &pyErr{"TypeError"}
)

// room bounds the names of fields that a call's files build here, and the text of the findings, which repeats them.
type room struct{ *scope.Room }

func (r room) take(n int) error {
	if err := r.Take(n); err != nil {
		return &pyyaml.ValueError{Msg: err.Error()}
	}
	return nil
}

func (r room) pointer(prefix string, k any) (string, error) {
	p, err := r.Pointer(prefix, esc(k))
	if err != nil {
		return "", &pyyaml.ValueError{Msg: err.Error()}
	}
	return p, nil
}

// copies is how often the text of a finding is held until the call is answered: the finding, the joined message and the answer.
const copies = 4

// add appends q to ps when there is room for its message.
func (r room) add(ps []Problem, q Problem) ([]Problem, error) {
	return append(ps, q), r.take(copies * len(q.Message))
}

// fits is an error when the text of these values may not fit: a message shows a value whole, and aliases can make it long.
func (r room) fits(vs ...any) error {
	left := r.Left()
	var walk func(v any) bool
	walk = func(v any) bool {
		left -= 8
		switch x := v.(type) {
		case string:
			left -= 4 * len(x)
		case *big.Int:
			left -= x.BitLen() / 3
		case []any:
			for _, e := range x {
				if !walk(e) {
					return false
				}
			}
		case *pycompat.Map:
			for i := range x.Len() {
				k, e := x.At(i)
				if !walk(k) || !walk(e) {
					return false
				}
			}
		}
		return left >= 0
	}
	for _, v := range vs {
		if !walk(v) {
			return &pyyaml.ValueError{Msg: scope.ErrTooManyNames.Error()}
		}
	}
	return nil
}

// Applies says whether a file path is this check's file.
func (c *Config) Applies(p any) bool {
	n, err := scope.NormalizeAny(p)
	return err == nil && path.Base(n) == c.File
}

func (c *Config) wholeFile(p string, why string) Problem {
	return Problem{Pointer: "", Rule: c.WholeFile.Rule, Message: p + ": " + why, Hint: c.WholeFile.Hint}
}

// loadIfStr is `yaml.safe_load(x) if isinstance(x, str) else x`.
func loadIfStr(ctx context.Context, budget *pyyaml.Budget, v any) (any, error) {
	if s, ok := v.(string); ok {
		return budget.SafeLoad(ctx, s)
	}
	return v, nil
}

// Problems checks every file of a call ({path, before, content}) that is this check's file. A non-YAML error
// from the loader (a PyYAML ValueError, the end of the budget or of ctx) is returned: the caller fails closed. What is
// found counts against the budget too, because it is kept.
func (c *Config) Problems(ctx context.Context, budget *pyyaml.Budget, files []any) ([]Problem, error) {
	var problems []Problem
	r := room{scope.NewRoom()}
	var err error
	for _, f := range files {
		fm, ok := f.(*pycompat.Map)
		if !ok {
			continue
		}
		pv, _ := fm.GetStr("path")
		if !c.Applies(pv) {
			continue
		}
		fp := pv.(string)
		if err = budget.Take(1); err != nil {
			return nil, err
		}
		before, _ := fm.GetStr("before")
		content, _ := fm.GetStr("content")
		if _, sent := fm.GetStr("op"); sent {
			if problems, err = r.add(problems, c.wholeFile(fp, "`op` is not supported: send the file's whole new content")); err != nil {
				return nil, err
			}
			continue
		}
		if before == nil {
			if problems, err = r.add(problems, c.wholeFile(fp, "no `before` was sent: its current content, or an empty text for a new file")); err != nil {
				return nil, err
			}
			continue
		}
		var base, head any
		base, err = loadIfStr(ctx, budget, before)
		if err == nil {
			head, err = loadIfStr(ctx, budget, content)
		}
		if err != nil {
			var ye *pyyaml.Error
			if errors.As(err, &ye) {
				if problems, err = r.add(problems, c.wholeFile(fp, "does not parse as YAML")); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		if _, isMap := base.(*pycompat.Map); base != nil && !isMap {
			if problems, err = r.add(problems, c.wholeFile(fp, "the current content (`before`) is not a YAML mapping")); err != nil {
				return nil, err
			}
			continue
		}
		hm, isMap := head.(*pycompat.Map)
		if !isMap {
			if problems, err = r.add(problems, c.wholeFile(fp, "the new content is not a YAML mapping")); err != nil {
				return nil, err
			}
			continue
		}
		var found []Problem
		found, err = c.scopeProblems(base, hm, r)
		if err != nil {
			var pe *pyErr
			if errors.As(err, &pe) {
				if problems, err = r.add(problems, c.wholeFile(fp, fmt.Sprintf("the scope check could not be evaluated (%s)", pe.class))); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		if err := budget.Take(len(found)); err != nil {
			return nil, err
		}
		if err := r.take(copies * len(found) * len(fp)); err != nil {
			return nil, err
		}
		for _, q := range found {
			q.Message = fp + ": " + q.Message
			problems = append(problems, q)
		}
	}
	return problems, nil
}

// --- JSON pointers ---------------------------------------------------------------------------

func esc(k any) string {
	return strings.ReplaceAll(strings.ReplaceAll(pycompat.Str(k), "~", "~0"), "/", "~1")
}

func segments(pointer string) []string {
	if pointer == "" || pointer == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimLeft(pointer, "/"), "/")
	for i, s := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	return parts
}

func pointerMatches(pat, ptr []string) bool {
	var gofn func(i, j int) bool
	gofn = func(i, j int) bool {
		if i == len(pat) {
			return true
		}
		if pat[i] == "**" {
			for k := j; k <= len(ptr); k++ {
				if gofn(i+1, k) {
					return true
				}
			}
			return false
		}
		if j == len(ptr) {
			return false
		}
		return (pat[i] == "*" || pat[i] == ptr[j]) && gofn(i+1, j+1)
	}
	return gofn(0, 0)
}

// proposes says whether a change of this kind to the rule's field is propose (else a propose rule reads human).
func (r *Rule) proposes(kind string) bool {
	if len(r.ProposeOn) == 0 {
		return true
	}
	for _, k := range r.ProposeOn {
		if k == kind {
			return true
		}
	}
	return false
}

func (c *Config) ruleFor(pointer string) *Rule {
	segs := segments(pointer)
	for i := range c.Rules {
		if pointerMatches(c.Rules[i].segs, segs) {
			return &c.Rules[i]
		}
	}
	return nil
}

// --- the diff --------------------------------------------------------------------------------

type change struct {
	ptr  string
	b, h any
}

// get is `d.get(k, MISSING)` on a value known to be a dict.
func get(m *pycompat.Map, k any) any {
	if v, ok := m.Get(k); ok {
		return v
	}
	return missing
}

// same is pycompat.Same, with NaN equal to itself: a value nobody touched has not changed.
func same(a, b any) bool {
	x, xf := a.(float64)
	y, yf := b.(float64)
	return xf && yf && math.IsNaN(x) && math.IsNaN(y) || pycompat.Same(a, b)
}

// eqTop is same, with MISSING equal only to itself: a value that goes from `1` to `true` has changed.
func eqTop(a, b any) bool {
	_, am := a.(missingT)
	_, bm := b.(missingT)
	if am || bm {
		return am && bm
	}
	return same(a, b)
}

func named(items []any) bool {
	seen := map[string]bool{}
	for _, it := range items {
		m, ok := it.(*pycompat.Map)
		if !ok {
			return false
		}
		n, ok := m.GetStr("name")
		s, isStr := n.(string)
		if !ok || !isStr || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

type pair struct {
	seg  string
	b, h any
}

func pairList(base, head []any) []pair {
	if named(base) && named(head) {
		b, h := pycompat.NewMap(len(base)), pycompat.NewMap(len(head))
		keys := pycompat.NewMap(len(base) + len(head))
		for _, it := range base {
			n, _ := it.(*pycompat.Map).GetStr("name")
			b.Set(n, it)
			keys.Set(n, nil)
		}
		for _, it := range head {
			n, _ := it.(*pycompat.Map).GetStr("name")
			h.Set(n, it)
			keys.Set(n, nil)
		}
		var out []pair
		for _, k := range keys.Keys() {
			out = append(out, pair{k.(string), get(b, k), get(h, k)})
		}
		return out
	}
	used := map[int]bool{}
	type iv struct {
		i int
		v any
	}
	var rest []iv
	for hi, hv := range head {
		found := -1
		for i, bv := range base {
			if !used[i] && same(bv, hv) {
				found = i
				break
			}
		}
		if found < 0 {
			rest = append(rest, iv{hi, hv})
		} else {
			used[found] = true
		}
	}
	var left []iv
	for i, bv := range base {
		if !used[i] {
			left = append(left, iv{i, bv})
		}
	}
	var out []pair
	for n, r := range rest {
		var b any = missing
		if n < len(left) {
			b = left[n].v
		}
		out = append(out, pair{itoa(r.i), b, r.v})
	}
	if len(rest) < len(left) {
		for _, l := range left[len(rest):] {
			out = append(out, pair{"-" + itoa(l.i), l.v, missing})
		}
	}
	return out
}

func itoa(i int) string { return fmt.Sprint(i) }

func changes(base, head any, pointer string, depth int, r room) ([]change, error) {
	if depth > 512 {
		return nil, &pyErr{"RecursionError"}
	}
	if eqTop(base, head) {
		return nil, nil
	}
	bm, bIsMap := base.(*pycompat.Map)
	hm, hIsMap := head.(*pycompat.Map)
	if bIsMap && hIsMap {
		keys := pycompat.NewMap(bm.Len() + hm.Len())
		for _, k := range bm.Keys() {
			keys.Set(k, nil)
		}
		for _, k := range hm.Keys() {
			keys.Set(k, nil)
		}
		var out []change
		for _, k := range keys.Keys() {
			p, err := r.pointer(pointer, k)
			if err != nil {
				return nil, err
			}
			c, err := changes(get(bm, k), get(hm, k), p, depth+1, r)
			if err != nil {
				return nil, err
			}
			out = append(out, c...)
		}
		return out, nil
	}
	bl, bIsList := base.([]any)
	hl, hIsList := head.([]any)
	if bIsList && hIsList {
		var out []change
		for _, pr := range pairList(bl, hl) {
			p, err := r.pointer(pointer, pr.seg)
			if err != nil {
				return nil, err
			}
			c, err := changes(pr.b, pr.h, p, depth+1, r)
			if err != nil {
				return nil, err
			}
			out = append(out, c...)
		}
		return out, nil
	}
	_, hMissing := head.(missingT)
	_, bMissing := base.(missingT)
	if (bIsMap || bIsList) && hMissing {
		var empty any = pycompat.NewMap(0)
		if bIsList {
			empty = []any{}
		}
		sub, err := changes(base, empty, pointer, depth+1, r)
		if err != nil {
			return nil, err
		}
		if len(sub) == 0 {
			return []change{{pointer, base, missing}}, nil
		}
		out := make([]change, len(sub))
		for i, c := range sub {
			out[i] = change{c.ptr, c.b, missing}
		}
		return out, nil
	}
	if (hIsMap || hIsList) && bMissing {
		var empty any = pycompat.NewMap(0)
		if hIsList {
			empty = []any{}
		}
		sub, err := changes(empty, head, pointer, depth+1, r)
		if err != nil {
			return nil, err
		}
		if len(sub) == 0 {
			return []change{{pointer, missing, head}}, nil
		}
		out := make([]change, len(sub))
		for i, c := range sub {
			out[i] = change{c.ptr, missing, c.h}
		}
		return out, nil
	}
	// A value of another kind: the change is at the pointer itself, and a map or list that came or went counts field by
	// field too, as if it had been added or removed. The Python reference names the pointer only.
	out := []change{{pointer, base, head}}
	for _, side := range []struct {
		is   bool
		b, h any
	}{{bIsMap || bIsList, base, missing}, {hIsMap || hIsList, missing, head}} {
		if !side.is {
			continue
		}
		sub, err := changes(side.b, side.h, pointer, depth+1, r)
		if err != nil {
			return nil, err
		}
		for _, c := range sub {
			if c.ptr != pointer {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// --- tighten-only comparison -----------------------------------------------------------------

// rank is where a value sits on the rule's order, loosest lowest, as a number for pycompat.NumCmp; ok false when it is
// not on it. A number ranks as itself, so two of any size are compared exactly.
func rank(order, value any) (any, bool) {
	switch o := order.(type) {
	case string:
		_, isBool := value.(bool)
		switch o {
		case "bool":
			return value, isBool
		case "int":
			n, ok := pycompat.Number(value) // not for NaN
			return value, ok && !isBool && !n.IsInf()
		}
	case []any:
		for i, e := range o {
			if same(e, value) {
				return int64(i), true
			}
		}
	}
	return nil, false
}

// verdict is what a change of a tighten field is.
type verdict int

const (
	allowed verdict = iota
	loosened
	incomparable // the old value is not on the order, so nothing says which way the change goes: a person makes it
)

// tighten judges a change of a tighten field. An unset field has the default; an old null is unset too. A new null is
// a value that is not on the order, whatever the default: a reader may take it for "off". An order that lists null
// ranks it as any other value.
func tighten(r *Rule, before, after any) verdict {
	_, wasMissing := before.(missingT)
	_, isMissing := after.(missingT)
	_, nullRanks := rank(r.Order, nil)
	hasDefault := r.hasDefault && (r.Default != nil || nullRanks)
	wasNull := before == nil && !nullRanks
	if wasNull && isMissing {
		return allowed
	}
	b, a := before, after
	if wasMissing || wasNull {
		b = missing
		if hasDefault {
			b = r.Default
		}
	}
	if isMissing && hasDefault {
		a = r.Default
	}
	rb, okB := rank(r.Order, b)
	if _, unset := b.(missingT); !okB && !unset {
		return incomparable
	}
	ra, okA := rank(r.Order, a)
	if !okA {
		return loosened
	}
	if c, _ := pycompat.NumCmp(ra, rb); okB && c < 0 {
		return loosened
	}
	return allowed
}

func show(v any, r *Rule) string {
	if _, m := v.(missingT); m {
		if !r.hasDefault {
			return "unset"
		}
		return "unset = " + pycompat.Repr(r.Default)
	}
	return pycompat.Repr(v)
}

// --- structural invariants -------------------------------------------------------------------

// dget is `(x or {}).get(k)` for a value that must be a dict when truthy (AttributeError otherwise).
func dget(x any, k string) (any, error) {
	if !pycompat.Truthy(x) {
		return nil, nil
	}
	m, ok := x.(*pycompat.Map)
	if !ok {
		return nil, errAttr
	}
	v, _ := m.GetStr(k)
	return v, nil
}

// at follows a pointer with dget at each segment.
func at(doc any, pointer string) (any, error) {
	v := doc
	for _, s := range segments(pointer) {
		var err error
		if v, err = dget(v, s); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// items is the collection by key, the last item of a key (as Python's dict), and every item of each key.
func (k *Keyed) items(doc any) (*pycompat.Map, map[string][]any, error) {
	e, err := at(doc, k.At)
	if err != nil {
		return nil, nil, err
	}
	l, ok := e.([]any)
	if !ok {
		l, _ = k.def.([]any)
	}
	out, all := pycompat.NewMap(len(l)), map[string][]any{}
	for _, it := range l {
		m, ok := it.(*pycompat.Map)
		if !ok {
			continue
		}
		if n, _ := m.GetStr(k.Key); n != nil {
			if s, isStr := n.(string); isStr {
				out.Set(s, m)
				all[s] = append(all[s], m)
			}
		}
	}
	return out, all, nil
}

// iterate is Python `for s in (x or [])`: a dict yields its keys, a str its characters.
func iterate(x any) ([]any, error) {
	if !pycompat.Truthy(x) {
		return nil, nil
	}
	switch v := x.(type) {
	case []any:
		return v, nil
	case *pycompat.Map:
		return v.Keys(), nil
	case string:
		return nil, nil // characters, none of them a dict
	}
	return nil, errType
}

func (c *Counted) entryItems(entry any) ([]*pycompat.Map, error) {
	var s any = entry
	if m, ok := entry.(*pycompat.Map); ok {
		s, _ = m.GetStr(c.Items)
	}
	items, err := iterate(s)
	if err != nil {
		return nil, err
	}
	var out []*pycompat.Map
	for _, it := range items {
		if m, ok := it.(*pycompat.Map); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

func (cd *Condition) holds(item *pycompat.Map) bool {
	var v any
	present := false
	for _, f := range cd.Field {
		v, present = item.GetStr(f)
		if pycompat.Truthy(v) {
			break
		}
	}
	if cd.IsNot != nil {
		return !present || v != nil && !same(v, cd.IsNot)
	}
	return same(v, cd.Equals)
}

// counts is, per entry of the mapping at At, how many items each counter counts.
func (c *Counted) counts(doc any) (*pycompat.Map, [][]int, error) {
	pl, err := at(doc, c.At)
	if err != nil {
		return nil, nil, err
	}
	if !pycompat.Truthy(pl) {
		return pycompat.NewMap(0), nil, nil
	}
	pm, ok := pl.(*pycompat.Map)
	if !ok {
		return nil, nil, errAttr // .items() on a non-dict
	}
	out := pycompat.NewMap(pm.Len())
	var counts [][]int
	for i := range pm.Len() {
		name, entry := pm.At(i)
		items, err := c.entryItems(entry)
		if err != nil {
			return nil, nil, err
		}
		n := make([]int, len(c.Counters))
		for _, it := range items {
		counters:
			for j := range c.Counters {
				for k := range c.Counters[j].When {
					if !c.Counters[j].When[k].holds(it) {
						continue counters
					}
				}
				n[j]++
				break
			}
		}
		out.Set(name, len(counts))
		counts = append(counts, n)
	}
	return out, counts, nil
}

func fill(t Template, key, before, after, what string) string {
	return strings.NewReplacer("{key}", key, "{before}", before, "{after}", after, "{what}", what).Replace(t.Message)
}

func union(a, b *pycompat.Map) *pycompat.Map {
	keys := pycompat.NewMap(a.Len() + b.Len())
	for _, k := range a.Keys() {
		keys.Set(k, nil)
	}
	for _, k := range b.Keys() {
		keys.Set(k, nil)
	}
	return keys
}

func (k *Keyed) problems(base, head any, r room) ([]Problem, error) {
	bE, bAll, err := k.items(base)
	if err != nil {
		return nil, err
	}
	hE, hAll, err := k.items(head)
	if err != nil {
		return nil, err
	}
	var out []Problem
	keys := union(bE, hE).Keys()
	for _, key := range keys {
		name := key.(string)
		bv, bok := bE.Get(key)
		hv, hok := hE.Get(key)
		ptr, err := r.pointer(k.At, name)
		if err != nil {
			return nil, err
		}
		var bt, ht any
		if bok {
			bt, _ = bv.(*pycompat.Map).GetStr(k.Attribute)
		}
		if hok {
			ht, _ = hv.(*pycompat.Map).GetStr(k.Attribute)
		}
		if err := r.fits(bt, ht); err != nil {
			return nil, err
		}
		protected := false
		for _, p := range k.Protected {
			if pycompat.EqualIn(p, bt) || pycompat.EqualIn(p, ht) {
				protected = true
				break
			}
		}
		// `b and h`: a dict here is truthy when it has a key, and every item has its key.
		if bok && hok && !same(bt, ht) {
			out, err = r.add(out, Problem{ptr + "/" + esc(k.Attribute), k.Rule,
				fill(k.Changed, name, pycompat.Str(bt), pycompat.Str(ht), "changed"), k.Changed.Hint})
		} else if protected && !(bok && hok && same(bv, hv)) {
			what := "changed"
			if !bok {
				what = "added"
			} else if !hok {
				what = "removed"
			}
			out, err = r.add(out, Problem{ptr, k.Rule, fill(k.ProtectedChange, name, pycompat.Str(bt), pycompat.Str(ht), what),
				k.ProtectedChange.Hint})
		}
		if err != nil {
			return nil, err
		}
	}
	twice, err := k.listedTwice(keys, bAll, hAll, r)
	return append(out, twice...), err
}

// listedTwice finds the keys that are in the list more than once, before or after, and whose items did not all stay as
// they are, in their order.
func (k *Keyed) listedTwice(keys []any, base, head map[string][]any, r room) ([]Problem, error) {
	var out []Problem
	for _, key := range keys {
		name := key.(string)
		b, h := base[name], head[name]
		if len(b) < 2 && len(h) < 2 || same(b, h) {
			continue
		}
		ptr, err := r.pointer(k.At, name)
		if err != nil {
			return nil, err
		}
		if out, err = r.add(out, Problem{ptr, k.Rule, "'" + name + "' is listed more than once",
			"Keep one entry for each name. When the file already lists it twice, a person cleans it up."}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (c *Counted) problems(base, head any, r room) ([]Problem, error) {
	bN, bC, err := c.counts(base)
	if err != nil {
		return nil, err
	}
	hN, hC, err := c.counts(head)
	if err != nil {
		return nil, err
	}
	var out []Problem
	for i := range bN.Len() {
		entry, idx := bN.At(i)
		b := bC[idx.(int)]
		h := make([]int, len(c.Counters))
		if j, ok := hN.Get(entry); ok {
			h = hC[j.(int)]
		}
		ptr, err := r.pointer(c.At, entry)
		if err != nil {
			return nil, err
		}
		for j, ct := range c.Counters {
			if h[j] < b[j] {
				out, err = r.add(out, Problem{ptr, c.Rule, fill(ct.Fewer, pycompat.Str(entry), itoa(b[j]), itoa(h[j]), "removed"),
					ct.Fewer.Hint})
				if err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func (c *Config) structural(base, head any, r room) ([]Problem, error) {
	var out []Problem
	for i := range c.Keyed {
		p, err := c.Keyed[i].problems(base, head, r)
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	for i := range c.Counted {
		p, err := c.Counted[i].problems(base, head, r)
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	return out, nil
}

// scopeProblems is cicd_scope.scope_problems.
func (c *Config) scopeProblems(base any, head *pycompat.Map, left room) ([]Problem, error) {
	var b any = base
	if base == nil {
		b = pycompat.NewMap(0)
	}
	chs, err := changes(b, head, "", 0, left)
	if err != nil {
		return nil, err
	}
	var problems []Problem
	for _, ch := range chs {
		r := c.ruleFor(ch.ptr)
		what := "changed"
		if _, m := ch.h.(missingT); m {
			what = "removed"
		} else if _, m := ch.b.(missingT); m {
			what = "added"
		}
		if r != nil && r.AgentScope == "propose" && r.proposes(what) {
			// A propose field: allowed only in a PR a person merges, which this check cannot mark. Refused here; the tools
			// that mark their PRs (for example a CI propose tool or an apply tool) are not file-writing tools and meet no document check.
			problems, err = left.add(problems, Problem{ch.ptr, c.Propose.Rule,
				ch.ptr + " " + what + ": a propose field, which needs a person to merge", c.Propose.Hint})
		} else if r == nil || r.AgentScope == "human" || r.AgentScope == "propose" {
			msg := ch.ptr + " " + what + ": a human-only field"
			hint := c.Human.Hint
			if r == nil {
				msg += " (no rule covers it)"
			} else if r.Why != "" {
				hint = r.Why
			}
			problems, err = left.add(problems, Problem{ch.ptr, c.Human.Rule, msg, hint})
		} else if r.AgentScope == "tighten" {
			if v := tighten(r, ch.b, ch.h); v != allowed {
				if err := left.fits(ch.b, ch.h); err != nil {
					return nil, err
				}
				msg := ch.ptr + " loosened"
				if v == incomparable {
					msg = ch.ptr + " changed from a value this rule cannot compare"
				}
				problems, err = left.add(problems, Problem{ch.ptr, c.Loosened.Rule,
					fmt.Sprintf("%s (%s -> %s)", msg, show(ch.b, r), show(ch.h, r)), c.Loosened.Hint})
			}
		}
		if err != nil {
			return nil, err
		}
	}
	seen := map[[2]string]bool{}
	for _, q := range problems {
		seen[[2]string{q.Pointer, q.Rule}] = true
	}
	st, err := c.structural(base, head, left)
	if err != nil {
		return nil, err
	}
	for _, q := range st {
		if !seen[[2]string{q.Pointer, q.Rule}] {
			problems = append(problems, q)
		}
	}
	return problems, nil
}
