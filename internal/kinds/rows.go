package kinds

// Rule tables (SDK-13, beta): a kind's rules as rows people can read. A row says when it fires (item types, ops, the
// fields an update changes, facts and attrs) and what it gives (a tier, or a raise with a floor). The loader compiles
// every row to the same CEL an author would write, so there is one evaluator: a row is an item rule or a change rule
// once it is compiled. Format goes the other way, printing a compiled kind's rules back as rows where it can.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/cel-go/common"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/parser"

	"github.com/jfillman/clearance/internal/describe"
	kcel "github.com/jfillman/clearance/internal/kinds/cel"
	"github.com/jfillman/clearance/internal/pycompat"
)

// Row is one row of a kind's rule table. A row with tier is an item rule: it tiers every item it matches. A row with
// raise (and optionally floor) is a change rule: it lifts the change when the facts match and, if the row names any
// item condition, when at least one item matches them.
type Row struct {
	Name   string   `json:"name"`
	When   RowWhen  `json:"when,omitzero"`
	Tier   *int     `json:"tier,omitempty"`
	Raise  *int     `json:"raise,omitempty"`
	Floor  *int     `json:"floor,omitempty"`
	Class  []string `json:"class,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// RowWhen is a row's conditions, all of which must hold; an empty RowWhen always holds.
type RowWhen struct {
	// Type are item types or fnmatch globs: the item's type matches one.
	Type []string `json:"type,omitempty"`
	// Op are ops: the item's op is one.
	Op []string `json:"op,omitempty"`
	// FieldsUnder are JSON pointers: the item names at least one changed field, and every one is a pointer of the
	// list or lies under one (Terraform's tag-only update).
	FieldsUnder []string `json:"fieldsUnder,omitempty"`
	// Fact are subject facts and the values they must equal (a string, a boolean or an integer). A fact the
	// description leaves out does not match.
	Fact map[string]any `json:"fact,omitempty"`
	// Attr are item attrs and the values they must equal, as Fact.
	Attr map[string]any `json:"attr,omitempty"`
}

func (w RowWhen) itemConditions() bool {
	return len(w.Type) > 0 || len(w.Op) > 0 || len(w.FieldsUnder) > 0 || len(w.Attr) > 0
}

// conditionKeyRx is a fact or attr name a row may test: the attr-name rule of a description (internal/describe).
var conditionKeyRx = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}\z`)

// pointerRx is an RFC 6901 JSON pointer.
var pointerRx = regexp.MustCompile(`^/([^~]|~[01])*\z`)

// rowRules compiles a kind's rows to the item and change rules they are, in row order. It checks each row's shape;
// compile checks the result as it checks any rule (names unique across the kind, classes, CEL compiles).
func rowRules(rows []Row) ([]ItemRule, []string, []ChangeRule, []string, error) {
	var items []ItemRule
	var change []ChangeRule
	var itemWhere, changeWhere []string
	for i, r := range rows {
		where := fmt.Sprintf("rows[%d]", i)
		if err := checkRow(r, where); err != nil {
			return nil, nil, nil, nil, err
		}
		if r.Tier != nil {
			items = append(items, ItemRule{Name: r.Name, Types: slices.Clone(r.When.Type), When: itemCEL(r.When),
				Tier: ptr(*r.Tier), Class: slices.Clone(r.Class), Reason: r.Reason})
			itemWhere = append(itemWhere, where)
			continue
		}
		cr := ChangeRule{Name: r.Name, When: changeCEL(r.When), Raise: ptr(*r.Raise), Class: slices.Clone(r.Class), Reason: r.Reason}
		if r.Floor != nil {
			cr.Floor = ptr(*r.Floor)
		}
		change = append(change, cr)
		changeWhere = append(changeWhere, where)
	}
	return items, itemWhere, change, changeWhere, nil
}

func ptr(n int) *int { return &n }

func checkRow(r Row, where string) error {
	switch {
	case (r.Tier == nil) == (r.Raise == nil):
		return malformed("%s gives a tier (an item rule) or a raise (a change rule), one of them", where)
	case r.Tier != nil && (*r.Tier < 0 || *r.Tier > 3):
		return malformed("%s.tier is 0 to 3", where)
	case r.Tier != nil && r.Floor != nil:
		return malformed("%s.floor goes with raise", where)
	case r.Raise != nil && (*r.Raise < 1 || *r.Raise > 3):
		return malformed("%s.raise is 1 to 3", where)
	case r.Floor != nil && (*r.Floor < 1 || *r.Floor > 3):
		return malformed("%s.floor is 1 to 3", where)
	}
	w := r.When
	for _, g := range w.Type {
		if g == "" || pycompat.Len(g) > describe.MaxTypeLen || strings.ContainsAny(g, " \t\r\n") {
			return malformed("%s.when.type are item types or globs", where)
		}
	}
	for _, op := range w.Op {
		if !slices.Contains(describe.Ops, op) {
			return malformed("%s.when.op are create, update, delete, replace", where)
		}
	}
	if len(w.FieldsUnder) > kcel.MaxPrefixes {
		return malformed("%s.when.fieldsUnder lists at most %d JSON pointers", where, kcel.MaxPrefixes)
	}
	for _, p := range w.FieldsUnder {
		if !pointerRx.MatchString(p) {
			return malformed("%s.when.fieldsUnder are JSON pointers (/tags)", where)
		}
	}
	for what, m := range map[string]map[string]any{"fact": w.Fact, "attr": w.Attr} {
		for k, v := range m {
			if !conditionKeyRx.MatchString(k) {
				return malformed("%s.when.%s: %s is not a %s name", where, what, pycompat.Repr(k), what)
			}
			if _, ok := literal(v); !ok {
				return malformed("%s.when.%s.%s is a string, a boolean or an integer", where, what, k)
			}
		}
	}
	return nil
}

// literal is a condition value as a CEL literal: a string, a boolean or an integer.
func literal(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return strconv.Quote(x), true
	case bool:
		return strconv.FormatBool(x), true
	case json.Number:
		if n, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return strconv.FormatInt(n, 10), true
		}
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	}
	return "", false
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = strconv.Quote(x)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// itemConds are the CEL conditions on one item, read through the variable v. withType adds the type condition (an
// item rule takes its types as the rule's types instead).
func itemConds(w RowWhen, v string, withType bool) []string {
	var cs []string
	if withType && len(w.Type) > 0 {
		cs = append(cs, fmt.Sprintf("glob(%s.type, %s)", v, quoteList(w.Type)))
	}
	if len(w.Op) > 0 {
		cs = append(cs, fmt.Sprintf("%s.op in %s", v, quoteList(w.Op)))
	}
	if len(w.FieldsUnder) > 0 {
		// size > 0 first: allUnder of no fields is true, and an update naming no fields is not tag-only.
		cs = append(cs, fmt.Sprintf("has(%s.fields)", v), fmt.Sprintf("size(%s.fields) > 0", v),
			fmt.Sprintf("allUnder(%s.fields, %s)", v, quoteList(w.FieldsUnder)))
	}
	for _, k := range sortedKeys(w.Attr) {
		lit, _ := literal(w.Attr[k])
		cs = append(cs, fmt.Sprintf("has(%s.attrs)", v), fmt.Sprintf("%s in %s.attrs", strconv.Quote(k), v),
			fmt.Sprintf("%s.attrs[%s] == %s", v, strconv.Quote(k), lit))
	}
	return cs
}

func factConds(w RowWhen) []string {
	var cs []string
	for _, k := range sortedKeys(w.Fact) {
		lit, _ := literal(w.Fact[k])
		cs = append(cs, "has(change.subject.facts)", fmt.Sprintf("%s in change.subject.facts", strconv.Quote(k)),
			fmt.Sprintf("change.subject.facts[%s] == %s", strconv.Quote(k), lit))
	}
	return cs
}

func and(cs []string) string {
	if len(cs) == 0 {
		return "true"
	}
	return strings.Join(cs, " && ")
}

// itemCEL is an item row's when: its op, fields, attr and fact conditions (its types are the rule's types).
func itemCEL(w RowWhen) string {
	return and(append(itemConds(w, "item", false), factConds(w)...))
}

// changeCEL is a change row's when: its fact conditions, and, when it names item conditions, that some item meets them.
func changeCEL(w RowWhen) string {
	cs := factConds(w)
	if w.itemConditions() {
		cs = append(cs, fmt.Sprintf("change.items.exists(i, %s)", and(itemConds(w, "i", true))))
	}
	return and(cs)
}

// -- back to rows ---------------------------------------------------------------------------------------------------

// Format is the kind with every rule that can be written as a row written as one: its rows, then its item rules and
// change rules that are rows, in order; the rules that cannot be rows stay CEL. A rule is a row only when the row's
// compiled CEL is the rule's own (compared as parsed CEL), so Format never changes what a kind decides.
func (c *Compiled) Format() Kind {
	k := c.Kind
	k.Rows = nil
	k.ItemRules, k.ChangeRules = nil, nil
	for _, r := range c.itemRules {
		if row, ok := ItemRuleRow(r); ok {
			k.Rows = append(k.Rows, row)
		} else {
			k.ItemRules = append(k.ItemRules, r)
		}
	}
	for _, r := range c.changeRules {
		if row, ok := ChangeRuleRow(r); ok {
			k.Rows = append(k.Rows, row)
		} else {
			k.ChangeRules = append(k.ChangeRules, r)
		}
	}
	return k
}

// ItemRuleRow is an item rule as a row, when it is one.
func ItemRuleRow(r ItemRule) (Row, bool) {
	w, ok := readConds(r.When, "item", false)
	if !ok {
		return Row{}, false
	}
	w.Type = slices.Clone(r.Types)
	if !sameCEL(itemCEL(w), r.When) {
		return Row{}, false
	}
	row := Row{Name: r.Name, When: w, Tier: ptr(*r.Tier), Class: slices.Clone(r.Class), Reason: r.Reason}
	return row, checkRow(row, "") == nil // Parse refuses some rows whose CEL is a valid rule (an op no item has)
}

// ChangeRuleRow is a change rule as a row, when it is one: a raise rule (a change rule with a tier has no row form).
func ChangeRuleRow(r ChangeRule) (Row, bool) {
	if r.Raise == nil {
		return Row{}, false
	}
	w, ok := readConds(r.When, "i", true)
	if !ok || !sameCEL(changeCEL(w), r.When) {
		return Row{}, false
	}
	row := Row{Name: r.Name, When: w, Raise: ptr(*r.Raise), Class: slices.Clone(r.Class), Reason: r.Reason}
	if r.Floor != nil {
		row.Floor = ptr(*r.Floor)
	}
	return row, checkRow(row, "") == nil
}

// celParser parses without macros, so has() and exists() stay calls that can be read back.
var celParser = func() *parser.Parser {
	p, err := parser.NewParser(parser.Macros())
	if err != nil {
		panic(err)
	}
	return p
}()

func parseCEL(s string) (ast.Expr, *ast.SourceInfo, bool) {
	a, errs := celParser.Parse(common.NewTextSource(s))
	if errs != nil && len(errs.GetErrors()) > 0 {
		return nil, nil, false
	}
	return a.Expr(), a.SourceInfo(), true
}

// sameCEL says whether two expressions parse to the same CEL.
func sameCEL(a, b string) bool {
	ea, ia, ok1 := parseCEL(a)
	eb, ib, ok2 := parseCEL(b)
	if !ok1 || !ok2 {
		return false
	}
	ua, err1 := parser.Unparse(ea, ia)
	ub, err2 := parser.Unparse(eb, ib)
	return err1 == nil && err2 == nil && ua == ub
}

// readConds reads the conditions a row's CEL names. It is lenient: what it does not know it skips, and the caller
// keeps the result only when the row it gives compiles back to the same CEL.
func readConds(s, v string, change bool) (RowWhen, bool) {
	e, _, ok := parseCEL(s)
	if !ok {
		return RowWhen{}, false
	}
	var w RowWhen
	var walk func(e ast.Expr, v string)
	walk = func(e ast.Expr, v string) {
		if e.Kind() != ast.CallKind {
			return
		}
		call := e.AsCall()
		args := call.Args()
		switch fn := call.FunctionName(); {
		case fn == "_&&_":
			for _, a := range args {
				walk(a, v)
			}
		case fn == "exists" && change && call.IsMemberFunction() && len(args) == 2 && isPath(call.Target(), "change", "items") &&
			args[0].Kind() == ast.IdentKind:
			walk(args[1], args[0].AsIdent())
		case fn == "@in" && len(args) == 2 && isPath(args[0], v, "op"):
			w.Op, _ = stringList(args[1])
		case fn == "glob" && len(args) == 2 && isPath(args[0], v, "type"):
			w.Type, _ = stringList(args[1])
		case fn == "allUnder" && len(args) == 2 && isPath(args[0], v, "fields"):
			w.FieldsUnder, _ = stringList(args[1])
		case fn == "_==_" && len(args) == 2:
			if k, ok := indexOf(args[0], v, "attrs"); ok {
				if w.Attr == nil {
					w.Attr = map[string]any{}
				}
				w.Attr[k] = literalValue(args[1])
			} else if k, ok := indexOf(args[0], "change", "subject", "facts"); ok {
				if w.Fact == nil {
					w.Fact = map[string]any{}
				}
				w.Fact[k] = literalValue(args[1])
			}
		}
	}
	walk(e, v)
	return w, true
}

// isPath says whether e is the select chain root.f1.f2...
func isPath(e ast.Expr, root string, fields ...string) bool {
	for i := len(fields) - 1; i >= 0; i-- {
		if e.Kind() != ast.SelectKind || e.AsSelect().FieldName() != fields[i] || e.AsSelect().IsTestOnly() {
			return false
		}
		e = e.AsSelect().Operand()
	}
	return e.Kind() == ast.IdentKind && e.AsIdent() == root
}

// indexOf reads path["key"], giving the key.
func indexOf(e ast.Expr, root string, fields ...string) (string, bool) {
	if e.Kind() != ast.CallKind || e.AsCall().FunctionName() != "_[_]" || len(e.AsCall().Args()) != 2 {
		return "", false
	}
	a := e.AsCall().Args()
	if !isPath(a[0], root, fields...) || a[1].Kind() != ast.LiteralKind {
		return "", false
	}
	s, ok := a[1].AsLiteral().(types.String)
	return string(s), ok
}

func stringList(e ast.Expr) ([]string, bool) {
	if e.Kind() != ast.ListKind {
		return nil, false
	}
	var out []string
	for _, x := range e.AsList().Elements() {
		if x.Kind() != ast.LiteralKind {
			return nil, false
		}
		s, ok := x.AsLiteral().(types.String)
		if !ok {
			return nil, false
		}
		out = append(out, string(s))
	}
	return out, true
}

func literalValue(e ast.Expr) any {
	if e.Kind() != ast.LiteralKind {
		return nil
	}
	switch x := e.AsLiteral().(type) {
	case types.String:
		return string(x)
	case types.Bool:
		return bool(x)
	case types.Int:
		return json.Number(strconv.FormatInt(int64(x), 10))
	}
	return nil
}

// -- the table ------------------------------------------------------------------------------------------------------

// TableLine is one line of a kind's rule table as explain --table prints it: the item types and ops a rule fires
// on, the tier it gives, and why.
type TableLine struct {
	Type string `json:"type"`
	Op   string `json:"op"`
	Tier string `json:"tier"`
	Why  string `json:"why"`
}

// Table is the kind's rules as lines people can read: each item rule, each change rule, then the kind's default
// tier and the core's tier for a change with no items. A rule that is not a row is shown with its CEL.
func (c *Compiled) Table() []TableLine {
	var out []TableLine
	types := func(ts []string) string {
		if len(ts) == 0 {
			return "any"
		}
		return strings.Join(ts, ", ")
	}
	why := func(name, reason string, extra []string) string {
		s := "`" + name + "`"
		if reason != "" {
			s += ": " + reason
		}
		if len(extra) > 0 {
			s += " (" + strings.Join(extra, "; ") + ")"
		}
		return s
	}
	for _, r := range c.itemRules {
		row, ok := ItemRuleRow(r)
		if !ok {
			out = append(out, TableLine{types(r.Types), "any", strconv.Itoa(*r.Tier), why(r.Name, r.Reason, []string{"CEL: " + r.When})})
			continue
		}
		out = append(out, TableLine{types(row.When.Type), types(row.When.Op), strconv.Itoa(*row.Tier), why(r.Name, r.Reason, otherConds(row.When))})
	}
	for _, r := range c.changeRules {
		tier := ""
		switch {
		case r.Tier != nil:
			tier = "at least " + strconv.Itoa(*r.Tier)
		case r.Floor != nil:
			tier = fmt.Sprintf("+%d, floor %d", *r.Raise, *r.Floor)
		default:
			tier = fmt.Sprintf("+%d", *r.Raise)
		}
		row, ok := ChangeRuleRow(r)
		if !ok {
			out = append(out, TableLine{"the change", "any", tier, why(r.Name, r.Reason, []string{"CEL: " + r.When})})
			continue
		}
		typ, op := "the change", "any"
		if row.When.itemConditions() {
			typ, op = "an item", types(row.When.Op)
			if len(row.When.Type) > 0 {
				typ = "an item of " + types(row.When.Type)
			}
		}
		out = append(out, TableLine{typ, op, tier, why(r.Name, r.Reason, otherConds(row.When))})
	}
	out = append(out, TableLine{"any", "any", strconv.Itoa(c.DefaultTier), "no rule fires: the kind's `defaultTier`"},
		TableLine{"the change", "no items", "at least 1", "a change with no items: the core's rule, after the kind's (not in `gate test`)"})
	return out
}

func otherConds(w RowWhen) []string {
	var out []string
	if len(w.FieldsUnder) > 0 {
		out = append(out, "every changed field under "+strings.Join(w.FieldsUnder, ", "))
	}
	for _, k := range sortedKeys(w.Attr) {
		lit, _ := literal(w.Attr[k])
		out = append(out, "attr "+k+" = "+lit)
	}
	for _, k := range sortedKeys(w.Fact) {
		lit, _ := literal(w.Fact[k])
		out = append(out, "fact "+k+" = "+lit)
	}
	return out
}

// Rules are the item and change rules the kind runs: those written in CEL, then those its rows compile to.
func (c *Compiled) Rules() ([]ItemRule, []ChangeRule) {
	return slices.Clone(c.itemRules), slices.Clone(c.changeRules)
}
