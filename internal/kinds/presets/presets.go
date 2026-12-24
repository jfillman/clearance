// Package presets is SDK-13's mapping presets (experimental): the common shapes of a tool's dry-run output, turned
// into change-description items without writing the mapping by hand, so a gate config's `map:` is usually one line.
//
//	operations  a list of operations, each naming a type, an id and an action ({"kind": "Deployment", "name": "web",
//	            "change": "MODIFIED"}), or a fixed op for every element (a list of pending migrations)
//	diff        a list of before/after pairs, each naming a type and an id: the op is create (no before), delete (no
//	            after) or update, and an update's fields are the JSON pointers at which the two differ
//
// A preset reads names, never values: an item carries the type, the id, the op and, for a diff, the pointers that
// changed, so nothing of the output's values leaves the gate (refinement 9). An action a preset does not know, or an
// element without its type or id, is an error, never a guess: a mapping bug cannot under-tier a change.
package presets

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jfillman/clearance/internal/describe"
	kcel "github.com/jfillman/clearance/internal/kinds/cel"
)

// The presets.
const (
	Operations = "operations"
	Diff       = "diff"
)

// Map is a preset and its parameters, as a gate config's `map:` writes it.
type Map struct {
	Preset string `json:"preset" yaml:"preset"`
	// Type are the members whose values, joined with "/", are the item's type (["apiVersion", "kind"] gives
	// apps/v1/Deployment). Default ["type"].
	Type []string `json:"type,omitempty" yaml:"type,omitempty"`
	// ID are the members whose values, joined with "/", are the item's id; an absent or empty member is left out
	// (a cluster-scoped object has no namespace). Default ["id"].
	ID []string `json:"id,omitempty" yaml:"id,omitempty"`
	// Action is the member naming each element's action (operations). Default "action", unless Op is set.
	Action string `json:"action,omitempty" yaml:"action,omitempty"`
	// Op is the op of every element (operations), for output that lists only what will change.
	Op string `json:"op,omitempty" yaml:"op,omitempty"`
	// Where keeps only the elements whose member equals the value (a migration whose state is Pending): a string or a
	// boolean compared as text, a number by its value. An element without the member, or with another type there, is an error:
	// left out, it would be a change nobody sees.
	Where map[string]string `json:"where,omitempty" yaml:"where,omitempty"`
	// Before and After are the members holding the two sides (diff). Default "before" and "after".
	Before string `json:"before,omitempty" yaml:"before,omitempty"`
	After  string `json:"after,omitempty" yaml:"after,omitempty"`
}

// Actions maps the action words of common tools to ops; an action is compared lowercased, without spaces, "-" or
// "_". NotAChange lists the words of an element that changes nothing (it is not an item).
var (
	Actions = map[string]string{
		"create": describe.OpCreate, "created": describe.OpCreate, "add": describe.OpCreate, "added": describe.OpCreate,
		"new": describe.OpCreate, "insert": describe.OpCreate, "install": describe.OpCreate,
		"update": describe.OpUpdate, "updated": describe.OpUpdate, "modify": describe.OpUpdate, "modified": describe.OpUpdate,
		"change": describe.OpUpdate, "changed": describe.OpUpdate, "patch": describe.OpUpdate, "upgrade": describe.OpUpdate,
		"delete": describe.OpDelete, "deleted": describe.OpDelete, "remove": describe.OpDelete, "removed": describe.OpDelete,
		"destroy": describe.OpDelete, "drop": describe.OpDelete, "uninstall": describe.OpDelete,
		"replace": describe.OpReplace, "replaced": describe.OpReplace, "recreate": describe.OpReplace,
	}
	NotAChange = []string{"noop", "nochange", "unchanged", "none", "read"}
)

func word(s string) string {
	return strings.NewReplacer(" ", "", "-", "", "_", "").Replace(strings.ToLower(s))
}

// Validate checks the map's preset and parameters.
func (m Map) Validate() error {
	switch m.Preset {
	case Operations:
		if m.Before != "" || m.After != "" {
			return errors.New("operations takes no before or after (that is the diff preset)")
		}
		if m.Op != "" && m.Action != "" {
			return errors.New("operations takes an action member or a fixed op, not both")
		}
		if m.Op != "" && !slices.Contains(describe.Ops, m.Op) {
			return fmt.Errorf("op %q is create, update, delete or replace", m.Op)
		}
	case Diff:
		if m.Action != "" || m.Op != "" {
			return errors.New("diff takes no action or op: the op is what the two sides say")
		}
	default:
		return fmt.Errorf("preset %q is %s or %s", m.Preset, Operations, Diff)
	}
	for _, f := range slices.Concat(m.Type, m.ID, []string{m.Action, m.Before, m.After}) {
		if strings.TrimSpace(f) == "" && f != "" {
			return errors.New("a member name is not blank")
		}
	}
	return nil
}

func or(xs []string, def string) []string {
	if len(xs) == 0 {
		return []string{def}
	}
	return xs
}

func orS(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// scalar is a member's value as text: a string, or a number as written.
func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true // never 1e+06
	case int, int64, uint64:
		return fmt.Sprint(x), true
	}
	return "", false
}

// sameNumber says whether v is a number equal to the number want is written as (1.0 is 1, 1e6 is 1000000).
func sameNumber(v any, want string) bool {
	if _, isText := v.(string); isText {
		return false
	}
	s, ok := scalar(v)
	if !ok {
		return false
	}
	if n, err := strconv.ParseInt(want, 10, 64); err == nil {
		if m, err := strconv.ParseInt(s, 10, 64); err == nil {
			return m == n // exact, past what a float64 holds
		}
	}
	a, errA := strconv.ParseFloat(s, 64)
	b, errB := strconv.ParseFloat(want, 64)
	return errA == nil && errB == nil && a == b
}

// member is an element's member: the key itself, else a dotted path into nested objects (metadata.name).
func member(e map[string]any, name string) (any, bool) {
	if v, ok := e[name]; ok {
		return v, true
	}
	if !strings.Contains(name, ".") {
		return nil, false
	}
	var v any = e
	for _, k := range strings.Split(name, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, true
}

func join(e map[string]any, members []string, skipEmpty bool) (string, error) {
	var parts []string
	for _, mem := range members {
		v, ok := member(e, mem)
		if !ok || v == nil {
			if skipEmpty {
				continue
			}
			return "", fmt.Errorf("it has no %q", mem)
		}
		s, ok := scalar(v)
		if !ok {
			return "", fmt.Errorf("%q is not a string or a number", mem)
		}
		if s == "" && skipEmpty {
			continue
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 || strings.Join(parts, "") == "" {
		return "", fmt.Errorf("its %s is empty", strings.Join(members, ", "))
	}
	return strings.Join(parts, "/"), nil
}

// Items maps the list of elements the output holds to items, in order. It does not check the items against a kind:
// Bind does that, refusing an item type or op the kind does not list.
func (m Map) Items(list []any) ([]describe.Item, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var out []describe.Item
	wheres := make([]string, 0, len(m.Where))
	for k := range m.Where {
		wheres = append(wheres, k)
	}
	sort.Strings(wheres)
elements:
	for i, raw := range list {
		e, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("element %d is not an object", i)
		}
		for _, k := range wheres {
			v, ok := member(e, k)
			if !ok || v == nil {
				return nil, fmt.Errorf("element %d has no %q, which where reads", i, k)
			}
			s, ok := scalar(v)
			if b, isBool := v.(bool); isBool {
				s, ok = fmt.Sprint(b), true
			}
			if !ok {
				return nil, fmt.Errorf("element %d: where reads %q, which is not a string, a number or a boolean", i, k)
			}
			if s != m.Where[k] && !sameNumber(v, m.Where[k]) {
				continue elements
			}
		}
		typ, err := join(e, or(m.Type, "type"), false)
		if err != nil {
			return nil, fmt.Errorf("element %d: the type: %v", i, err)
		}
		id, err := join(e, or(m.ID, "id"), true)
		if err != nil {
			return nil, fmt.Errorf("element %d: the id: %v", i, err)
		}
		it := describe.Item{Type: typ, ID: id}
		switch m.Preset {
		case Operations:
			if m.Op != "" {
				it.Op = m.Op
				break
			}
			mem := orS(m.Action, "action")
			av, _ := member(e, mem)
			a, ok := scalar(av)
			if !ok {
				return nil, fmt.Errorf("element %d (%s %s) has no %q", i, typ, id, mem)
			}
			if slices.Contains(NotAChange, word(a)) {
				continue
			}
			op, ok := Actions[word(a)]
			if !ok {
				return nil, fmt.Errorf("element %d (%s %s): the action %q is not one the operations preset knows; set op, or map it in CEL", i, typ, id, a)
			}
			it.Op = op
		case Diff:
			before, hasB := member(e, orS(m.Before, "before"))
			after, hasA := member(e, orS(m.After, "after"))
			hasB, hasA = hasB && before != nil, hasA && after != nil
			switch {
			case !hasB && !hasA:
				return nil, fmt.Errorf("element %d (%s %s) has neither side", i, typ, id)
			case !hasB:
				it.Op = describe.OpCreate
			case !hasA:
				it.Op = describe.OpDelete
			default:
				ps := kcel.DiffPointers(before, after)
				if len(ps) == 0 {
					continue // the two sides are the same: not a change
				}
				it.Op = describe.OpUpdate
				if !slices.Contains(ps, "") { // the root itself differs (two scalars): the update names no field
					it.Fields = ps
				}
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// Normalize makes the numbers of a decoded output int64 (when integral) or float64, the types the gate's CEL and the
// presets read. gate init reads its samples through it too, so a pack it writes names what the gate will see.
func Normalize(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return n, nil
		}
		return x.Float64()
	case int:
		return int64(x), nil
	case map[string]any:
		for k, e := range x {
			n, err := Normalize(e)
			if err != nil {
				return nil, err
			}
			x[k] = n
		}
	case []any:
		for i, e := range x {
			n, err := Normalize(e)
			if err != nil {
				return nil, err
			}
			x[i] = n
		}
	}
	return v, nil
}

// Proposal is what Propose reads from a sample: where the list of elements is, and the map that reads it.
type Proposal struct {
	// Path are the members from the output's root to the list (empty: the output is the list).
	Path []string
	Map  Map
	// Notes say what Propose chose and why, for the config's comments.
	Notes []string
}

// List is the element list at the proposal's path in an output.
func (p Proposal) List(output any) ([]any, error) {
	v := output
	for _, k := range p.Path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("the output has no %q", strings.Join(p.Path, "."))
		}
		v = m[k]
	}
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%q is not a list", strings.Join(p.Path, "."))
	}
	return l, nil
}

var (
	typeMembers   = []string{"type", "kind", "resourceType", "resource_type", "objectType", "category"}
	idMembers     = []string{"id", "address", "name", "key", "version", "path", "script", "filepath", "description"}
	actionMembers = []string{"action", "change", "operation", "op", "changeType", "change_type"}
	stateMembers  = []string{"state", "status"}
)

// Propose reads a sample of a tool's output and proposes the list and the map: the first list of objects (the output
// itself, or the first member, breadth first, in name order), the diff preset when its elements have before or
// after, and otherwise operations, with the type, id and action members named as common tools name them. It never
// proposes an op it cannot see: an output with no action member is operations with op create only when a state
// member marks the elements that are pending, and is refused otherwise.
func Propose(sample any) (Proposal, error) {
	path, list, ok := findList(sample)
	if !ok {
		return Proposal{}, errors.New("the sample holds no list of objects to read items from")
	}
	elems := make([]map[string]any, len(list))
	for i, e := range list {
		elems[i] = e.(map[string]any)
	}
	// all: every element has the member, a non-empty string or a number.
	all := func(k string) bool {
		for _, e := range elems {
			v, _ := member(e, k)
			if s, ok := scalar(v); !ok || s == "" {
				return false
			}
		}
		return true
	}
	some := func(k string) bool {
		return slices.ContainsFunc(elems, func(e map[string]any) bool { _, ok := member(e, k); return ok })
	}
	first := func(cands []string) string {
		for _, c := range cands {
			if all(c) {
				return c
			}
		}
		return ""
	}
	p := Proposal{Path: path}
	where := "the output"
	if len(path) > 0 {
		where = strings.Join(path, ".")
	}
	p.Notes = append(p.Notes, fmt.Sprintf("items are the %d elements of %s", len(list), where))
	m := Map{Preset: Operations}
	if some("before") || some("after") {
		m.Preset = Diff
	}
	// Kubernetes objects (a rendered chart, kubectl output): type apiVersion/kind, id namespace/name.
	k8s := all("apiVersion") && all("kind") && all("metadata.name")
	switch {
	case all("apiVersion") && all("kind"):
		m.Type = []string{"apiVersion", "kind"}
	case all("api") && all("kind"):
		m.Type = []string{"api", "kind"}
	default:
		t := first(typeMembers)
		if t == "" {
			return Proposal{}, fmt.Errorf("no member names every element's type (looked for %s)", strings.Join(typeMembers, ", "))
		}
		m.Type = []string{t}
	}
	switch {
	case k8s: // the namespace even when this sample has none: a later one may, and an absent member is left out
		m.ID = []string{"metadata.namespace", "metadata.name"}
	case some("namespace") && all("name"):
		m.ID = []string{"namespace", "name"}
	default:
		id := first(idMembers)
		if id == "" {
			return Proposal{}, fmt.Errorf("no member names every element's id (looked for %s)", strings.Join(idMembers, ", "))
		}
		m.ID = []string{id}
	}
	if m.Preset == Operations {
		if a := first(actionMembers); a != "" {
			m.Action = a
		} else if k8s {
			// A rendered manifest is the state to apply, not a list of actions: each object is an update (the
			// kind's rules tier it; a create of an object that does not exist yet is the apply's to make).
			m.Op = describe.OpUpdate
			p.Notes = append(p.Notes, "the elements are Kubernetes objects with no action member: every object is an update")
		} else {
			state := ""
			value := ""
			for _, s := range stateMembers {
				for _, e := range elems {
					if v, ok := e[s].(string); ok && word(v) == "pending" {
						state, value = s, v
						break
					}
				}
				if state != "" {
					break
				}
			}
			if state == "" {
				return Proposal{}, fmt.Errorf("no member names each element's action (looked for %s) and no state marks pending elements: write the map in CEL",
					strings.Join(actionMembers, ", "))
			}
			m.Op, m.Where = describe.OpCreate, map[string]string{state: value}
			p.Notes = append(p.Notes, fmt.Sprintf("no action member: every element whose %s is %q is a create", state, value))
		}
	}
	p.Map = m
	if _, err := m.Items(list); err != nil {
		return Proposal{}, fmt.Errorf("the proposed map does not read the sample: %v", err)
	}
	return p, nil
}

// findList is the first non-empty list of objects, breadth first, members in name order.
func findList(v any) ([]string, []any, bool) {
	type node struct {
		path []string
		v    any
	}
	queue := []node{{nil, v}}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		switch x := n.v.(type) {
		case []any:
			if len(x) > 0 && !slices.ContainsFunc(x, func(e any) bool { _, ok := e.(map[string]any); return !ok }) {
				return n.path, x, true
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				queue = append(queue, node{append(slices.Clone(n.path), k), x[k]})
			}
		}
	}
	return nil, nil, false
}
