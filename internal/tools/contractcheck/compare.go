package main

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
)

// change is one difference between two copies of a contract document, other than in prose.
type change struct {
	where, what string
	breaking    bool
}

// direction says who writes a value: the client (request), the server (response) or either.
type direction uint8

const (
	request direction = 1 << iota
	response
)

const refPrefix = "#/components/schemas/"

type differ struct {
	changes  []change
	old, new map[string]any  // each document's component schemas
	refs     map[string]bool // the pairs of components a response's changed $ref is being compared through
}

func (d *differ) additive(where, what string) {
	d.changes = append(d.changes, change{where: where, what: what})
}

func (d *differ) breaking(where, what string) {
	d.changes = append(d.changes, change{where: where, what: what, breaking: true})
}

// same breaks on any difference: for what has no rule of its own.
func (d *differ) same(where string, old, new any) {
	if !reflect.DeepEqual(old, new) {
		d.breaking(where, "changed, and no rule says that is additive")
	}
}

// keys calls f for each key of either map, in order, with its two values (nil and false when absent).
func keys(old, new map[string]any, f func(k string, o, n any, inOld, inNew bool)) {
	all := map[string]bool{}
	for k := range old {
		all[k] = true
	}
	for k := range new {
		all[k] = true
	}
	sorted := make([]string, 0, len(all))
	for k := range all {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		o, inOld := old[k]
		n, inNew := new[k]
		f(k, o, n, inOld, inNew)
	}
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// compare is every difference from old to new that a client could see. Descriptions, summaries and titles are
// prose, and info.version is what judge holds the differences against.
func compare(old, new map[string]any) []change {
	schemas := func(doc map[string]any) map[string]any { return object(object(doc["components"])["schemas"]) }
	d := &differ{old: schemas(old), new: schemas(new), refs: map[string]bool{}}
	uses := directions(old, new)
	keys(old, new, func(k string, o, n any, _, _ bool) {
		switch k {
		case "info":
		case "paths":
			d.paths(object(o), object(n))
		case "components":
			d.components(object(o), object(n), uses)
		case "x-clearance-record-kinds":
			d.set(k, o, n, true)
		case "x-clearance-published-schemas":
			keys(object(o), object(n), func(name string, o, n any, inOld, _ bool) {
				if !inOld {
					d.additive(k+" "+name, "added")
					return
				}
				d.same(k+" "+name, o, n)
			})
		default:
			d.same(k, o, n)
		}
	})
	return d.changes
}

// set compares two lists of values; widens says whether a new value is additive here.
func (d *differ) set(where string, old, new any, widens bool) {
	o, ok1 := old.([]any)
	n, ok2 := new.([]any)
	if !ok1 || !ok2 {
		d.same(where, old, new)
		return
	}
	added, removed := difference(o, n)
	for _, v := range removed {
		d.breaking(where, "removed "+v)
	}
	for _, v := range added {
		if widens {
			d.additive(where, "added "+v)
		} else {
			d.breaking(where, "added "+v)
		}
	}
}

// difference is what new has and old does not, and the reverse, comparing values without their prose.
func difference(old, new []any) (added, removed []string) {
	count := map[string]int{}
	for _, v := range old {
		count[canonical(v)]++
	}
	for _, v := range new {
		c := canonical(v)
		if count[c] > 0 {
			count[c]--
			continue
		}
		added = append(added, c)
	}
	for c, n := range count {
		for range n {
			removed = append(removed, c)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// canonical is a value's JSON with the prose of schemas left out.
func canonical(v any) string {
	b, err := json.Marshal(strip(v))
	if err != nil {
		panic(err) // the value was decoded from JSON
	}
	return string(b)
}

func strip(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = strip(e)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			switch k {
			case "description", "title":
			case "properties": // its keys are field names, one of which may be "description"
				props := map[string]any{}
				for name, p := range object(e) {
					props[name] = strip(p)
				}
				out[k] = props
			default:
				out[k] = strip(e)
			}
		}
		return out
	}
	return v
}

func (d *differ) paths(old, new map[string]any) {
	keys(old, new, func(path string, o, n any, inOld, inNew bool) {
		switch {
		case !inOld:
			d.additive(path, "route added")
		case !inNew:
			d.breaking(path, "route removed")
		default:
			keys(object(o), object(n), func(method string, o, n any, inOld, inNew bool) {
				where := strings.ToUpper(method) + " " + path
				switch {
				case !inOld:
					d.additive(where, "method added")
				case !inNew:
					d.breaking(where, "method removed")
				default:
					d.operation(where, object(o), object(n))
				}
			})
		}
	})
}

func (d *differ) operation(where string, old, new map[string]any) {
	keys(old, new, func(k string, o, n any, inOld, inNew bool) {
		at := where + " " + k
		switch k {
		case "summary", "description":
		case "parameters":
			d.parameters(at, o, n)
		case "requestBody":
			switch {
			case !inOld:
				if object(n)["required"] == true {
					d.breaking(at, "a required request body added")
				} else {
					d.additive(at, "an optional request body added")
				}
			case !inNew:
				d.breaking(at, "removed")
			default:
				d.body(at, object(o), object(n), request)
			}
		case "responses":
			keys(object(o), object(n), func(status string, o, n any, inOld, inNew bool) {
				switch {
				case !inNew:
					d.breaking(at+" "+status, "removed")
				case !inOld && strings.HasPrefix(status, "2"):
					d.breaking(at+" "+status, "a success status added: a client may not expect it")
				case !inOld:
					d.additive(at+" "+status, "added")
				default:
					d.body(at+" "+status, object(o), object(n), response)
				}
			})
		case "x-clearance-roles": // who may call: more roles takes nothing from a caller
			d.set(at, o, n, true)
		case "x-clearance-max-body":
			before, err1 := number(o)
			after, err2 := number(n)
			switch {
			case err1 || err2 || after < before:
				d.breaking(at, "the body cap was lowered or is not a number")
			case after > before:
				d.additive(at, "the body cap was raised")
			}
		default:
			d.same(at, o, n)
		}
	})
}

func number(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, true
	}
	i, err := n.Int64()
	return i, err != nil
}

func (d *differ) parameters(where string, old, new any) {
	byName := func(v any) map[string]any {
		out := map[string]any{}
		list, _ := v.([]any)
		for _, p := range list {
			in, _ := object(p)["in"].(string)
			name, _ := object(p)["name"].(string)
			out[in+" "+name] = p
		}
		return out
	}
	keys(byName(old), byName(new), func(name string, o, n any, inOld, inNew bool) {
		at := where + " " + name
		switch {
		case !inNew:
			d.breaking(at, "removed")
		case !inOld:
			if object(n)["required"] == true {
				d.breaking(at, "a required parameter added")
			} else {
				d.additive(at, "an optional parameter added")
			}
		default:
			keys(object(o), object(n), func(k string, o, n any, _, _ bool) {
				switch k {
				case "description":
				case "required":
					d.required(at, o, n)
				case "schema":
					d.schema(at, o, n, request)
				default:
					d.same(at+" "+k, o, n)
				}
			})
		}
	})
}

// required is the flag of a parameter or a request body.
func (d *differ) required(where string, old, new any) {
	switch before, after := old == true, new == true; {
	case !before && after:
		d.breaking(where, "became required")
	case before && !after:
		d.additive(where, "became optional")
	}
}

// body is a request body or one response.
func (d *differ) body(where string, old, new map[string]any, dir direction) {
	keys(old, new, func(k string, o, n any, _, _ bool) {
		switch k {
		case "description":
		case "required":
			d.required(where, o, n)
		case "content":
			keys(object(o), object(n), func(ctype string, o, n any, inOld, inNew bool) {
				at := where + " " + ctype
				switch {
				case !inNew:
					d.breaking(at, "content type removed")
				case !inOld && dir == request:
					d.additive(at, "content type added")
				case !inOld:
					d.breaking(at, "content type added to a response")
				default:
					keys(object(o), object(n), func(k string, o, n any, _, _ bool) {
						if k == "schema" {
							d.schema(at, o, n, dir)
							return
						}
						d.same(at+" "+k, o, n)
					})
				}
			})
		default:
			d.same(where+" "+k, o, n)
		}
	})
}

func (d *differ) components(old, new map[string]any, uses map[string]direction) {
	keys(old, new, func(k string, o, n any, _, _ bool) {
		if k != "schemas" {
			d.same("components "+k, o, n)
			return
		}
		keys(object(o), object(n), func(name string, o, n any, inOld, inNew bool) {
			switch {
			case !inOld:
				d.additive(name, "component added")
			case !inNew:
				d.breaking(name, "component removed (or renamed: the clients name their types by it)")
			default:
				dir := uses[name]
				if dir == 0 { // no route reaches it: hold it to both
					dir = request | response
				}
				d.schema(name, o, n, dir)
			}
		})
	})
}

// schema compares two schemas of a value written in direction dir. A request may only come to accept more; a
// response may only come to promise more. A change to a referenced component is found at the component.
func (d *differ) schema(where string, old, new any, dir direction) {
	if canonical(old) == canonical(new) {
		return
	}
	o, ok1 := old.(map[string]any)
	n, ok2 := new.(map[string]any)
	if !ok1 || !ok2 {
		d.same(where, old, new)
		return
	}
	// A request that becomes anyOf [what it was, more...] still accepts what it did.
	if alts, ok := n["anyOf"].([]any); ok && dir == request && o["anyOf"] == nil && onlyAnyOf(n) {
		for _, alt := range alts {
			if canonical(alt) == canonical(o) {
				d.additive(where, "accepts another shape (anyOf)")
				return
			}
		}
	}
	keys(o, n, func(k string, ov, nv any, inOld, inNew bool) {
		at := where + " " + k
		// Compared as a keyword of a schema, so that canonical knows which maps hold field names.
		if inOld && inNew && canonical(map[string]any{k: ov}) == canonical(map[string]any{k: nv}) {
			return
		}
		switch k {
		case "description", "title":
		case "type":
			d.types(where, ov, nv, dir)
		case "properties":
			keys(object(ov), object(nv), func(name string, o, n any, inOld, inNew bool) {
				switch {
				case !inOld:
					d.additive(where+"."+name, "field added")
				case !inNew:
					d.breaking(where+"."+name, "field removed")
				default:
					d.schema(where+"."+name, o, n, dir)
				}
			})
		case "required":
			before, _ := ov.([]any)
			after, _ := nv.([]any)
			added, removed := difference(before, after)
			for _, f := range added { // a new promise in a response; a new demand in a request
				if dir&request != 0 {
					d.breaking(where, "field "+f+" became required in a request")
				} else {
					d.additive(where, "field "+f+" is now always present")
				}
			}
			for _, f := range removed {
				if dir&response != 0 {
					d.breaking(where, "field "+f+" may now be absent from a response")
				} else {
					d.additive(where, "field "+f+" became optional")
				}
			}
		case "enum":
			before, ok1 := ov.([]any)
			after, ok2 := nv.([]any)
			switch {
			case dir != request || !inOld || (inNew && !ok2) || !ok1:
				d.breaking(at, "enum added, or changed where a response carries it")
			case !inNew:
				d.additive(at, "enum dropped")
			default:
				d.set(at, before, after, true)
			}
		case "additionalProperties":
			om, isOld := ov.(map[string]any)
			nm, isNew := nv.(map[string]any)
			wasClosed := ov == false
			isOpen := !inNew || nv == true
			switch {
			case isOld && isNew:
				d.schema(where+"{}", om, nm, dir)
			case dir == request && wasClosed && isOpen:
				d.additive(where, "now accepts unknown fields")
			case (!inOld || ov == true) && isOpen:
			default:
				d.breaking(at, "changed")
			}
		case "items":
			if inOld && inNew {
				d.schema(where+"[]", ov, nv, dir)
			} else {
				d.breaking(at, "added or removed")
			}
		case "allOf": // every member holds, so the members compare one by one
			before, _ := ov.([]any)
			after, _ := nv.([]any)
			if len(before) != len(after) {
				d.breaking(at, "members added or removed")
				return
			}
			for i := range before {
				d.schema(at, before[i], after[i], dir)
			}
		case "anyOf", "oneOf":
			before, ok1 := ov.([]any)
			after, ok2 := nv.([]any)
			if !ok1 || !ok2 {
				d.breaking(at, "added or removed")
				return
			}
			// A further oneOf member can make a value match twice, so only anyOf widens.
			d.set(at, before, after, k == "anyOf" && dir == request)
		case "$ref":
			d.ref(at, ov, nv, dir)
		default: // format, pattern, the bounds, and whatever comes next
			d.same(at, ov, nv)
		}
	})
}

// ref is a $ref that names another component. In a response it is additive when the new component promises all that the
// old one did and the old one is still there, for the clients that name their types by it. In a request it breaks.
func (d *differ) ref(where string, old, new any, dir direction) {
	from, _ := old.(string)
	to, _ := new.(string)
	from, ok1 := strings.CutPrefix(from, refPrefix)
	to, ok2 := strings.CutPrefix(to, refPrefix)
	before, inOld := d.old[from]
	after, inNew := d.new[to]
	_, kept := d.new[from]
	if dir != response || !ok1 || !ok2 || !inOld || !inNew || !kept {
		d.same(where, old, new)
		return
	}
	pair := from + " -> " + to
	d.additive(where, pair)
	if !d.refs[pair] {
		d.refs[pair] = true
		d.schema(where+" ("+pair+")", before, after, dir)
	}
}

func onlyAnyOf(s map[string]any) bool {
	for k := range s {
		if k != "anyOf" && k != "description" && k != "title" {
			return false
		}
	}
	return true
}

func (d *differ) types(where string, old, new any, dir direction) {
	list := func(v any) []any {
		if s, ok := v.(string); ok {
			return []any{s}
		}
		l, _ := v.([]any)
		return l
	}
	added, removed := difference(list(old), list(new))
	switch {
	case len(added) == 0 && len(removed) == 0:
	case dir == request && old != nil && (new == nil || len(removed) == 0):
		d.additive(where, "accepts more types")
	default:
		d.breaking(where, "type changed from "+canonical(old)+" to "+canonical(new))
	}
}

// directions is, for each component either document's routes reach, whether requests, responses or both carry it.
// A published schema is written by providers and read by them, so it is both.
func directions(docs ...map[string]any) map[string]direction {
	uses := map[string]direction{}
	for _, doc := range docs {
		schemas := object(object(doc["components"])["schemas"])
		seen := map[string]direction{}
		var walk func(v any, dir direction)
		walk = func(v any, dir direction) {
			switch x := v.(type) {
			case []any:
				for _, e := range x {
					walk(e, dir)
				}
			case map[string]any:
				if ref, ok := x["$ref"].(string); ok {
					name := strings.TrimPrefix(ref, refPrefix)
					if seen[name]&dir != dir {
						seen[name] |= dir
						walk(schemas[name], dir)
					}
				}
				for _, e := range x {
					walk(e, dir)
				}
			}
		}
		for _, item := range object(doc["paths"]) {
			for _, op := range object(item) {
				walk(object(op)["requestBody"], request)
				walk(object(op)["parameters"], request)
				walk(object(op)["responses"], response)
			}
		}
		for name := range object(doc["x-clearance-published-schemas"]) {
			walk(map[string]any{"$ref": refPrefix + name}, request|response)
		}
		for name, dir := range seen {
			uses[name] |= dir
		}
	}
	return uses
}
