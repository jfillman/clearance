package generic

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/describe"
)

// Readback and drift (SDK-11, experimental; docs/cli-gate.md "Readback and drift"): after an apply the gate reads the
// target back and compares what it finds with what the cleared changes say should be there. This file is the
// comparison: value digests, the expected state folded from the inventory and the changes applied in chain order,
// and the classification of each difference into a digest-mismatch (this change's own items) or an untraced-apply
// (a difference no cleared change explains). It reads nothing and sends nothing; the commands wire it.
//
// Values never leave the runner: a readback's values are hashed here (ValueDigests) and only digests are kept and
// compared. A digest of a low-entropy secret can be brute-forced, so a sensitive field is compared by presence only
// (Present), and a digest is reported only for a field that a folded change declares with one (Difference): of any
// other field, which may be a secret nobody marked, a report says that the value differs (Differs).

// Present is a sensitive field's entry: the field exists. Its value is never hashed.
const Present = "present"

// Differs is what a Difference observed of a field that is there with another value, when no folded change declares the
// field: the two digests were compared, and neither is in the difference.
const Differs = "differs"

// MaxReadbackItems bounds one readback (the description's own bound, describe.MaxItems).
const MaxReadbackItems = describe.MaxItems

// ValueField is one field whose after-value matters for an item type: a JSON pointer into the item's values, and
// whether it is compared by presence only.
type ValueField struct {
	Pointer   string
	Sensitive bool
}

// ItemKey is an item's identity: its type and id.
type ItemKey struct{ Type, ID string }

func (k ItemKey) String() string { return k.Type + "/" + k.ID }

// Snapshot is a readback: each item found, by key, with its declared fields' digests (pointer to bare hex sha256, or
// Present for a sensitive field). An item in the map is present; an item not in it is absent.
type Snapshot map[ItemKey]map[string]string

// ValueDigests turns an item's read or described values (pointer to value) into its digests, keeping only the
// declared fields: a declared field the values lack is absent; a sensitive one that is there is Present. A pointer
// the values carry and the type does not declare is dropped (not value-checked).
func ValueDigests(fields []ValueField, values map[string]any) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range fields {
		if !strings.HasPrefix(f.Pointer, "/") {
			return nil, fmt.Errorf("value field %q is not a JSON pointer", f.Pointer)
		}
		v, ok := values[f.Pointer]
		if !ok {
			continue
		}
		if f.Sensitive {
			out[f.Pointer] = Present
			continue
		}
		b, err := canon.Canonical(v)
		if err != nil {
			return nil, fmt.Errorf("value of %s: %w", f.Pointer, err)
		}
		out[f.Pointer] = canon.SHA256Hex(b)
	}
	return out, nil
}

// AppliedChange is one change the core recorded applied on the target, as folded: its id, the seq of its outcome
// record (chain order) and its items with their value digests.
type AppliedChange struct {
	ID    string
	Seq   int64
	Items []AppliedItem
}

// AppliedItem is one item of an applied change: its key, op and the digests of the fields the change sets.
type AppliedItem struct {
	Type, ID, Op string
	ValueDigests map[string]string
}

// Inventory is who set an expectation when no change did: the pre-apply readback.
const Inventory = ""

// Expected is the folded expectation: per item, whether it should be there and, per declared field, its digest, each
// with the change that set it (Inventory for the pre-apply readback).
type Expected map[ItemKey]*ItemExpect

// ItemExpect is one item's expectation.
type ItemExpect struct {
	Present bool
	By      string                 // who set presence (and, for a create, replace or delete, the whole field set)
	Fields  map[string]FieldExpect // the declared fields expected present
}

// FieldExpect is one field's expected digest and who set it.
type FieldExpect struct{ Digest, By string }

// ErrUnorderedChain is a chain whose seqs are not strictly increasing: the fold would not be in chain order.
var ErrUnorderedChain = errors.New("readback: applied changes are folded in chain order (strictly increasing outcome seq)")

// Fold builds the expectation: the inventory, then each applied change in chain order, at item and field level.
// Presence follows the last applied op (create, update and replace present; delete absent). A create or replace sets
// the item's fields to exactly the ones it declares (a new object); an update moves only the fields it declares, so
// every other field keeps what it had (this change's expectation, else the inventory); a delete drops them all. Only
// changes recorded applied are passed in: a change cleared but not applied, or failed, is never folded.
func Fold(inventory Snapshot, chain []AppliedChange) (Expected, error) {
	exp := Expected{}
	for k, fs := range inventory {
		e := &ItemExpect{Present: true, By: Inventory, Fields: map[string]FieldExpect{}}
		for p, d := range fs {
			e.Fields[p] = FieldExpect{d, Inventory}
		}
		exp[k] = e
	}
	var last int64
	for i, c := range chain {
		if c.ID == "" || (i > 0 && c.Seq <= last) {
			return nil, ErrUnorderedChain
		}
		last = c.Seq
		for _, it := range c.Items {
			k := ItemKey{it.Type, it.ID}
			e := exp[k]
			if e == nil {
				e = &ItemExpect{Fields: map[string]FieldExpect{}}
				exp[k] = e
			}
			switch it.Op {
			case describe.OpDelete:
				e.Present, e.By, e.Fields = false, c.ID, map[string]FieldExpect{}
				continue
			case describe.OpCreate, describe.OpReplace:
				e.Fields = map[string]FieldExpect{}
				e.By = c.ID
			case describe.OpUpdate:
				if !e.Present {
					e.By = c.ID // an update of an item expected absent brings it back: this change set its presence
				}
			default:
				return nil, fmt.Errorf("readback: change %s item %s has op %q", c.ID, k, it.Op)
			}
			e.Present = true
			for p, d := range it.ValueDigests {
				e.Fields[p] = FieldExpect{d, c.ID}
			}
		}
	}
	return exp, nil
}

// Difference is one thing the readback found that the expectation does not say: an item (Pointer "") present when
// expected absent or absent when expected present, or one declared field whose digest or presence differs. By is who
// set the expectation. Expected and Observed are never values: of a field a folded change set, the digests (Present, or
// "" for absent); of a field only the inventory explains, Present, Differs or "", and nothing made from its digests.
type Difference struct {
	Item     ItemKey
	Pointer  string
	Expected string
	Observed string
	By       string
}

// Address is the difference's name in an exception: type/id, and #pointer for a field.
func (d Difference) Address() string {
	if d.Pointer == "" {
		return d.Item.String()
	}
	return d.Item.String() + "#" + d.Pointer
}

// Findings are a readback's differences, classified: Mismatch are in expectations this change set (its own items, a
// digest-mismatch), Untraced in expectations no applied change explains (the inventory's, or an item nothing accounts
// for: an untraced-apply). A difference in an expectation another folded change set is in neither list: that change's
// own readback reports it, and one made after that readback is the next drift run's (Drift).
type Findings struct {
	Mismatch []Difference
	Untraced []Difference
}

// Clean says nothing differs.
func (f Findings) Clean() bool { return len(f.Mismatch) == 0 && len(f.Untraced) == 0 }

// Scope is what a readback covers. Whole: the readback lists every item of the target, so an item it finds that no
// expectation names is untraced (an inventory from a readback, inventory: hold). Not whole: the inventory knows only the
// described items (inventory: dryRun), so such an item is not compared.
type Scope struct{ Whole bool }

// Compare classifies every difference between the expectation and the readback, for the change self. A drift run,
// which owns no change, uses Drift. The lists are sorted by address.
func Compare(self string, exp Expected, got Snapshot, sc Scope) Findings {
	var f Findings
	for _, d := range differences(exp, got, sc) {
		switch d.By {
		case Inventory:
			f.Untraced = append(f.Untraced, d)
		case self:
			f.Mismatch = append(f.Mismatch, d)
		}
		// Otherwise another folded change set the expectation: its own readback, or the next drift run, reports it.
	}
	return f
}

// Drift splits the differences a drift run found into those it records and those it leaves to the next run. A drift
// run records every difference, whoever set the expectation (Difference.By): its readback becomes the next baseline,
// so one left out would be lost. before are the changes applied since the baseline and before the readback, during those
// recorded after it began: their apply may or may not be in got, all of it or a part. So got is compared with what is
// expected before them and after each of them in turn, and a difference is left to the next run, which folds them again,
// only when got is what one of those says. A value none of them explains is recorded now: a change that is applied over
// it would remove the only trace. A replace may delete the item and create it again, so an item that one of during
// replaces may also be gone; if it still is in the next run, that run records it. The lists are sorted by address.
func Drift(base, got Snapshot, before, during []AppliedChange) (drift, later []Difference, err error) {
	chain := append(append([]AppliedChange(nil), before...), during...)
	var last []Difference // against all of the chain
	var in differing      // what differs whatever part of during is applied
	for n := len(chain); n >= len(before) && (n == len(chain) || len(in) > 0); n-- {
		exp, err := Fold(base, chain[:n])
		if err != nil {
			return nil, nil, err
		}
		ds := differences(exp, got, Scope{Whole: true})
		if n == len(chain) {
			last, in = ds, differingOf(ds)
		} else {
			in = in.and(differingOf(ds))
		}
	}
	for _, c := range during {
		for _, it := range c.Items {
			k := ItemKey{it.Type, it.ID}
			if _, found := got[k]; !found && it.Op == describe.OpReplace {
				delete(in, place{k, ""})
			}
		}
	}
	for _, d := range in {
		drift = append(drift, d)
	}
	sort.Slice(drift, func(i, j int) bool { return drift[i].Address() < drift[j].Address() })
	for _, d := range last {
		if _, ok := in[place{d.Item, d.Pointer}]; !ok {
			later = append(later, d)
		}
	}
	return drift, later, nil
}

// place is where a difference is: an item, or a field of it.
type place struct {
	item    ItemKey
	pointer string
}

// differing are differences by place. An item that should not be there, or is not, differs in every field.
type differing map[place]Difference

func differingOf(ds []Difference) differing {
	m := differing{}
	for _, d := range ds {
		m[place{d.Item, d.Pointer}] = d
	}
	return m
}

func (m differing) covers(p place) bool {
	_, field := m[p]
	_, item := m[place{p.item, ""}]
	return field || item
}

// and is what differs in both, as m says it where both do.
func (m differing) and(o differing) differing {
	out := differing{}
	for p, d := range o {
		if m.covers(p) {
			out[p] = d
		}
	}
	for p, d := range m {
		if o.covers(p) {
			out[p] = d
		}
	}
	return out
}

// Checked is one value a readback compared for a change: a field of an item, whether only its presence was compared
// (a sensitive field), and whether it is what the change was cleared to make it.
type Checked struct {
	Item     ItemKey
	Pointer  string
	Presence bool
	Matched  bool
}

// CheckedValues are the values the readback compared in expectations the change self set, sorted by address: what the
// gate records as checked. A value a later change set again is that change's, and is not here; an item that should be
// there and is not has every value unmatched.
func CheckedValues(self string, exp Expected, got Snapshot) []Checked {
	var out []Checked
	for k, e := range exp { // an item expected absent has no fields (Fold)
		for p, fe := range e.Fields {
			if fe.By != self {
				continue
			}
			o := observed(fe, got[k][p])
			out = append(out, Checked{Item: k, Pointer: p, Presence: fe.Digest == Present, Matched: o == fe.Digest})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Item != b.Item {
			return a.Item.String() < b.Item.String()
		}
		return a.Pointer < b.Pointer
	})
	return out
}

// observed is what the readback found of a field, o, as it is compared with its expectation: of a field expected as
// Present, only whether it is there. A readback that maps such a field to its value has hashed a secret, and that digest
// goes no further.
func observed(fe FieldExpect, o string) string {
	if fe.Digest == Present && o != "" {
		return Present
	}
	return o
}

// fieldDifference is the difference of one field, whose expectation fe the readback contradicts with o. What it holds may
// leave the runner, so a digest is in it only when a folded change set the expectation: that change's cleared
// description has the expected digest already, and the core refuses one for a field the kind marks sensitive. Nobody has
// said that of a field only the inventory explains, so its digests stop here.
func fieldDifference(k ItemKey, pointer string, fe FieldExpect, o string) Difference {
	d := Difference{Item: k, Pointer: pointer, Expected: fe.Digest, Observed: o, By: fe.By}
	if fe.By != Inventory {
		return d
	}
	if d.Expected != "" {
		d.Expected = Present
	}
	switch {
	case o == "":
	case d.Expected == "":
		d.Observed = Present
	default:
		d.Observed = Differs
	}
	return d
}

// differences are all differences between the expectation and the readback, sorted by address. Only declared fields
// are compared (both sides carry only those), and of an item a change created or replaced, only the fields that change
// declared: a field the target fills itself on create (a default, a generated id) is not value-checked unless the
// change declares it. Of an item only the inventory explains, a declared field that appeared is the inventory's.
func differences(exp Expected, got Snapshot, sc Scope) []Difference {
	var ds []Difference
	add := func(d Difference) { ds = append(ds, d) }
	for k, e := range exp {
		fs, found := got[k]
		switch {
		case e.Present && !found:
			add(Difference{Item: k, Expected: Present, By: e.By})
		case !e.Present && found:
			add(Difference{Item: k, Observed: Present, By: e.By})
		case e.Present && found:
			for p, fe := range e.Fields {
				if o := observed(fe, fs[p]); o != fe.Digest {
					add(fieldDifference(k, p, fe, o))
				}
			}
			if e.By != Inventory {
				continue // a change set the item's fields: only the ones it declared are compared
			}
			for p, o := range fs {
				if _, ok := e.Fields[p]; !ok {
					add(fieldDifference(k, p, FieldExpect{By: Inventory}, o))
				}
			}
		}
	}
	if sc.Whole {
		for k := range got {
			if _, ok := exp[k]; !ok {
				add(Difference{Item: k, Observed: Present, By: Inventory})
			}
		}
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].Address() < ds[j].Address() })
	return ds
}

// ExceptionBody is what a deploy.exception about some differences carries (internal/gate/exception.go): the
// addresses, the expected and observed digests (sha256 of the canonical JSON of each side, address to what the Difference
// holds; never a value, nor the digest of one no folded change declares) and a detail naming each item, what was expected
// and the change that set it, if one did.
type ExceptionBody struct {
	Addresses          []string
	Expected, Observed string
	Detail             string
}

// MaxExceptionAddresses is the core's bound on exception.addresses (gate.MaxExceptionAddresses).
const MaxExceptionAddresses = 4000

// maxDetail keeps the detail under the core's bound on a report's text (4 KiB).
const maxDetail = 4000

// Body is the exception body of ds (non-empty). what says which exception ("digest-mismatch", "untraced-apply",
// "drift").
func Body(what string, ds []Difference) (ExceptionBody, error) {
	if len(ds) == 0 {
		return ExceptionBody{}, errors.New("readback: an exception names at least one difference")
	}
	exp, obs := map[string]any{}, map[string]any{}
	var b ExceptionBody
	var detail strings.Builder
	fmt.Fprintf(&detail, "readback after the apply: %d difference(s) (%s):", len(ds), what)
	for _, d := range ds {
		a := d.Address()
		exp[a], obs[a] = d.Expected, d.Observed
		if len(b.Addresses) < MaxExceptionAddresses {
			b.Addresses = append(b.Addresses, a)
		}
		by := ""
		if d.By != Inventory {
			by = " (expectation set by " + d.By + ")"
		}
		line := fmt.Sprintf(" %s expected %s, found %s%s;", a, shown(d.Expected), shown(d.Observed), by)
		if d.Observed == Differs {
			line = fmt.Sprintf(" %s its value differs (no digest: no cleared change compared here declares the field);", a)
		}
		if detail.Len()+len(line) <= maxDetail {
			detail.WriteString(line)
		}
	}
	var err error
	if b.Expected, err = digestOf(exp); err != nil {
		return ExceptionBody{}, err
	}
	if b.Observed, err = digestOf(obs); err != nil {
		return ExceptionBody{}, err
	}
	b.Detail = strings.TrimSuffix(detail.String(), ";")
	return b, nil
}

func shown(d string) string {
	switch d {
	case "":
		return "absent"
	case Present:
		return "present"
	}
	return "sha256:" + d
}

func digestOf(v map[string]any) (string, error) {
	b, err := canon.Canonical(v)
	if err != nil {
		return "", err
	}
	return canon.SHA256Hex(b), nil
}
