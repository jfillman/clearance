package packet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// What a gate's readback checked of each change, value by value (evidence revision 17). The rule of this file is that a
// line never says more than was checked: a value is checked only when the newest deploy.readback of the window lists it,
// a sensitive one is never said to be more than there, and everything else is "not checked" with why.

// Readback is the newest deploy.readback of a change in the window: who reported it, when the gate read the target, and
// whether it ran. Claimed by the reporter; the core checked who sent it and that each entry is one of the change's values.
type Readback struct {
	Seq       int64    `json:"seq"`
	TS        string   `json:"ts"`
	At        string   `json:"at"` // when the gate read the target, by its own clock
	Status    string   `json:"status"`
	Reason    string   `json:"reason,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	Reporter  Reporter `json:"reported_by"`
	// BeforeOutcome: this readback is, or may be, of an earlier apply than the change's latest outcome: the outcome was
	// recorded after it, or only the times say so (BeforeByTime).
	BeforeOutcome bool `json:"before_latest_outcome,omitempty"`
	// BeforeByTime: this readback was recorded after the latest outcome, but the gate's read time is before that
	// outcome's, or cannot be read. Two clocks are compared, so it may be of an earlier apply, and no more is known.
	BeforeByTime bool `json:"before_latest_outcome_by_time,omitempty"`
}

// ValueLine is one value of a change and what is known of it: a field of an item and its line.
type ValueLine struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Pointer string `json:"pointer"`
	Line    string `json:"line"`
}

// MaxValueLines is how many value lines a change prints; the rest are counted.
const MaxValueLines = 2000

// The lines (docs/packet.md). NotChecked is followed by ": " and why.
const (
	LineValueChecked  = "value checked"
	LineValueDiffers  = "value checked: differs from what was cleared"
	LinePresent       = "present, value not checked"
	LineAbsent        = "absent, value not checked"
	LineNotChecked    = "not checked"
	LineNotKnown      = "other values: not known, the description is not available"
	whyNotDeclared    = "the change's description holds no value for this field"
	whyNoReadback     = "no readback is on record"
	whyNotListed      = "not in the readback's list"
	whyNotListedInCut = "not in the readback's list, which was cut"
)

func notChecked(why string) string { return LineNotChecked + ": " + why }

// checkedValue is an entry of a readback's list.
type checkedValue struct {
	presence, matched bool
}

type valueKey struct{ typ, id, pointer string }

// valueState is what the records of the window say about a change's values.
type valueState struct {
	applied   bool   // an outcome said applied
	coreRoot  string // the subject digest the core recorded last
	root      string // the subject digest any record named last
	described bool   // the subject is of a kind loaded from a pack: the change has a description
	readback  *Readback
	list      map[valueKey]checkedValue
	order     []valueKey // the list, in its own order
}

// valueReader is a Source that also keeps the change rows. A dump does not.
type valueReader interface {
	Change(ctx context.Context, id string) (store.Change, error)
}

// noteValues takes a record about the change id into what is known of its values.
func (b *builder) noteValues(id string, r Record) {
	if b.values == nil {
		b.values = map[string]*valueState{}
	}
	v := b.values[id]
	if v == nil {
		v = &valueState{}
		b.values[id] = v
	}
	tool := str(r, "tool")
	if s := subjectOf(r); s != nil && s.SHA256 != "" {
		v.root = s.SHA256
		if (tool == "deploy.request" || tool == "deploy.clear") && str(obj(r, "provider"), "name") == evidence.CoreProviderName {
			v.coreRoot = s.SHA256
		}
		v.described = v.described || evidence.PackKindName.MatchString(s.Kind)
	}
	switch tool {
	case "deploy.outcome":
		if a := boolp(obj(r, "outcome")["applied"]); a != nil && *a {
			v.applied = true
		}
	case gate.KindReadback:
		rb := obj(r, "readback")
		v.readback = &Readback{Seq: seqOf(r), TS: b.ts(r), At: str(rb, "at"), Status: str(rb, "status"), Reason: str(rb, "reason"),
			Truncated: rb["truncated"] == true, Reporter: reporterOf(r)}
		v.list, v.order = map[valueKey]checkedValue{}, nil
		if v.readback.Status != gate.ReadbackRan {
			return
		}
		l, _ := rb["values"].([]any)
		for _, x := range l {
			m, _ := x.(map[string]any)
			k := valueKey{str(m, "type"), str(m, "id"), str(m, "pointer")}
			if _, dup := v.list[k]; !dup {
				v.order = append(v.order, k)
			}
			v.list[k] = checkedValue{presence: str(m, "check") != gate.CheckValue, matched: m["matched"] == true}
		}
	}
}

// valueLines gives each change that has a description and was applied its lines.
func (b *builder) valueLines(ctx context.Context, pk *Packet) error {
	for i := range pk.Changes {
		c := &pk.Changes[i]
		v := b.values[c.ID]
		if v == nil || v.readback == nil && !(v.applied && v.described) {
			continue
		}
		if v.readback != nil {
			if o, rb := c.Outcome, v.readback; o != nil {
				rb.BeforeByTime = o.Seq < rb.Seq && !readSince(rb.At, o.TS)
				rb.BeforeOutcome = o.Seq > rb.Seq || rb.BeforeByTime
			}
			c.Readback = v.readback
		}
		d, err := b.description(ctx, c.ID, v)
		if err != nil {
			return err
		}
		lines := v.lines(d)
		if d == nil {
			c.ValuesNote = LineNotKnown
		}
		if len(lines) > MaxValueLines {
			for _, l := range lines[MaxValueLines:] {
				c.ValuesOmitted++
				if !isChecked(l.Line) {
					c.ValuesOmittedNotChecked++
				}
			}
			lines = slices.Clip(lines[:MaxValueLines])
		}
		c.Values = lines
	}
	return nil
}

// readSince reports whether at, when a gate read the target, is not before recorded, the time of an outcome's record. at
// has whole seconds, so both are compared in them. A record can wait in a gate's outbox while the change is applied
// again, and then has the higher seq: only at tells. `clearance gate report` reads the target after the core recorded the
// outcome, so with a clock that is right its ordinary readback never looks old. A gate of someone's own on the SDK can read
// while its outcome still waits, and then it does. A clock that is ahead can hide an old one. A time that cannot be read is
// not since.
func readSince(at, recorded string) bool {
	a, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return false
	}
	r, err := time.Parse(time.RFC3339, recorded)
	return err == nil && !a.Truncate(time.Second).Before(r.Truncate(time.Second))
}

// description is the change's own, from its row, when it is the one the chain's record names: its root is the subject
// digest there, and a merkle/1 root is recomputed from the items and facts. nil when there is no such row to read (a
// dump, a mirrored stream, a row that is gone) or it is not that description. A store that fails to answer is an error: the
// packet must not say that a description is not available because a read failed.
func (b *builder) description(ctx context.Context, id string, v *valueState) (*describe.Description, error) {
	r, ok := b.r.(valueReader)
	want := v.coreRoot
	if want == "" {
		want = v.root // the core's own records are before the window
	}
	if !ok || b.stream != nil || !isChangeID(id) || want == "" {
		return nil, nil
	}
	row, err := r.Change(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading change %s: %w", id, err)
	}
	var rec struct {
		Description any `json:"description"`
	}
	dec := json.NewDecoder(bytes.NewReader(row.Record))
	dec.UseNumber() // a root is over the numbers as they were sent
	if dec.Decode(&rec) != nil || rec.Description == nil {
		return nil, nil
	}
	d, err := describe.Parse(rec.Description)
	if err != nil || d.Subject.Root != want {
		return nil, nil
	}
	if d.Subject.RootFn == describe.RootMerkle1 {
		if root, err := describe.Merkle1(d.Items, d.Subject.Facts); err != nil || root != want {
			return nil, nil
		}
	}
	return d, nil
}

// lines are a change's: every value its description declares, every field its items name, and every value the readback
// lists. Those that differ come first, so that a cut never hides one.
func (v *valueState) lines(d *describe.Description) []ValueLine {
	var out []ValueLine
	seen := map[valueKey]bool{}
	add := func(k valueKey, line string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, ValueLine{k.typ, k.id, k.pointer, line})
		}
	}
	if d != nil {
		for _, it := range d.Items {
			for _, p := range sortedKeys(it.ValueDigests) {
				k := valueKey{it.Type, it.ID, p}
				add(k, v.line(k, it.ValueDigests[p] == describe.ValuePresent))
			}
			for _, p := range it.Fields {
				k := valueKey{it.Type, it.ID, p}
				if _, listed := v.list[k]; !listed {
					add(k, notChecked(whyNotDeclared))
				}
			}
		}
	}
	for _, k := range v.order {
		add(k, v.line(k, false))
	}
	sort.SliceStable(out, func(i, j int) bool { return isDifference(out[i].Line) && !isDifference(out[j].Line) })
	return out
}

// line is one declared value's; sensitive says the description holds it as present, whatever the readback claims.
func (v *valueState) line(k valueKey, sensitive bool) string {
	if v.readback == nil {
		return notChecked(whyNoReadback)
	}
	if v.readback.Status != gate.ReadbackRan {
		return notChecked("the readback failed (" + orDash(v.readback.Reason) + ")")
	}
	c, listed := v.list[k]
	switch {
	case !listed && v.readback.Truncated:
		return notChecked(whyNotListedInCut)
	case !listed:
		return notChecked(whyNotListed)
	case (c.presence || sensitive) && c.matched:
		return LinePresent
	case c.presence || sensitive:
		return LineAbsent
	case c.matched:
		return LineValueChecked
	}
	return LineValueDiffers
}

func isDifference(line string) bool { return line == LineValueDiffers || line == LineAbsent }
func isChecked(line string) bool    { return line == LineValueChecked || line == LineValueDiffers }

// ReadbackLine is how the packet says who reported a change's readback, and what became of it; nil is a change with
// none on record.
func ReadbackLine(rb *Readback) string {
	if rb == nil {
		return whyNoReadback
	}
	s := "readback reported by " + rb.Reporter.Name
	if rb.Reporter.Version != "" {
		s += " " + rb.Reporter.Version
	}
	s += fmt.Sprintf(" (seq %d), of the target at %s: ", rb.Seq, rb.At)
	switch {
	case rb.Status != gate.ReadbackRan:
		s += "failed (" + orDash(rb.Reason) + ")"
	case rb.Truncated:
		s += "ran, its list was cut"
	default:
		s += "ran"
	}
	switch {
	case rb.BeforeByTime:
		s += "; its read time does not show that it followed the latest outcome, so it may be of an earlier apply"
	case rb.BeforeOutcome:
		s += "; the change has a later outcome, which no readback on record checked"
	}
	return s
}

// OmittedLine is the count of a change's values that are not printed.
func OmittedLine(c Change) string {
	return fmt.Sprintf("%d more values are not printed; %d of them had no value checked", c.ValuesOmitted, c.ValuesOmittedNotChecked)
}

// hasValues says the change prints anything about its values.
func (c Change) hasValues() bool { return c.Readback != nil || len(c.Values) > 0 || c.ValuesNote != "" }
