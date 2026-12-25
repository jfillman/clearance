package server

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/jfillman/clearance/internal/gate"
)

// Readback is a deploy.readback's object (evidence revision 17): whether the gate's readback ran, when it read the
// target, and the values it checked. It has no member for a value, a digest or text of the sender's own.
type Readback struct {
	Status string `json:"status" contract:"required" enum:"ran,failed"`
	// At is when the gate read the target: UTC, whole seconds, such as 2026-01-02T15:04:05Z.
	At string `json:"at" contract:"required"`
	// Values are the values the readback compared, and only those: a value that is not listed was not checked. A
	// failed readback has none.
	Values []ReadbackValue `json:"values,omitempty"`
	// Reason is why a readback failed, on a failed one only.
	Reason string `json:"reason,omitempty" enum:"inventory-missing,command-failed,output-unreadable,applied-changes-unavailable,applied-changes-incomplete,timeout,other"`
	// Truncated says the list was cut.
	Truncated bool `json:"truncated,omitempty"`
}

// ReadbackValue is one value a readback checked: a field (a JSON pointer) of an item of the change. Check is value
// when the gate compared it with what was cleared, and presence when it only looked whether the field is there, which
// is all it does for a field the kind marks sensitive.
type ReadbackValue struct {
	Type    string `json:"type" contract:"required"`
	ID      string `json:"id" contract:"required"`
	Pointer string `json:"pointer" contract:"required"`
	Check   string `json:"check" contract:"required" enum:"value,presence"`
	Matched *bool  `json:"matched" contract:"required"`
}

// readbackTime is the one form of readback.at.
const readbackTime = "2006-01-02T15:04:05Z"

// field checks the object's shape and is what the record holds: built from the checked members, never from what was sent.
func (rb *Readback) field() (map[string]any, error) {
	if at, err := time.Parse(readbackTime, rb.At); err != nil || at.Format(readbackTime) != rb.At {
		return nil, errors.New("readback.at is a UTC time in whole seconds, such as 2026-01-02T15:04:05Z")
	}
	out := map[string]any{"status": rb.Status, "at": rb.At}
	switch rb.Status {
	case gate.ReadbackFailed:
		if rb.Values != nil || rb.Truncated {
			return nil, errors.New("a failed readback checked nothing: it carries no values and no truncated")
		}
		if !slices.Contains(gate.ReadbackReasons, rb.Reason) {
			return nil, fmt.Errorf("a failed readback's reason is one of %v", gate.ReadbackReasons)
		}
		out["reason"] = rb.Reason
		return out, nil
	case gate.ReadbackRan:
	default:
		return nil, fmt.Errorf("readback.status is one of %v", gate.ReadbackStatuses)
	}
	if rb.Reason != "" {
		return nil, errors.New("a readback that ran carries no reason")
	}
	if len(rb.Values) > gate.MaxReadbackValues {
		return nil, fmt.Errorf("readback.values has at most %d entries: cut the list and set truncated", gate.MaxReadbackValues)
	}
	type key struct{ typ, id, pointer string }
	seen := make(map[key]bool, len(rb.Values))
	values := make([]any, 0, len(rb.Values))
	for i, v := range rb.Values {
		if !slices.Contains(gate.ReadbackChecks, v.Check) || v.Matched == nil || v.Type == "" || v.ID == "" {
			return nil, fmt.Errorf("readback.values[%d] is {type, id, pointer, check, matched}: check is one of %v", i, gate.ReadbackChecks)
		}
		k := key{v.Type, v.ID, v.Pointer}
		if seen[k] {
			return nil, fmt.Errorf("readback.values[%d] is listed twice", i)
		}
		seen[k] = true
		values = append(values, map[string]any{"type": v.Type, "id": v.ID, "pointer": v.Pointer, "check": v.Check, "matched": *v.Matched})
	}
	out["values"] = values
	if rb.Truncated {
		out["truncated"] = true
	}
	return out, nil
}

// checkReadback holds a deploy.readback record to the members it may carry, so no other field can hold text of the
// sender's choosing: the app, the change's id, the destination, the provider's own event id and the readback. It
// returns the entries for the gate to hold to the change (event has checked the readback's own shape).
func (e *ProviderEvent) checkReadback(provider string) ([]gate.ReadbackValue, error) {
	rest := *e
	rest.App, rest.Change, rest.Destination, rest.Source, rest.Readback = nil, nil, nil, nil, nil
	if !rest.empty() {
		return nil, fmt.Errorf("a %s record carries only app, change, destination, source and readback", gate.KindReadback)
	}
	if id, ok := e.Change["id"].(string); !ok || id == "" || len(e.Change) != 1 {
		return nil, fmt.Errorf("a %s record's change is {id}", gate.KindReadback)
	}
	for k, v := range e.Destination {
		if _, ok := v.(string); !ok || (k != "cluster" && k != "environment") {
			return nil, fmt.Errorf("a %s record's destination is {cluster, environment}", gate.KindReadback)
		}
	}
	if e.Source != nil {
		id, _ := e.Source["event_id"].(string)
		if !maps.Equal(e.Source, map[string]any{"name": provider, "event_id": id}) || !grcID.MatchString(id) {
			return nil, fmt.Errorf("a %s record's source is {name, event_id}: the provider's name and an identifier", gate.KindReadback)
		}
	}
	values := make([]gate.ReadbackValue, 0, len(e.Readback.Values))
	for _, v := range e.Readback.Values {
		values = append(values, gate.ReadbackValue{Type: v.Type, ID: v.ID, Pointer: v.Pointer, Check: v.Check, Matched: *v.Matched})
	}
	return values, nil
}

// empty reports whether no field is set.
func (e *ProviderEvent) empty() bool { return reflect.ValueOf(*e).IsZero() }
