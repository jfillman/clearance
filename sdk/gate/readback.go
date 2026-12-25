package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/describe"
)

// Why a readback failed (ReadbackReport.Failed): a closed list. An error's own text is never sent: it can hold what
// the readback's command printed.
const (
	ReadbackInventoryMissing          = client.ReadbackInventoryMissing          // the state from before the apply is not there or not readable
	ReadbackCommandFailed             = client.ReadbackCommandFailed             // the command that reads the target failed
	ReadbackOutputUnreadable          = client.ReadbackOutputUnreadable          // what it gave could not be read or mapped
	ReadbackAppliedChangesUnavailable = client.ReadbackAppliedChangesUnavailable // the core did not list the target's applied changes
	ReadbackAppliedChangesIncomplete  = client.ReadbackAppliedChangesIncomplete  // it listed only part of them
	ReadbackTimeout                   = client.ReadbackTimeout                   // the gate's own time ran out
	ReadbackOther                     = client.ReadbackOther
)

// maxReadbackBytes bounds the list as sent: the route takes 256 KiB, the rest of the record included.
const maxReadbackBytes = 200 << 10

// CheckedValue is one value a readback compared with the target: a field (a JSON pointer in the item's ValueDigests)
// of an item of the change, and whether it is what was cleared. For a field the description holds as present, Matched
// says only that the field is there: its value was not checked, and the record says so.
type CheckedValue struct {
	Type, ID, Pointer string
	Matched           bool
}

// ReadbackReport is what a gate's readback checked after it applied a change, for its deploy.readback record
// (docs/provider-protocol.md, Report the outcome).
type ReadbackReport struct {
	// ChangeID is the change that was applied (ch-...); required.
	ChangeID string
	// Description is the change as it was cleared: the record's app and destination, and how each value was checked,
	// come from it; required.
	Description *Description
	// At is when the gate read the target; the zero time is now.
	At time.Time
	// Values are the values the readback compared, and only those: a value that is not listed reads as not checked. A
	// value the change set and a later change set again belongs to that change's readback, not here.
	Values []CheckedValue
	// Failed says the readback was due and compared nothing, and why: one of the Readback reasons. "" is a readback that
	// ran. A failed one has no Values.
	Failed string
}

// Readback puts a deploy.readback report in the outbox and sends the outbox. Send it after the change's Outcome: the
// core takes it only for a change with an outcome that says it was applied, and only from the provider that registered
// the change. The change is of a kind loaded from a pack: the built-in kinds declare no values. It carries names and results, never a value or a digest. A list over 2,000 values or 200 KiB is cut, the
// values that differ kept first, and the record says it was. nil means the report is on disk and either recorded or
// waiting for the core; an error means it is not on disk, or the core refused it (one older than the record's kind
// does). The record changes no state: report a difference with DigestMismatch as well.
func (r *Runner) Readback(ctx context.Context, rep ReadbackReport) error {
	d := rep.Description
	if rep.ChangeID == "" || d == nil {
		return errors.New("gate: a readback names its change and the description that was cleared")
	}
	if k := d.Subject.Kind; k == KindManifestTree || k == KindTerraformPlan {
		return fmt.Errorf("gate: a %s change has no declared values: a readback is recorded for a kind loaded from a pack", k)
	}
	dest, err := descriptionDestination(d)
	if err != nil {
		return err
	}
	at := rep.At
	if at.IsZero() {
		at = r.now()
	}
	rb := &client.Readback{Status: client.ReadbackRan, At: at.UTC().Format("2006-01-02T15:04:05Z")}
	if rep.Failed != "" {
		if !slices.Contains(client.ReadbackReasons, rep.Failed) {
			return fmt.Errorf("gate: a readback fails for one of %v", client.ReadbackReasons)
		}
		if len(rep.Values) > 0 {
			return errors.New("gate: a failed readback checked no value")
		}
		rb.Status, rb.Reason = client.ReadbackFailed, rep.Failed
	} else if rb.Values, rb.Truncated, err = checkedValues(d, rep.Values); err != nil {
		return err
	}
	return r.queue(ctx, client.RecordRequest{Kind: "deploy.readback", Record: client.ProviderEvent{
		App: client.String(d.Target.App), Destination: dest, Change: map[string]any{"id": rep.ChangeID}, Readback: rb}})
}

// checkedValues is the record's list: each value as the description says it is checked, the ones that differ first,
// cut to what the core takes (cut says so).
func checkedValues(d *Description, vs []CheckedValue) (out []client.ReadbackValue, cut bool, err error) {
	type item struct{ typ, id string }
	digests := make(map[item]map[string]string, len(d.Items))
	for _, it := range d.Items {
		digests[item{it.Type, it.ID}] = it.ValueDigests
	}
	seen := make(map[CheckedValue]bool, len(vs))
	size := len(`[]`)
	for _, matched := range []bool{false, true} {
		for _, v := range vs {
			if v.Matched != matched {
				continue
			}
			dg, declared := digests[item{v.Type, v.ID}][v.Pointer]
			if !declared {
				return nil, false, fmt.Errorf("gate: %s/%s#%s is not a value the change's description declares", v.Type, v.ID, v.Pointer)
			}
			key := CheckedValue{Type: v.Type, ID: v.ID, Pointer: v.Pointer}
			if seen[key] {
				return nil, false, fmt.Errorf("gate: %s/%s#%s is listed twice", v.Type, v.ID, v.Pointer)
			}
			seen[key] = true
			if cut {
				continue // still checked against the description: a wrong list is the gate's error however long it is
			}
			check := client.ReadbackCheckValue
			if dg == describe.ValuePresent {
				check = client.ReadbackCheckPresence
			}
			e := client.ReadbackValue{Type: v.Type, ID: v.ID, Pointer: v.Pointer, Check: check, Matched: &matched}
			raw, err := json.Marshal(e)
			if err != nil {
				return nil, false, err
			}
			if len(out) == client.MaxReadbackValues || size+len(raw)+1 > maxReadbackBytes {
				cut = true
				continue
			}
			size += len(raw) + 1
			out = append(out, e)
		}
	}
	return out, cut, nil
}
