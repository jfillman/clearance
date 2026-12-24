package gate

import (
	"context"
	"fmt"
	"time"
)

// MaxApplied bounds one answer of the applied-changes read (GET /v1/clearances?applied=true, D-12).
const MaxApplied = 1000

// AppliedChanges is the applied-changes read's answer: the changes on the target whose outcome says applied in the
// window, in the order of their outcome records, and whether that is all of them. Complete false means the window
// holds more than MaxApplied: a readback then refuses to compare rather than fold a partial list (SDK-11).
type AppliedChanges struct {
	Items    []*Change `json:"items" contract:"required"`
	Complete bool      `json:"complete"`
}

// AppliedChanges are the changes to scope (a description's target.scope, a change's cluster) and env whose outcome
// says applied, with the outcome's time at or after since and before until, in outcome seq order (SDK-11's readback
// fold, D-12), of the kind when one is given. A change cleared but not applied, or failed, is not among them.
func (s *Service) AppliedChanges(ctx context.Context, scope, env, kind string, since, until time.Time) (*AppliedChanges, error) {
	if err := s.gateOn(); err != nil {
		return nil, err
	}
	// The kind is filtered here, after the store's window: the store's read is bounded by MaxApplied+1 over all kinds,
	// so a window cut there is reported incomplete even when the kind's own changes would have fit (fail closed).
	// Not loadAll: it orders by creation, and the fold's order is the outcomes' (the store's).
	raw, err := s.Store.ChangesApplied(ctx, scope, env, since, until, MaxApplied+1)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	rows := make([]*Change, 0, len(raw))
	for _, row := range raw {
		c, err := FromRecord(row.Record)
		if err != nil {
			return nil, fmt.Errorf("gate: %w", err)
		}
		rows = append(rows, c)
	}
	out := &AppliedChanges{Items: []*Change{}, Complete: len(rows) <= MaxApplied}
	for i, c := range rows {
		if i == MaxApplied {
			break
		}
		if kind != "" && (c.Kind == nil || c.Kind.Name != kind) {
			continue
		}
		out.Items = append(out.Items, c.View())
	}
	return out, nil
}
