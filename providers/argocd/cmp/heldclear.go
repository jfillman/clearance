package main

import (
	"fmt"
	"io"
	"time"

	"github.com/jfillman/clearance/client"
)

// A running sync follows its hooks by the render: if Argo CD renders again after the clear and before the wait Job has ended, and the
// Job is not in that render, the sync neither waits for the Job nor takes its own finalizer off it. The finished Job then stays, and
// deleting the Application or the namespace hangs on it (clearance#801). So a cleared render carries the Job for a while after a hold,
// and with it the Job that is no hook and its ConfigMap (syncjob.go): the running sync waits for that Job in the same way.

// heldJobFor is how long after a clear a cleared render still carries the wait Job of the hold that ended. The Job waits up to
// two minutes for the agent's grant; the rest is for a pod that starts late, a core that restarts and Argo CD seeing the end.
const heldJobFor = 10 * time.Minute

// heldClear is remembered of a cleared change that was held first: the commit it was held under and when it was cleared.
type heldClear struct {
	Head      string    `json:"head"`
	DecidedAt time.Time `json:"decidedAt"`
}

// heldClearOf is the heldClear of the core's answer, or nil: the change is not cleared, is a pull request's (the plugin made no
// Job for that one), was cleared as it was registered (both times are then the same), or a time cannot be read. Who cleared it says
// nothing: a held change is also cleared by policy, when it is registered again (internal/gate TestDecidedAtTellsAHeldChange).
func heldClearOf(ch *client.Change) *heldClear {
	if ch.State != "cleared" || ch.PR != 0 || ch.DecidedAt == nil {
		return nil
	}
	created, err := time.Parse(time.RFC3339Nano, ch.CreatedAt)
	if err != nil {
		return nil
	}
	decided, err := time.Parse(time.RFC3339Nano, *ch.DecidedAt)
	if err != nil || !decided.After(created) {
		return nil
	}
	return &heldClear{Head: ch.Head, DecidedAt: decided}
}

// writeHeldJob adds the wait Jobs to a cleared stream shortly after its hold ended, so that a sync that is still running keeps the
// hook among its hooks, waits for it and deletes it. They are written to Argo CD only, never stored. Argo CD knows a Job by its
// name, which is the held render's. No wait image: no Job, as the held render could not have had one either.
func writeHeldJob(out io.Writer, h *heldClear, cfg Config, id, root string, now time.Time) error {
	if h == nil || h.Head != cfg.Revision || cfg.WaitImage == "" || now.Sub(h.DecidedAt).Abs() > heldJobFor {
		return nil
	}
	jobs, err := waitObjectsFor(cfg, id, root)
	if err != nil {
		return fmt.Errorf("the wait Jobs of the cleared change %s: %w", id, err)
	}
	return WriteStream(out, jobs)
}
