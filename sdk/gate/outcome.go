package gate

import (
	"context"
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
)

// OutcomeReport is what an apply of a change did, for its deploy.outcome record (docs/provider-protocol.md, Report
// the outcome).
type OutcomeReport struct {
	// ChangeID is the change the apply was for (ch-...); required.
	ChangeID string
	// Description is the change as it was cleared: the record's subject, destination and app come from it; required.
	Description *Description
	// Applied says the apply ran to completion.
	Applied bool
	// Digest is the digest of what was applied, bare hex; empty means the description's root. The core compares it
	// with the cleared change's (the change's outcome then says matched); a gate that sees a difference also reports
	// DigestMismatch.
	Digest string
	// Result is the record's result; default "applied", or "failed" when Applied is false.
	Result string
	// Extra are further members of the record's outcome object (claimed, like every member), such as mode.
	// applied and digests are the report's own and cannot be set here.
	Extra map[string]any
}

// Outcome puts a deploy.outcome report in the outbox and sends the outbox. nil means the report is on disk and
// either recorded or waiting for the core; an error means it is not on disk, or the core refused it.
func (r *Runner) Outcome(ctx context.Context, rep OutcomeReport) error {
	d := rep.Description
	if rep.ChangeID == "" || d == nil {
		return errors.New("gate: an outcome names its change and the description that was cleared")
	}
	dest, err := descriptionDestination(d)
	if err != nil {
		return err
	}
	root := strings.TrimPrefix(d.Subject.Root, "sha256:")
	digest := strings.TrimPrefix(rep.Digest, "sha256:")
	if digest == "" {
		digest = root
	}
	result := rep.Result
	if result == "" {
		result = "applied"
		if !rep.Applied {
			result = "failed"
		}
	}
	out := maps.Clone(rep.Extra)
	if out == nil {
		out = map[string]any{}
	}
	out["applied"] = rep.Applied
	out["digests"] = map[string]any{"sha256": digest}
	ev := client.ProviderEvent{Target: client.String(d.Subject.Kind + ":" + root), App: client.String(d.Target.App),
		Result: client.String(result), Destination: dest, Change: map[string]any{"id": rep.ChangeID},
		Subject: map[string]any{"kind": d.Subject.Kind, "digests": map[string]any{"sha256": root, "gitCommit": d.Source.Commit}},
		Outcome: out}
	return r.queue(ctx, client.RecordRequest{Kind: "deploy.outcome", Record: ev})
}

// Clearance reads a change's state and its live token from the core (GET /v1/clearances/{id}), as Wait answers
// for a decided change. It retries through a core outage until ctx ends (ErrNoDecision).
func (r *Runner) Clearance(ctx context.Context, changeID string) (*ClearanceAnswer, error) {
	a, _, err := r.wait(ctx, changeID, "", nil)
	if err != nil {
		return nil, err
	}
	return &a.ClearanceAnswer, nil
}

// AppliedChanges are a target's changes recorded applied in a window (SDK-11, experimental).
type AppliedChanges = client.AppliedChanges

// AppliedChanges lists the changes on the target scope/env recorded applied with the outcome's time in
// [since, until), in outcome order, of the kind when one is given: what a readback folds (GET
// /v1/clearances?applied=true). The core answers a principal its provider's protection entries name for the scope.
func (r *Runner) AppliedChanges(ctx context.Context, scope, env, kind string, since, until time.Time) (*AppliedChanges, error) {
	if scope == "" || env == "" {
		return nil, errors.New("gate: applied changes are read for a scope and environment")
	}
	return r.core.AppliedChanges(ctx, scope, env, kind, since, until)
}
