package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jfillman/clearance/client"
)

// The gate's reports: deploy.exception (a change that landed outside a clearance, as the gate saw it) and
// deploy.degraded (what the gate did while the core was unreachable), the record types docs/gate.md defines. Every
// report goes through the outbox: it is on disk before anything is sent, and sent in order.

// Destination is where a report's change landed: a cluster and environment, or for a Terraform plan, which has no
// cluster, the workspace. Never both.
type Destination struct {
	Cluster     string
	Environment string
	Workspace   *Workspace
}

// Workspace is a Terraform workspace: backend type, state key, workspace name.
type Workspace struct {
	Backend, Key, Name string
}

// ObjectRef is a Kubernetes object an exception names: its identity, and the rendered hash and grant when known.
type ObjectRef struct {
	APIVersion, Kind, Namespace, Name string
	Rendered                          string
	Grant                             string
}

// Report is what every exception carries: who made the change (Principal), what it touched (Target, free text such
// as an object's path), what happened (Result), the app when known, where it landed, and optionally the change it
// concerns (ChangeID, ch-...), a Detail and when it was detected.
type Report struct {
	Principal   string
	Target      string
	Result      string
	App         string
	Destination Destination
	ChangeID    string
	Detail      string
	DetectedAt  time.Time
	// Addresses name what the exception is about where it has no Kubernetes objects: Terraform addresses, or a
	// readback's items (type/id, type/id#pointer). Sent as exception.addresses on DigestMismatch and UntracedApply
	// (Drift takes its own); at most MaxAddresses.
	Addresses []string
}

// MaxAddresses is the core's bound on an exception's addresses.
const MaxAddresses = 4000

// OutOfBand reports live objects with no grant, or a hash no grant lists.
func (r *Runner) OutOfBand(ctx context.Context, rep Report, objects []ObjectRef) error {
	if len(objects) == 0 {
		return errors.New("gate: an out-of-band exception lists the objects it found")
	}
	return r.exception(ctx, rep, map[string]any{"kind": "out-of-band", "objects": objectRefs(objects)})
}

// Drift reports what drifted: Terraform addresses or Kubernetes objects (at least one of them).
func (r *Runner) Drift(ctx context.Context, rep Report, addresses []string, objects []ObjectRef) error {
	if len(addresses) == 0 && len(objects) == 0 {
		return errors.New("gate: a drift exception lists what drifted")
	}
	x := map[string]any{"kind": "drift"}
	if len(addresses) > 0 {
		x["addresses"] = addresses
	}
	if len(objects) > 0 {
		x["objects"] = objectRefs(objects)
	}
	return r.exception(ctx, rep, x)
}

// UntracedApply reports a write no deploy.outcome explains, naming the principal behind it.
func (r *Runner) UntracedApply(ctx context.Context, rep Report, actor string) error {
	if actor == "" {
		return errors.New("gate: an untraced-apply exception names the actor")
	}
	x := map[string]any{"kind": "untraced-apply", "actor": actor}
	if err := addresses(x, rep.Addresses); err != nil {
		return err
	}
	return r.exception(ctx, rep, x)
}

// DigestMismatch reports that what was applied is not what was cleared: rep.ChangeID names the change, expected and
// observed are the two digests. The core moves the change to exception and revokes its token.
func (r *Runner) DigestMismatch(ctx context.Context, rep Report, expected, observed string) error {
	if rep.ChangeID == "" || expected == "" || observed == "" {
		return errors.New("gate: a digest-mismatch exception names the change and the expected and observed digests")
	}
	x := map[string]any{"kind": "digest-mismatch", "expected": expected, "observed": observed}
	if err := addresses(x, rep.Addresses); err != nil {
		return err
	}
	return r.exception(ctx, rep, x)
}

func addresses(x map[string]any, as []string) error {
	if len(as) == 0 {
		return nil
	}
	if len(as) > MaxAddresses {
		return fmt.Errorf("gate: an exception names at most %d addresses", MaxAddresses)
	}
	x["addresses"] = append([]string(nil), as...)
	return nil
}

func objectRefs(os []ObjectRef) []any {
	out := make([]any, 0, len(os))
	for _, o := range os {
		m := map[string]any{"apiVersion": o.APIVersion, "kind": o.Kind, "name": o.Name}
		for k, v := range map[string]string{"namespace": o.Namespace, "rendered": o.Rendered, "grant": o.Grant} {
			if v != "" {
				m[k] = v
			}
		}
		out = append(out, m)
	}
	return out
}

func (d Destination) wire() (map[string]any, error) {
	if d.Workspace != nil {
		if d.Cluster != "" || d.Environment != "" {
			return nil, errors.New("gate: a destination is a cluster and environment, or a workspace, not both")
		}
		return map[string]any{"workspace": map[string]any{"backend": d.Workspace.Backend, "key": d.Workspace.Key,
			"name": d.Workspace.Name}}, nil
	}
	if d.Cluster == "" || d.Environment == "" {
		return nil, errors.New("gate: a destination names its cluster and environment, or a workspace")
	}
	return map[string]any{"cluster": d.Cluster, "environment": d.Environment}, nil
}

// exception queues a deploy.exception and sends the outbox. nil means the report is on disk and either recorded or
// waiting for the core; an error means it is not on disk, or the core refused it (it is then in rejected/).
func (r *Runner) exception(ctx context.Context, rep Report, x map[string]any) error {
	if rep.Principal == "" || rep.Target == "" || rep.Result == "" {
		return errors.New("gate: a report names its principal, target and result")
	}
	dest, err := rep.Destination.wire()
	if err != nil {
		return err
	}
	if rep.Detail != "" {
		x["detail"] = rep.Detail
	}
	if !rep.DetectedAt.IsZero() {
		x["detected_at"] = rep.DetectedAt.UTC().Format(time.RFC3339)
	}
	ev := client.ProviderEvent{Principal: client.String(rep.Principal), Target: client.String(rep.Target),
		Result: client.String(rep.Result), Destination: dest, Exception: x}
	if rep.App != "" {
		ev.App = client.String(rep.App)
	}
	if rep.ChangeID != "" {
		ev.Change = map[string]any{"id": rep.ChangeID}
	}
	return r.queue(ctx, client.RecordRequest{Kind: "deploy.exception", Record: ev})
}

// queue puts a report in the outbox and sends the outbox.
func (r *Runner) queue(ctx context.Context, req client.RecordRequest) error {
	req.Provider = r.provider
	name, err := r.box.put(req, r.provider)
	if err != nil {
		return err
	}
	// Only this report's own outcome is the caller's: recorded (nil), refused for good, or not reached yet (nil: it
	// waits on disk). Another report's refusal is in rejected/ (and in the error of the Flush that refused it); it is
	// not this report's, and a gate's decision does not depend on it.
	out, _ := r.flush(ctx)
	if err, done := out[name]; done {
		return err
	}
	if r.box.rejected(name) { // another flush, running at the same time, reached it first and it was refused
		return fmt.Errorf("gate: the core refused report %s (moved to %s/)", name, outboxRejected)
	}
	return nil
}

// degraded puts a deploy.degraded report in the outbox (not sent here: the core was just unreachable) for a change the
// gate allowed (decision allow) or held (deny) without the core, over the window [since, now]; tier -1 is unknown.
func (r *Runner) degraded(d *Description, p Provenance, ch *Change, tier int, decision string, since time.Time) error {
	dest, err := descriptionDestination(d)
	if err != nil {
		return err
	}
	now := r.now()
	result := "held while the core was unreachable"
	if decision == "allow" {
		result = "allowed while the core was unreachable (allow-and-record)"
	}
	ev := client.ProviderEvent{Principal: client.String(p.Proposer),
		Target: client.String(d.Subject.Kind + ":" + d.Subject.Root), App: client.String(d.Target.App),
		Result: client.String(result), Decision: client.String(decision), Coverage: client.String(client.CoverageUnavailable),
		Destination: dest,
		Outage:      map[string]any{"from": since.UTC().Format(time.RFC3339), "to": now.UTC().Format(time.RFC3339)}}
	if ch != nil {
		ev.Change = map[string]any{"id": ch.ID}
	}
	if tier >= 0 {
		ev.Tier = &tier
	}
	_, err = r.box.put(client.RecordRequest{Provider: r.provider, Kind: "deploy.degraded", Record: ev}, r.provider)
	return err
}

// descriptionDestination is a description's destination: its scope and environment, or a terraform-plan's workspace.
func descriptionDestination(d *Description) (map[string]any, error) {
	if d.Target.Scope != "" {
		return Destination{Cluster: d.Target.Scope, Environment: d.Target.Environment}.wire()
	}
	if ws, ok := d.Subject.Facts["workspace"].(map[string]any); ok {
		s := func(k string) string { v, _ := ws[k].(string); return v }
		return Destination{Workspace: &Workspace{s("backend"), s("key"), s("name")}}.wire()
	}
	return nil, fmt.Errorf("gate: the %s description has no scope or workspace to report against", d.Subject.Kind)
}

// refusedReport is a report the core refused for good: its name in rejected/, its kind (deploy.outcome, ...) and why.
// Flush's error joins one for each report it saw refused. Not exported: `clearance gate` tells a refused readback from a
// refused outcome by its RefusedKind.
type refusedReport struct {
	name, kind string
	err        error
	unmoved    error // why it could not be moved to rejected/, if so
}

// RefusedKind is the kind of the record the core refused.
func (e *refusedReport) RefusedKind() string { return e.kind }

func (e *refusedReport) Error() string {
	if e.unmoved != nil {
		return fmt.Sprintf("gate: the core refused report %s (not moved to %s/: %s): %s", e.name, outboxRejected, e.unmoved, e.err)
	}
	return fmt.Sprintf("gate: the core refused report %s (moved to %s/): %s", e.name, outboxRejected, e.err)
}

func (e *refusedReport) Unwrap() []error {
	if e.unmoved != nil {
		return []error{e.unmoved, e.err}
	}
	return []error{e.err}
}

// Flush sends the outbox's reports in the order they were written. A report the core recorded (or had recorded:
// a replay is de-duplicated on its source.event_id) leaves the outbox; one it refused for good (a 4xx other than
// 429) moves to rejected/ and the error names it; an outage, a rate limit or ctx ending stops the flush and leaves
// the rest for the next one. Run flushes at its start, whenever the core answers again after an outage and, briefly,
// before it returns; a gate should also flush at start and from time to time.
func (r *Runner) Flush(ctx context.Context) error {
	_, err := r.flush(ctx)
	return err
}

// flush is Flush, with each report's own outcome by name: nil when the core recorded it, its error when it was
// refused for good or could not be read. A report the flush did not reach has no entry.
func (r *Runner) flush(ctx context.Context) (map[string]error, error) {
	r.box.sendMu.Lock()
	defer r.box.sendMu.Unlock()
	out := map[string]error{}
	names, err := r.box.pending()
	if err != nil {
		return out, fmt.Errorf("gate: outbox: %w", err)
	}
	var errs []error
	for _, name := range names {
		req, err := r.box.read(name)
		if errors.Is(err, os.ErrNotExist) {
			continue // another flush sent it after this one listed it
		}
		if err != nil {
			if errors.Is(err, errUnreadable) { // it never will be read: keep it for a person, out of the way
				if rerr := r.box.reject(name); rerr != nil {
					err = errors.Join(err, rerr)
				}
			}
			out[name] = err
			errs = append(errs, err)
			continue
		}
		_, err = r.core.Record(ctx, &req)
		var apiErr *client.APIError
		switch {
		case err == nil:
			if err := r.box.remove(name); err != nil {
				return out, errors.Join(append(errs, err)...)
			}
			out[name] = nil
		case waiting(err) || ctx.Err() != nil:
			return out, errors.Join(append(errs, fmt.Errorf("gate: outbox %s waits: %w", name, err))...)
		case errors.As(err, &apiErr):
			if rerr := r.box.reject(name); rerr != nil { // refused all the same: it stays pending, to be moved next time
				out[name] = &refusedReport{name: name, kind: req.Kind, err: err, unmoved: rerr}
				return out, errors.Join(append(errs, out[name])...)
			}
			out[name] = &refusedReport{name: name, kind: req.Kind, err: err}
			errs = append(errs, out[name])
		default: // an answer that did not decode: the core may have recorded it; the replay is de-duplicated
			return out, errors.Join(append(errs, fmt.Errorf("gate: outbox %s waits: %w", name, err))...)
		}
	}
	return out, errors.Join(errs...)
}

// waiting is an error that leaves a report in the outbox for the next flush.
func waiting(err error) bool {
	return errors.Is(err, client.ErrCoreUnavailable) || errors.Is(err, client.ErrRateLimited) ||
		errors.Is(err, client.ErrToken) || errors.Is(err, client.ErrBadResponse) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
