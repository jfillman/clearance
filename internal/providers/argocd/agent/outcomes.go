package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
)

func (a *Agent) protectedProject(p string) bool {
	return slices.Contains(a.cfg.Projects, "*") || slices.Contains(a.cfg.Projects, p)
}

// protectedTTL bounds how stale handleApp's view of the protected namespaces can be. A namespace labelled inside the
// window is picked up on the next list, because an operation not yet reported stays unreported until then.
const protectedTTL = 30 * time.Second

// protectedNamespaces caches ProtectedNamespaces: a watch delivers every status change of every Application in a
// protected project, and each would otherwise list the namespaces. A failed list is not cached.
func (a *Agent) protectedNamespaces(ctx context.Context) (map[string]map[string]string, error) {
	a.protMu.Lock()
	defer a.protMu.Unlock()
	if now := a.now(); a.prot == nil || !now.Before(a.protUpTo) {
		p, err := a.kube.ProtectedNamespaces(ctx)
		if err != nil {
			return nil, err
		}
		a.prot, a.protUpTo = p, now.Add(protectedTTL)
	}
	return a.prot, nil
}

// RunOutcomes lists the Applications, handles each, and watches them from the list's resourceVersion. A watch ends
// at ResyncEvery, on a break or when its version is gone; the loop lists again, so a restarted agent (or a post that
// failed) catches up from state, and nothing waits for a notification that was lost (docs/gate.md, "The outcome
// source").
func (a *Agent) RunOutcomes(ctx context.Context) {
	first := true
	for ctx.Err() == nil {
		apps, rv, err := a.kube.ListApplications(ctx)
		if err != nil {
			a.log.Warn("listing the Applications failed", "err", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		for _, app := range apps {
			a.handleApp(ctx, app, first && a.cfg.RepostOnStart)
		}
		first = false
		wctx, cancel := context.WithTimeout(ctx, a.cfg.ResyncEvery)
		err = a.kube.WatchApplications(wctx, rv, func(app Application) { a.handleApp(ctx, app, false) })
		cancel()
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrWatchGone) && !errors.Is(err, context.DeadlineExceeded) {
			a.log.Warn("the Application watch ended", "err", err)
			sleep(ctx, 2*time.Second)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// OperationKey names one operation of one Application: its UID and the operation's start time.
func OperationKey(app Application) string {
	if app.Op == nil {
		return ""
	}
	return app.UID + "@" + app.Op.StartedAt
}

// eventIDForm is what the core accepts as a stable event id: printable ASCII without spaces, 1 to 256 bytes.
var eventIDForm = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

// SourceName is the source.name of the agent's records. With source.event_id it is the key the core de-duplicates on.
const SourceName = "argocd-agent"

// EventID is the stable id of one operation's outcome: the operation key when that is a plain token, otherwise its
// SHA-256 hex. The same operation gives the same id on every replica and after every restart, so a repeated post
// (a new leader that reloaded state the old one had not saved) is a duplicate at the core, not a second record.
func EventID(opKey string) string {
	if eventIDForm.MatchString(opKey) {
		return opKey
	}
	sum := sha256.Sum256([]byte(opKey))
	return hex.EncodeToString(sum[:])
}

// HandleApplication is handleApp for a caller that drives the agent step by step (the conformance test).
func (a *Agent) HandleApplication(ctx context.Context, app Application) error {
	return a.handleApp(ctx, app, false)
}

func (a *Agent) handleApp(ctx context.Context, app Application, force bool) error {
	if !a.protectedProject(app.Project) || app.Op == nil || !Terminal(app.Op.Phase) || app.Op.StartedAt == "" {
		return nil
	}
	// A project can hold environments the gate does not protect (a staging beside a gated prod). The agent may read only
	// protected namespaces, so an operation elsewhere has no outcome for it to report.
	protected, err := a.protectedNamespaces(ctx)
	if err != nil {
		a.log.Warn("listing the protected namespaces failed (retried on the next list)", "err", err)
		return err
	}
	if _, ok := protected[app.DestNS]; !ok {
		return nil
	}
	appKey, opKey := app.Namespace+"/"+app.Name, OperationKey(app)
	a.mu.Lock()
	done := a.st.Outcomes[appKey] == opKey
	a.mu.Unlock()
	var errs []error
	if !done || force {
		if err := a.postOutcome(ctx, app, appKey, opKey); err != nil {
			a.log.Warn("outcome not posted (retried on the next list)", "app", appKey, "err", err)
			errs = append(errs, err)
		}
	}
	if err := a.reportRefusedSync(ctx, app, opKey); err != nil {
		a.log.Warn("refused sync not reported (retried on the next list)", "app", appKey, "err", err)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// tracked are the live objects Argo CD tracks to app in its destination namespace, without the gate's own wait: the Job that is no hook
// and its ConfigMap stay after their sync, and they are not a part of what was deployed.
func (a *Agent) tracked(ctx context.Context, app Application) ([]ObjectDetail, error) {
	var out []ObjectDetail
	for _, r := range a.cfg.Resources {
		objs, err := a.listObjects(ctx, r, app.DestNS)
		if err != nil {
			return nil, fmt.Errorf("listing %s in %s: %w", r.Plural, app.DestNS, err)
		}
		for _, o := range objs {
			if strings.HasPrefix(o.Annotations[AnnTracking], app.Name+":") && !isWaitObject(o, a.cfg.Wait) {
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// stampOf is what the stamped annotations of objs agree on: the one value every stamped object carries, or "" when
// none carries one or they disagree (mixed is then true).
func stampOf(objs []ObjectDetail, ann string) (v string, mixed bool) {
	for _, o := range objs {
		x := o.Annotations[ann]
		if x == "" {
			continue
		}
		if v != "" && v != x {
			return "", true
		}
		v = x
	}
	return v, false
}

// releaseOf is the release id every stamped object agrees on; mixed when two objects name different ones (no id is
// then reported: the objects are not one release). The CMP's stamp (on every object) is read first, then what the
// chart renders under the annotation chartAnn (the release-id annotation setting; "" reads only the stamp). Annotations only,
// as the plugin reads them: a label is never a release id, so the two components cannot report different releases.
func releaseOf(objs []ObjectDetail, chartAnn string) (id string, mixed bool) {
	for _, o := range objs {
		v := o.Annotations[AnnStampRelease]
		if v == "" && chartAnn != "" {
			v = o.Annotations[chartAnn]
		}
		if v == "" {
			continue
		}
		if id != "" && id != v {
			return "", true
		}
		id = v
	}
	return id, false
}

func trimSHA(s string) string { return strings.TrimPrefix(s, "sha256:") }

func firstRevision(r []string) string {
	if len(r) == 0 {
		return ""
	}
	return r[0]
}

// OutcomeRecord is the deploy.outcome for a finished operation, with what the live objects' stamps say was applied.
// It is exported for the tests.
func (a *Agent) OutcomeRecord(ctx context.Context, app Application) (*client.RecordRequest, error) {
	objs, err := a.tracked(ctx, app)
	if err != nil {
		return nil, err
	}
	op := app.Op
	tree, mixed := stampOf(objs, AnnTree)
	change, mixedChange := stampOf(objs, AnnGrant)
	rev := firstRevision(op.Revisions)
	if rev == "" {
		rev = firstRevision(app.Revisions)
	}
	applied := op.Phase == "Succeeded"
	result := "applied"
	if !applied {
		result = "failed"
	}
	out := map[string]any{"applied": applied, "phase": op.Phase, "observed_revision": rev,
		"revisions": op.Revisions, "sync_status": app.SyncState, "health": app.Health,
		"started_at": op.StartedAt, "finished_at": op.FinishedAt, "objects": len(objs)}
	if op.Message != "" {
		out["message"] = truncate(op.Message, 1000)
	}
	if tree != "" {
		out["digests"] = map[string]any{"sha256": trimSHA(tree)}
	}
	if mixed || mixedChange {
		out["mixed_stamps"] = true // the tracked objects carry different trees or grants: not one clearance
	}
	change_ := map[string]any{}
	if change != "" {
		change_["id"] = change
	}
	if tree != "" {
		change_["tree"] = "sha256:" + trimSHA(tree)
	}
	rel, mixedRel := releaseOf(objs, a.cfg.ReleaseAnnotation)
	if mixedRel {
		out["mixed_stamps"] = true
	}
	var release map[string]any
	if rel != "" {
		release = map[string]any{"id": rel} // the record's own release {id}; the core also reads change.release.id (older agents)
	}
	src := map[string]any{"provider": a.Provider(), "operation": OperationKey(app), "application": app.Namespace + "/" + app.Name,
		"name": SourceName, "event_id": EventID(OperationKey(app))}
	req := &client.RecordRequest{Kind: "deploy.outcome", Record: client.ProviderEvent{
		App:    client.String(a.attributedApp(app)), // the app a change is registered under, not the Application's <app>-<env> name
		Target: client.String(fmt.Sprintf("%s/%s@%s", app.DestNS, app.Name, rev)),
		Result: client.String(result),
		Destination: map[string]any{"cluster": a.cfg.Cluster, "environment": a.attributedEnv(ctx, app),
			"application": app.Name, "namespace": app.DestNS},
		Outcome: out, Source: src}}
	if len(change_) > 0 {
		req.Record.Change = change_
	}
	req.Record.Release = release
	if tree != "" {
		req.Record.Subject = map[string]any{"kind": "manifest-tree", "name": app.Name,
			"digests": map[string]any{"sha256": trimSHA(tree)}}
	}
	return req, nil
}

// appEnvironment is the environment a change for app is registered under: the Application's environment label
// (Config.EnvLabel; whatever stamps it is expected to give the CMP the same value as PARAM_ENV), else the namespace's.
func (a *Agent) appEnvironment(ctx context.Context, app Application) string {
	if v := a.appEnvLabel(app); v != "" {
		return v
	}
	return a.environment(ctx, app.DestNS)
}

func (a *Agent) environment(ctx context.Context, ns string) string {
	if p, err := a.kube.ProtectedNamespaces(ctx); err == nil {
		if e := p[ns][LabelEnvironment]; e != "" {
			return e
		}
	}
	return a.cfg.Environment
}

func (a *Agent) postOutcome(ctx context.Context, app Application, appKey, opKey string) error {
	req, err := a.OutcomeRecord(ctx, app)
	if err != nil {
		return err
	}
	ref, err := a.core.Record(ctx, req)
	if err != nil {
		return fmt.Errorf("posting deploy.outcome: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.st.Outcomes[appKey] = opKey
	if ref.Duplicate {
		// The core already holds this operation's outcome (another replica, or this one before a restart, posted it): done.
		a.log.Debug("outcome already recorded", "app", appKey, "operation", opKey, "seq", ref.Seq)
	} else {
		a.log.Info("outcome posted", "app", appKey, "operation", opKey, "phase", app.Op.Phase, "seq", ref.Seq)
	}
	return a.saveLocked(ctx)
}
