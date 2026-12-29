package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

// Argo CD keeps a held render (24 hours by default) and applies it when the wait ends, so the objects of an approved change often carry
// its tree and no change id. The outcome of that sync takes the id from the clearances of the signed feed instead (approvedChange).

const (
	// approvedKeep is how long the agent remembers a clearance after the last feed that listed it: an outcome can be of an operation
	// that began while it was listed.
	approvedKeep = 24 * time.Hour
	// approvedWait is how long an outcome waits, from the end of its operation, for a feed that cannot be read or verified. After it the
	// outcome is posted without a change id.
	approvedWait = 10 * time.Minute
)

// approvedMax is how many objects the clearances that left the feed may list in all, since their objects are what takes the memory. Those
// that left first are dropped first. What the last feed lists does not count.
var approvedMax = 20000

// seenClaim is a clearance and when a verified feed last listed it.
type seenClaim struct {
	c    *token.Claims
	last time.Time
}

// noteClaims remembers the clearances of a verified feed.
func (a *Agent) noteClaims(claims []*token.Claims) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = map[string]seenClaim{}
	}
	listed := make(map[string]bool, len(claims))
	for _, c := range claims {
		a.seen[c.Subject], listed[c.Subject] = seenClaim{c, now}, true
	}
	var gone []string // no longer in the feed
	objects := 0      // theirs
	for id, s := range a.seen {
		switch {
		case now.Sub(s.last) > approvedKeep:
			delete(a.seen, id)
		case !listed[id]:
			gone = append(gone, id)
			objects += len(s.c.Objects)
		}
	}
	if objects <= approvedMax {
		return
	}
	slices.SortFunc(gone, func(x, y string) int { return a.seen[x].last.Compare(a.seen[y].last) })
	for _, id := range gone {
		if objects <= approvedMax {
			return
		}
		objects -= len(a.seen[id].c.Objects)
		delete(a.seen, id)
	}
}

// target is what a clearance and an outcome are both of.
type target struct{ cluster, env, app string }

// errFeedWait is of an outcome that waits for a feed that can be read (approvedWait).
var errFeedWait = errors.New("the objects carry no change id, and the grant feed cannot say which change they are")

// approvedChange is the change whose clearance covers what op applied to t: the objects objs, stamped with tree and with no change id. ""
// is none. It asks the clearances that the feeds listed since op began. Unless one of them is for the commit that was synced, it also asks a
// feed that it reads now: the core signs the feed in the transaction that clears a change, so a feed read after the operation has every
// change that was cleared before it. When this feed cannot be read, a remembered clearance that fits is good enough. With none the error is
// errFeedWait and the outcome waits; last says that it can wait no longer.
func (a *Agent) approvedChange(ctx context.Context, op *Operation, objs []ObjectDetail, tree string, t target, last bool) (string, error) {
	fit, synced, late := a.approvedAmong(op, objs, tree, t)
	if a.feeds != nil && !synced {
		if err := a.readClaims(ctx); err == nil {
			fit, _, late = a.approvedAmong(op, objs, tree, t)
		} else if len(fit) == 0 {
			if end, perr := time.Parse(time.RFC3339, op.FinishedAt); !last && perr == nil && a.now().Sub(end) < approvedWait {
				return "", fmt.Errorf("%w: %w", errFeedWait, err)
			}
			a.log.Warn("the outcome names no change: its objects carry no change id, and the grant feed cannot be read", "app", t.app,
				"environment", t.env, "tree", tree, "err", err)
			return "", nil
		}
	}
	if len(fit) == 0 {
		a.logLate(late, op, t)
		return "", nil
	}
	if len(fit) > 1 {
		ids := make([]string, len(fit))
		for i, c := range fit {
			ids[i] = c.Subject
		}
		a.log.Info("more than one approved change has these objects: the outcome names the one decided last", "app", t.app,
			"environment", t.env, "changes", ids)
	}
	a.log.Info("the outcome's change id is from the signed clearance: the applied objects carry none", "app", t.app,
		"environment", t.env, "change", fit[0].Subject)
	return fit[0].Subject, nil
}

// logLate says which clearances fit but for the time of the decision. Both times are in the line, because one is from the core's clock
// and the other from Argo CD's.
func (a *Agent) logLate(late []*token.Claims, op *Operation, t target) {
	for _, c := range late {
		a.log.Info("the outcome names no change: the one with these objects was decided after the operation ended", "app", t.app,
			"environment", t.env, "change", c.Subject, "decided", c.Clearance.DecidedAt, "ended", op.FinishedAt)
	}
}

// readClaims reads the feed for its clearances alone. The grants, and the seq that the grant loop goes by, stay as they are.
func (a *Agent) readClaims(ctx context.Context) error {
	body, err := a.feeds.Feed(ctx, a.cfg.Cluster)
	if err != nil {
		return err
	}
	v, err := a.verifyFeed(ctx, body)
	if err != nil {
		return err
	}
	a.noteClaims(v.claims)
	return nil
}

// approvedAmong is the remembered clearances that fit, the one to name first; whether they are for the commit that was synced; and those
// that fit but were decided too late.
func (a *Agent) approvedAmong(op *Operation, objs []ObjectDetail, tree string, t target) (fit []*token.Claims, synced bool, late []*token.Claims) {
	began, err := time.Parse(time.RFC3339, op.StartedAt)
	if err != nil {
		return nil, false, nil
	}
	ended, err := time.Parse(time.RFC3339, op.FinishedAt)
	if err != nil {
		return nil, false, nil
	}
	a.mu.Lock()
	for _, s := range a.seen {
		if s.last.Before(began) || !covers(s.c, objs, tree, t) {
			continue
		}
		if decidedAfter(s.c, ended) {
			late = append(late, s.c)
			continue
		}
		fit = append(fit, s.c)
	}
	a.mu.Unlock()
	// Two changes can have the same tree (two pull requests). The commit that was synced tells them apart, or else the later decision.
	var same []*token.Claims
	for _, c := range fit {
		if c.Subjects.Commit != "" && slices.Contains(op.Revisions, c.Subjects.Commit) {
			same = append(same, c)
		}
	}
	if len(same) > 0 {
		fit = same
	}
	newestFirst(fit)
	return fit, len(same) > 0, late
}

// decidedAfter says whether c was decided after the second in which the operation ended: then it is not what let the objects through (a
// policy in Warn lets an unapproved tree through, and its approval can follow before the outcome is posted). The two times are from two
// clocks, and there is no allowance for that. A time that cannot be read counts as after.
func decidedAfter(c *token.Claims, ended time.Time) bool {
	at, err := time.Parse(time.RFC3339, c.Clearance.DecidedAt)
	return err != nil || at.Truncate(time.Second).After(ended)
}

// covers says whether clearance c is for t and tree and lists every object of objs that carries the gate's stamps, at its hash. The tree
// stamp alone is text that anybody who can write the object can set.
func covers(c *token.Claims, objs []ObjectDetail, tree string, t target) bool {
	if (target{c.Target.Cluster, c.Target.Env, c.Target.App}) != t || trimSHA(tree) == "" || trimSHA(c.Subjects.TreeRoot) != trimSHA(tree) {
		return false
	}
	type key struct{ group, kind, namespace, name string }
	listed := map[key]string{}
	for _, o := range c.Objects {
		listed[key{groupOf(o.APIVersion), o.Kind, o.Namespace, o.Name}] = o.Rendered
	}
	some := false
	for _, o := range objs {
		hash := o.Annotations[AnnRendered]
		if hash == "" && o.Annotations[AnnTree] == "" {
			continue // not the plugin's: stampOf passes over it too
		}
		if hash == "" || listed[key{groupOf(o.APIVersion), o.Kind, o.Namespace, o.Name}] != hash {
			return false
		}
		some = true
	}
	return some
}

// groupOf is the API group of an apiVersion; the core group is "".
func groupOf(apiVersion string) string {
	group, _, ok := strings.Cut(apiVersion, "/")
	if !ok {
		return ""
	}
	return group
}

// waitingOutcome is a finished operation whose outcome waits for the feed: the Application as it was, its target, and the objects that the
// operation left. The objects and the namespace's labels can change during the wait.
type waitingOutcome struct {
	app  Application
	to   target
	objs []ObjectDetail
}

// postWaiting posts the outcome that waits for the feed when app is already at another operation: nothing else leads back to the one
// before. It goes first, because the core takes the outcomes of an application in their order. When the next operation has ended too, it
// waits no longer for the feed. An error means that it is still to be posted, and the next outcome after it. Only an outcome that the core
// refuses for what it says is given up, or it would hold back every later one.
func (a *Agent) postWaiting(ctx context.Context, app Application, appKey, opKey string) error {
	a.mu.Lock()
	w, ok := a.waiting[appKey]
	a.mu.Unlock()
	if !ok || OperationKey(w.app) == opKey {
		return nil
	}
	req, err := a.outcomeOf(ctx, w.app, w.to, w.objs, Terminal(app.Op.Phase))
	if err != nil {
		return err
	}
	err = a.sendOutcome(ctx, w.app, appKey, OperationKey(w.app), req)
	var ae *client.APIError
	if err == nil || !errors.As(err, &ae) || (ae.Status != 400 && ae.Status != 413 && ae.Status != 422) {
		return err
	}
	a.log.Warn("an outcome that waited for the grant feed is given up: the core refuses it", "app", appKey, "operation", OperationKey(w.app), "err", err)
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiting, appKey)
	return nil
}
