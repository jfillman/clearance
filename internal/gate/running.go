package gate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// The version a target runs (store.LastApplied). A cleared change may wait to be applied until its horizon; once it is
// applied in time it keeps its token for as long as it is the target's last applied change, so that its grant does not end
// under a running application. This holds for manifest trees. A Terraform plan has nothing that runs under a grant, and a
// kind loaded from a pack keeps the horizon.

// RecoverBatch caps the changes one RecoverLapsed gives their token back.
const RecoverBatch = 100

// isTree is whether c binds a manifest tree (a change from before the subject field does).
func isTree(c *Change) bool {
	return c.Description == nil && (c.Subject == nil || c.Subject.Kind == KindManifestTree)
}

// lastApplied is c's row when c is the last change applied on its target, else nil.
func lastApplied(ctx context.Context, r store.Reader, c *Change) (*store.LastApplied, error) {
	if !isTree(c) {
		return nil, nil
	}
	l, err := r.LastApplied(ctx, c.Cluster, c.Env, c.App)
	if errors.Is(err, store.ErrNotFound) || (err == nil && l.ChangeID != c.ID) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	return &l, nil
}

// running is whether last, a change's own row, exempts the change from its horizon: it was applied before it. One first
// applied after it gains no token by being the newest.
func running(last *store.LastApplied) bool { return last != nil && last.InTime != nil && *last.InTime }

// ends is when c, cleared, stops counting for another commit while its target does not run it: a manifest tree at its token's
// horizon, which is never before expires_at and later for a change that people cleared late in its hold. A Terraform plan and a
// pack's kind keep expires_at.
func ends(c *Change) time.Time {
	if isTree(c) {
		return horizon(c)
	}
	return c.ExpiresAt.Time
}

// counts is whether c still clears what it binds for another commit registered now. It is the rule c's token lives by: cleared,
// and before its horizon or the version its target runs, applied in time.
func counts(ctx context.Context, r store.Reader, c *Change, now time.Time) (bool, error) {
	if c.State != StateCleared {
		return false, nil
	}
	if ends(c).After(now) {
		return true, nil
	}
	last, err := lastApplied(ctx, r, c)
	return running(last), err
}

// runs is whether its target runs c, for a change that a new head supersedes: its token stays in the grant feed until a
// successor is applied. The target's row decides. Without one, or when c's own outcome is newer than it (a core of an earlier
// release recorded that outcome after a rollback, and the store's fill has not come to it), c's outcome does. A row that
// says false is of a change applied too late or replaced by a tree of no change (endsRun): no token is kept for it. One
// that does not know yet (nil) keeps it, so that no running version loses its grant before the fill.
func runs(ctx context.Context, r store.Reader, c *Change) (bool, error) {
	if !isTree(c) {
		return applied(c), nil
	}
	l, err := r.LastApplied(ctx, c.Cluster, c.Env, c.App)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return applied(c), nil
	case err != nil:
		return false, fmt.Errorf("gate: %w", err)
	}
	return (l.ChangeID == c.ID && (l.InTime == nil || *l.InTime)) || (applied(c) && c.Outcome.Seq > l.Seq), nil
}

// nowRuns records that the outcome at seq applied c: its target runs it from now on.
func (w *writer) nowRuns(c *Change, seq int64) {
	if w.err != nil || !isTree(c) {
		return
	}
	in := !w.now.After(horizon(c))
	l := store.LastApplied{Cluster: c.Cluster, Env: c.Env, App: c.App, ChangeID: c.ID, Seq: seq, At: w.now, InTime: &in}
	if !in {
		// After the horizon the outcome alone proves nothing. A sync of the version that already runs keeps what is known of
		// it. For any other change it stays unknown, which counts as false: the row may be missing or stale (from before the
		// core kept rows, or from before a rollback to such a core), so the store's fill answers from the chain at the next
		// start, and says false for a change that is really late.
		l.InTime = nil
		prev, err := w.tx.LastApplied(w.ctx, c.Cluster, c.Env, c.App)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			w.err = err
			return
		case prev.ChangeID == c.ID:
			l.InTime = prev.InTime
		}
	}
	w.err = w.tx.PutLastApplied(w.ctx, l)
}

// endsRun ends the exemption of the version a target ran when ev, an outcome attached to no change, applied another tree
// there. id is the change that ev names, or "", and named is that change when the core knows it. The version has its horizon
// again, and one that a new head superseded loses its token, as after an attached apply. Only an outcome that shows it does
// this: its objects carry one tree (no mixed stamps), which is not the running change's, and it does not name that change. A
// sync of the running version can come without an id too, and objects without any stamp say nothing about what runs. Nor does
// an outcome of another kind: a Terraform plan or a change of a pack's kind can have the same cluster, environment and app,
// and its digest is of something else. The row then says false, not unknown, so neither the store's fill nor RecoverLapsed
// gives the token back; a rollback within the horizon does (nowRuns).
//
// A row can be older than its change's own outcome, which a core of an earlier release recorded. It then moves up to that
// outcome, or runs and the fill would take that one for a later apply. It moves no further: a row that names another version
// than the one that runs must not hide that one's outcome from them.
//
// A target without a row (between the first start on 0.78.0 and the end of the fill) keeps what it has: nothing here names
// the version that ran.
func (w *writer) endsRun(ev store.Event, id string, named *Change) {
	oc, _ := ev["outcome"].(map[string]any)
	if ok, _ := oc["applied"].(bool); w.err != nil || !ok || (named != nil && !isTree(named)) {
		return
	}
	if mixed, _ := oc["mixed_stamps"].(bool); mixed {
		return
	}
	ch, _ := ev["change"].(map[string]any)
	tree, _ := ch["tree"].(string)
	subj, _ := ev["subject"].(map[string]any)
	kind, _ := subj["kind"].(string)
	if kind != "" && kind != KindManifestTree {
		return
	}
	if tree == "" && kind == KindManifestTree { // a gate built on the SDK names the kind and the digest, not the tree
		dg, _ := oc["digests"].(map[string]any)
		tree, _ = dg["sha256"].(string)
	}
	if tree == "" || Unbound(tree) {
		return
	}
	d, _ := ev["destination"].(map[string]any)
	cluster, _ := d["cluster"].(string)
	env, _ := d["environment"].(string)
	app, _ := ev["app"].(string)
	l, err := w.tx.LastApplied(w.ctx, cluster, env, app)
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil {
		w.err = fmt.Errorf("gate: %w", err)
		return
	}
	if l.ChangeID == id {
		return
	}
	c, err := load(w.ctx, w.tx, l.ChangeID)
	if err != nil {
		w.err = err
		return
	}
	if c == nil || c.TreeDigest == "" || Unbound(c.TreeDigest) || bareHex(c.TreeDigest) == bareHex(tree) {
		return
	}
	old := applied(c) && c.Outcome.Seq > l.Seq
	if l.InTime != nil && !*l.InTime && !old {
		return // ended already
	}
	if old {
		l.Seq = c.Outcome.Seq
	}
	no := false
	l.InTime = &no
	if w.err = w.tx.PutLastApplied(w.ctx, l); w.err == nil && c.State == StateSuperseded {
		w.revoke(c, "another tree applied", map[string]any{"tree": bareHex(tree)})
	}
}

// RecoverLapsed gives running versions the token back that a core before this rule let lapse at the horizon, and returns
// their change ids. The nonce is the one the change's deploy.clear record names: a lapse is no decision and has no record, so
// nothing withdrew it. A token that a decision revoked (a new head, an exception) is not given back: its change left cleared.
// The changes are found without the gate's lock, at most RecoverBatch, and checked again under it. A second run finds none.
func (s *Service) RecoverLapsed(ctx context.Context) ([]string, error) {
	if s.Tokens == nil || s.Config.Off {
		return nil, nil
	}
	ids, err := s.Store.LapsedRunning(ctx, RecoverBatch)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	var done []string
	err = s.op(ctx, func(tx store.Tx, w *writer) error {
		done = nil
		for _, id := range ids {
			ok, err := s.recoverOne(tx, w, id)
			if err != nil {
				w.err = err // nothing of this pass commits
				return err
			}
			if ok {
				done = append(done, id)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return done, nil
}

func (s *Service) recoverOne(tx store.Tx, w *writer, id string) (bool, error) {
	c, err := load(w.ctx, tx, id)
	if err != nil || c == nil || c.State != StateCleared {
		return false, err
	}
	last, err := lastApplied(w.ctx, tx, c)
	if err != nil || !running(last) {
		return false, err
	}
	tk, err := tx.Token(w.ctx, id)
	if err != nil || tk.RevokedAt == nil {
		return false, err
	}
	row, ok, err := s.Tokens.mint(w.ctx, c, tk.Nonce, w.now, true)
	if err != nil {
		return false, fmt.Errorf("gate: re-issuing the clearance token: %w", err)
	}
	if !ok {
		return false, nil
	}
	w.touch(id, c.Cluster)
	return true, tx.PutToken(w.ctx, row)
}
