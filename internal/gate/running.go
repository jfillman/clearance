package gate

import (
	"context"
	"errors"
	"fmt"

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

// runs is whether its target runs c, for a change that a new head supersedes: its token stays in the grant feed until a
// successor is applied. The target's row decides. Without one, or when c's own outcome is newer than it (a core of an earlier
// release recorded that outcome after a rollback, and the store's fill has not come to it), c's outcome does.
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
	return l.ChangeID == c.ID || (applied(c) && c.Outcome.Seq > l.Seq), nil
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
