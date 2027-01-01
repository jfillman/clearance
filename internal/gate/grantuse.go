package gate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// The use of a superseded change (store.GrantUse). A new head can be registered while the version before it is being applied, or
// before its outcome has arrived. The core then does not know whether the target runs that version, and revoking its token would
// take the grant from under it. So it keeps the token, asks the cluster's agent in the answer to its grant report, and does what
// the agent says: in use, and the token lives by the rules of a superseded version that runs; not in use, and it is revoked. For
// everybody else the change is superseded from the first moment: Clearance serves no token for it and CheckNonce refuses it.
//
// Only a cluster whose agent answers is asked (store.Reader.GrantAnswers); for any other the token is revoked at once. A
// revocation is final: nothing here gives a token back.

const (
	// MaxOpenUses is how many changes of one target may wait for an answer. While no agent reports, each new head can add
	// one, and a feed holds a limited number of tokens. A later change is revoked at once.
	MaxOpenUses = 16
	// UseWait is for how long an agent may report without an answer before the token is revoked.
	UseWait = 15 * time.Minute
	// useGap is the most that the time between two reports adds to a wait. An agent reports every few seconds to every
	// few minutes, so a longer time is one in which none reported, and that time must not use up the wait.
	useGap = 2 * time.Minute
	// useTick is the least time between two writes of one wait: an agent can report every few seconds.
	useTick = 15 * time.Second
)

// askUse keeps the token of c, which a new head supersedes, when the core does not know whether c is in use and the cluster's
// agent can say so. False: it is revoked now. It runs before c's decided_at moves, which the horizon is counted from.
//
// A token that expired while the core was down, and that the next refresh would issue again, counts as live here, in
// standingOf and in retireSuperseded: a restart must not decide whether a version loses its grant.
func (w *writer) askUse(c *Change) bool {
	if w.err != nil || w.svc == nil || w.svc.Tokens == nil || !isTree(c) || c.Cluster == "" || applied(c) || !w.now.Before(horizon(c)) {
		return false
	}
	last, err := lastApplied(w.ctx, w.tx, c)
	if err != nil || last != nil { // its row says that it was applied, and then what became of it (runs)
		w.err = err
		return false
	}
	tk, err := w.tx.Token(w.ctx, c.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && tk.RevokedAt != nil) {
		return false
	}
	if err != nil {
		w.err = err
		return false
	}
	answers, err := w.tx.GrantAnswers(w.ctx, c.Cluster)
	if err != nil || !answers {
		w.err = err
		return false
	}
	uses, err := w.tx.GrantUsesOf(w.ctx, c.Cluster, c.Env, c.App)
	if err != nil {
		w.err = err
		return false
	}
	open := 0
	for _, u := range uses {
		if !u.InUse {
			open++
		}
	}
	if open >= MaxOpenUses {
		return false
	}
	w.err = w.tx.PutGrantUse(w.ctx, store.GrantUse{ChangeID: c.ID, Cluster: c.Cluster, Env: c.Env, App: c.App, Horizon: horizon(c)})
	return w.err == nil
}

// grantUse is c's row, or nil when it has none.
func grantUse(ctx context.Context, r store.Reader, id string) (*store.GrantUse, error) {
	u, err := r.GrantUse(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	return &u, nil
}

// standing is by what right a change's token is kept: not at all, or without a horizon (running), or until a time other than
// the change's horizon.
type standing struct {
	keep, running bool
	until         *time.Time
}

// standingOf is c's standing now: a cleared change's token is kept (mint bounds it by the horizon), and a superseded one's while
// its target runs it, while the agent says so, or until the horizon it had while the agent has not answered.
func standingOf(ctx context.Context, r store.Reader, c *Change, now time.Time) (standing, error) {
	switch c.State {
	case StateCleared:
		last, err := lastApplied(ctx, r, c)
		return standing{keep: true, running: running(last)}, err
	case StateSuperseded:
		if keep, err := runs(ctx, r, c); err != nil || keep {
			return standing{keep: keep, running: keep}, err
		}
		u, err := grantUse(ctx, r, c.ID)
		switch {
		case err != nil || u == nil:
			return standing{}, err
		case u.InUse:
			return standing{keep: true, running: true}, nil
		}
		return standing{keep: now.Before(u.Horizon), until: &u.Horizon}, nil
	}
	return standing{}, nil
}

// keptLive is whether c, superseded, still has its token: not revoked, and kept by its standing.
func (w *writer) keptLive(c *Change) (bool, error) {
	if w.svc == nil || w.svc.Tokens == nil {
		return false, nil
	}
	tk, err := w.tx.Token(w.ctx, c.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && tk.RevokedAt != nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	st, err := standingOf(w.ctx, w.tx, c, w.now)
	return st.keep, err
}

// endsUse revokes the tokens that an agent's answer kept on a target where another tree was applied since, as endsRun does for the
// version that an outcome made the target's last applied one. A change that waits for its answer is left to the agent, which
// looks at the objects after this outcome: the outcome can be an older sync's that arrived late.
func (w *writer) endsUse(at shown, id string) {
	if w.err != nil {
		return
	}
	uses, err := w.tx.GrantUsesOf(w.ctx, at.cluster, at.env, at.app)
	if err != nil {
		w.err = fmt.Errorf("gate: %w", err)
		return
	}
	for _, u := range uses {
		if !u.InUse || u.ChangeID == id {
			continue
		}
		c, err := load(w.ctx, w.tx, u.ChangeID)
		if err != nil {
			w.err = err
			return
		}
		if c != nil && c.State == StateSuperseded && !Unbound(c.TreeDigest) && bareHex(c.TreeDigest) != bareHex(at.tree) {
			w.revoke(c, "another tree applied", map[string]any{"tree": bareHex(at.tree)})
		}
	}
}

// GrantReport takes the part of a cluster's grant report that is about the use of superseded changes, and returns the changes the
// core wants to know about. inUse is what the agent says of each; nil is an agent from before the question, which does not
// answer. An answer for a change that is not waiting for one is ignored.
//
// It reads without the gate's lock first, and writes nothing when no change waits and the agent is of the kind it was.
func (s *Service) GrantReport(ctx context.Context, cluster string, inUse map[string]bool) ([]string, error) {
	if s.Tokens == nil || s.Config.Off {
		return nil, nil
	}
	answers := inUse != nil
	was, err := s.Store.GrantAnswers(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	open, err := s.Store.GrantUsesOpen(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	if was == answers && len(open) == 0 {
		return nil, nil
	}
	var asked []string
	err = s.op(ctx, func(tx store.Tx, w *writer) error {
		asked = nil
		was, err := tx.GrantAnswers(ctx, cluster)
		if err == nil && was != answers {
			err = tx.PutGrantAnswers(ctx, cluster, answers)
		}
		if err != nil {
			w.err = err // nothing of this report commits
			return err
		}
		open, err := tx.GrantUsesOpen(ctx, cluster)
		if err != nil {
			w.err = err
			return err
		}
		for _, u := range open {
			if w.takeUse(u, inUse) {
				asked = append(asked, u.ChangeID)
			}
			if w.err != nil {
				return w.err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return asked, nil
}

// takeUse does what a report says of u, a change that waits for an answer, and returns whether to ask (again).
//
// The wait is counted from report to report and kept in the store, so it goes on over a restart of the core and does not
// depend on which core takes a report. The first report that asks counts nothing, and a silence counts as useGap at most: an agent
// that comes back gets to answer.
func (w *writer) takeUse(u store.GrantUse, inUse map[string]bool) (ask bool) {
	c, err := load(w.ctx, w.tx, u.ChangeID)
	if err != nil {
		w.err = err
		return false
	}
	tk, err := w.tx.Token(w.ctx, u.ChangeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		w.err = err
		return false
	}
	if c == nil || c.State != StateSuperseded || err != nil || tk.RevokedAt != nil {
		w.err = w.tx.DeleteGrantUse(w.ctx, u.ChangeID) // a core before the question revoked it, after a rollback
		return false
	}
	said, answered := inUse[u.ChangeID]
	switch {
	case !w.now.Before(u.Horizon):
		return false // it has lapsed, and the next refresh revokes it
	case inUse == nil:
		w.revoke(c, "the cluster's agent does not say whether it is in use", nil)
		return false
	case answered && !said:
		w.revoke(c, "not in use on the cluster", nil)
		return false
	case answered:
		u.InUse = true
		w.err = w.tx.PutGrantUse(w.ctx, u)
		return false
	}
	if u.ReportedAt != nil {
		gap := w.now.Sub(*u.ReportedAt)
		if gap < useTick {
			return true
		}
		u.Waited += min(gap, useGap)
	}
	if u.Waited >= UseWait {
		w.revoke(c, "the cluster's agent could not say whether it is in use", nil)
		return false
	}
	u.ReportedAt = &w.now
	w.err = w.tx.PutGrantUse(w.ctx, u)
	return w.err == nil
}
