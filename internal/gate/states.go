package gate

import (
	"errors"
	"fmt"
	"slices"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/token"
)

// The clearance state machine (C-6). A change is registered into one of the first three states; holding is the
// only state that moves on its own (people, the TTL, a new head); cleared moves only when something takes the
// clearance away (a new head, an exception); the rest are final. "held" in the design is the state holding: a
// provider that held a change during an outage (deploy.degraded, decision deny) leaves the state as it was.
const (
	StateHolding    = "holding"    // held for people: tier 2 or 3, or a tier-1 change whose checks are not green yet
	StateCleared    = "cleared"    // cleared by policy (tier 0, 1, or an unprotected environment) or by people
	StateDenied     = "denied"     // denied by policy (DG-PROVENANCE, DG-POLICY, DG-DEFINITION) or by a person
	StateExpired    = "expired"    // not cleared within its TTL
	StateSuperseded = "superseded" // a new head on the same pull request (or app, env and cluster for a push)
	StateDegraded   = "degraded"   // a provider let it land while the core was unreachable, before it was cleared
	StateException  = "exception"  // an exception names it: it landed outside its clearance (deploy.exception)
)

// Transition is one edge of the state machine: from ("" for a change being registered) to, and what moves it.
type Transition struct {
	From, To, By string
}

// Transitions is the whole state machine. Moving a change along any other edge is a bug, and the gate refuses to
// write it (Service operations fail, nothing commits). A clearance token is live only while its change is cleared:
// every edge out of cleared revokes it in the same transaction (deploy.revoke), and an edge into cleared issues one.
var Transitions = []Transition{
	{"", StateHolding, "register: tier 2 or 3, or tier 1 waiting on its checks"},
	{"", StateCleared, "register: tier 0 or 1 cleared by policy, or an environment that is not protected"},
	{"", StateDenied, "register: denied by policy"},
	{StateHolding, StateCleared, "the requirement is met by people, or a re-registration clears by policy"},
	{StateHolding, StateDenied, "a person (or an admin) denies it, or a re-registration denies by policy"},
	{StateHolding, StateExpired, "its TTL passes"},
	{StateHolding, StateSuperseded, "a new head registers"},
	{StateHolding, StateDegraded, "a provider reports it let the change land during an outage (deploy.degraded, allow)"},
	{StateHolding, StateException, "an exception names it (deploy.exception)"},
	{StateCleared, StateSuperseded, "a new head registers (the token is revoked)"},
	{StateCleared, StateException, "an exception names it: drift, a digest mismatch, out of band (the token is revoked)"},
}

// FinalStates are the states nothing moves a change out of: a new head registers a new change.
var FinalStates = []string{StateDenied, StateExpired, StateSuperseded, StateDegraded, StateException}

// CanMove says whether the state machine has the edge from -> to.
func CanMove(from, to string) bool {
	for _, t := range Transitions {
		if t.From == from && t.To == to {
			return true
		}
	}
	return false
}

// ErrTransition is a move the state machine does not have: a bug in the gate, never a caller's error.
type ErrTransition struct{ From, To string }

func (e *ErrTransition) Error() string {
	return fmt.Sprintf("gate: no transition from %q to %q", e.From, e.To)
}

// move sets c's state to `to` along an edge of the machine, revoking its token when it leaves cleared (why is the
// deploy.revoke record's reason, extra its fields). It does not write c; the caller does (w.put).
func (w *writer) move(c *Change, to, why string, extra map[string]any) {
	if w.err != nil {
		return
	}
	from := c.State
	if !CanMove(from, to) {
		w.err = &ErrTransition{from, to}
		return
	}
	c.State = to
	if to != StateHolding {
		c.EvidenceWait = nil // a change that left holding is no longer waiting for the evidence ledger (C-3)
	}
	if from == StateCleared {
		live := false
		if to == StateSuperseded {
			if live, w.err = runs(w.ctx, w.tx, c); w.err != nil {
				return
			}
			if live && w.now.After(horizon(c)) {
				// Past its horizon a change has a live token only when that was minted for a version known to be applied in
				// time. Any other's has lapsed, whether or not a refresh has revoked it yet, so refusing it here takes nothing
				// from a running version whose row does not know yet. Kept, it would be minted again without a horizon.
				last, err := lastApplied(w.ctx, w.tx, c)
				if err != nil {
					w.err = err
					return
				}
				live = running(last)
			}
			if !live {
				if live = w.askUse(c); w.err != nil {
					return
				}
			}
		}
		if live {
			// The change its target runs, or may run (askUse), stays live on its cluster until a successor applies
			// (retireSuperseded): its token stays in the grant feed so its stamps stay valid, and is no clearance any more
			// (Clearance serves none, CheckNonce refuses it).
			w.touch(c.ID, c.Cluster)
			return
		}
		w.revoke(c, why, extra)
	}
}

// applied reports whether c's latest recorded deploy.outcome applied it. A later one that failed says false, although the
// target still runs c, and an earlier one says true although another change was applied since: runs knows both.
func applied(c *Change) bool { return c.Outcome != nil && c.Outcome.Applied }

// retireSuperseded revokes the tokens of the superseded changes of by's app, environment and cluster that were kept
// live because they were applied, or may have been (move): by has now applied, so the objects they stamped are replaced, and
// their stamps stop being valid. Recorded as deploy.revoke. A change registered after by whose use the agent was asked about
// stays: its sync can be the one that runs now, and by's outcome a late one. When the agent had said that it is in use, it is asked
// again, since by can also be a version that people went back to. After the change's horizon that is what by's outcome means.
//
// A token that expired while no refresh ran is not among the live ones. The next refresh would issue it again for a change that has a
// row of the question (standingOf), and would end that of the last applied change without a record. So the changes that the target's
// rows name are walked too.
//
// A manifest tree and a change of another kind can have the same cluster, environment and app. The other kind's change does not replace
// the tree's objects, so it does not end the tree. An applied tree does end a superseded change of another kind: that one has no
// horizon and no row (runs, standingOf), so without a successor of its own nothing else would end its token.
func (w *writer) retireSuperseded(by *Change) {
	if w.err != nil || w.svc == nil || w.svc.Tokens == nil {
		return
	}
	live, err := w.tx.LiveTokens(w.ctx, by.Cluster, w.now, token.MaxFeedEntries+1)
	if err != nil {
		w.err = err
		return
	}
	ids := make([]string, 0, len(live)+1)
	for _, tk := range live {
		ids = append(ids, tk.ChangeID)
	}
	uses, err := w.tx.GrantUsesOf(w.ctx, by.Cluster, by.Env, by.App)
	if err != nil {
		w.err = fmt.Errorf("gate: %w", err)
		return
	}
	for _, u := range uses {
		ids = append(ids, u.ChangeID)
	}
	last, err := w.tx.LastApplied(w.ctx, by.Cluster, by.Env, by.App)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		w.err = fmt.Errorf("gate: %w", err)
		return
	}
	if err == nil {
		ids = append(ids, last.ChangeID)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		if id == by.ID {
			continue
		}
		old, err := load(w.ctx, w.tx, id)
		if err != nil {
			w.err = err
			return
		}
		if old == nil || old.State != StateSuperseded || old.App != by.App || old.Env != by.Env || old.Cluster != by.Cluster || (isTree(old) && !isTree(by)) {
			continue
		}
		if old.CreatedAt.After(by.CreatedAt.Time) {
			u, err := grantUse(w.ctx, w.tx, old.ID)
			if err != nil {
				w.err = err
				return
			}
			if u != nil && (!u.InUse || w.now.Before(u.Horizon)) {
				if u.InUse {
					w.err = w.tx.PutGrantUse(w.ctx, store.GrantUse{ChangeID: u.ChangeID, Cluster: u.Cluster, Env: u.Env, App: u.App, Horizon: u.Horizon})
				}
				if w.err != nil {
					return
				}
				continue
			}
		}
		w.revoke(old, "successor "+by.ID+" applied", map[string]any{"by": by.Head})
	}
}

// opened is a new change's first state, checked against the machine.
func (w *writer) opened(c *Change, to string) {
	if w.err == nil && !CanMove("", to) {
		w.err = &ErrTransition{"", to}
		return
	}
	c.State = to
}

// final reports whether state is one nothing moves out of.
func final(state string) bool { return slices.Contains(FinalStates, state) }
