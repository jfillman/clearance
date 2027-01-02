package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/jfillman/clearance/internal/token"
)

// Without the list of the protected namespaces nobody can say which clearances fit (grantenv.go), so a grant pass writes no grant, adds
// no entry, moves no active label and renews no expiry. It still takes away what the feed, read and verified in the same pass, no
// longer has: a revocation does not wait for the list. Nothing takes the place of what goes. The grants that stay run out at their expiry.

// noteUnlisted says in the log that the protected namespaces cannot be listed, once until they can be again. Only the grant pass calls it.
func (a *Agent) noteUnlisted(err error) {
	switch {
	case err != nil && !a.unlisted:
		a.log.Warn("no new grants until the protected namespaces can be listed, and the existing ones run out at their expiry: "+
			"the agent's service account needs the verb list on namespaces in the whole cluster", "err", err)
	case err == nil && a.unlisted:
		a.log.Info("the protected namespaces can be listed again: grants are written as before")
	}
	a.unlisted = err != nil
}

// withdrawGone takes out of the grants in the cluster, of each API group, every change that is not among claims, the clearances of the feed
// that this pass verified: its own grant, its entry in spec.carried (a Namespace's entry is one too), and its objects in a merged
// grant. Everything else stays as it is.
func (a *Agent) withdrawGone(ctx context.Context, claims []*token.Claims, have []Grant) error {
	w := &withdrawal{a: a, claims: claims, live: map[string]bool{}}
	for _, c := range claims {
		w.live[c.Subject] = true
	}
	err := w.from(ctx, a.kube, have)
	if a.mirror == nil {
		return err
	}
	mhave, lerr := a.mirror.ListGrants(ctx)
	if lerr != nil {
		return errors.Join(err, fmt.Errorf("listing the mirrored group's grants (nothing is taken out of them this pass): %w", lerr))
	}
	if merr := w.from(ctx, a.mirror, mhave); merr != nil {
		err = errors.Join(err, fmt.Errorf("the mirrored group: %w", merr))
	}
	return err
}

type withdrawal struct {
	a      *Agent
	claims []*token.Claims
	live   map[string]bool // the changes of claims

	looked  bool // for the Applications
	classes []appClass
}

func (w *withdrawal) from(ctx context.Context, k GrantStore, have []Grant) error {
	var errs []error
	for _, g := range have {
		merged := g.Name == MergedGrantName
		if !merged && !w.live[g.Name] {
			if err := k.DeleteGrant(ctx, g.Namespace, g.Name); err != nil {
				errs = append(errs, fmt.Errorf("removing grant %s: %w", gkey(g), err))
				continue
			}
			w.a.log.Info("grant removed", "grant", gkey(g))
			continue
		}
		less := g
		less.Spec.Carried = nil
		for _, c := range g.Spec.Carried {
			if w.live[c.Change] {
				less.Spec.Carried = append(less.Spec.Carried, c)
			}
		}
		if merged {
			less.Spec.Objects = w.mergedObjects(ctx, g)
		}
		if len(less.Spec.Carried) == len(g.Spec.Carried) && len(less.Spec.Objects) == len(g.Spec.Objects) {
			continue
		}
		if err := k.UpdateGrant(ctx, less, g); err != nil {
			errs = append(errs, fmt.Errorf("taking the changes that are gone out of grant %s: %w", gkey(g), err))
			continue
		}
		w.a.log.Info("changes that left the feed taken out of the grant", "grant", gkey(g))
	}
	return errors.Join(errs...)
}

// mergedObjects are the objects of the merged grant g that a clearance in the feed still has. An object there names the Application that
// owns it and not the change, so it stays while a clearance for that Application and its environment lists it (liveHeld). When that is not
// known for an owner (the Applications or the environment cannot be read, or the Application is gone; for an object without an owner: of any
// Application), any clearance that lists the object in this namespace at this hash keeps it.
func (w *withdrawal) mergedObjects(ctx context.Context, g Grant) map[string]GrantObject {
	if !w.looked && w.a.cfg.OptIn.Enabled {
		w.looked = true
		if view, err := w.a.optInView(ctx); err != nil {
			w.a.log.Info("the Applications cannot be read: an object of a merged grant stays while any clearance in the feed lists it", "err", err)
		} else {
			w.classes = view.classes
		}
	}
	known, all := map[string]bool{}, len(w.classes) > 0
	for _, c := range w.classes {
		known[c.key()] = c.envErr == nil && c.env != ""
		all = all && known[c.key()]
	}
	known[""] = all // an object without an owner can be any Application's
	byOwner := w.a.liveHeld(g, g.Namespace, w.claims, w.classes).Spec.Objects
	type at struct{ key, rendered string }
	listed := map[at]bool{}
	for _, c := range w.claims {
		for _, o := range objectsIn(c, g.Namespace) {
			listed[at{keyOf(o), o.Rendered}] = true
		}
	}
	out := map[string]GrantObject{}
	for k, o := range g.Spec.Objects {
		_, keep := byOwner[k]
		if !known[o.App] {
			keep = listed[at{k, o.Rendered}]
		}
		if keep {
			out[k] = o
		}
	}
	return out
}
