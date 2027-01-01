package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// A Namespace that a change renders is a cluster-scoped object, and the clearance-protected-namespace policy looks for it in the
// active grant of the Namespace itself. The change that renders it need not have anything else there: one app can own the Namespace
// that another runs in. So its entry goes in after the grants are built, whatever they were built from (per change or merged):
//
//   - the active grant is the change's own: the entry is one of its objects;
//   - another grant is active: that one carries the entry. A change with the Namespace alone never becomes the active grant beside
//     another change's objects, since every move of the active label is a moment without one;
//   - no grant at all, and the namespace is protected: the newest such change gets one, active, with only this entry.
//
// Nothing is written for a namespace that is not protected and that no change has objects in: no policy asks for it there.

// maxNamespaceCarried is how many of an active grant's MaxCarried trees may be there only for the Namespace.
const maxNamespaceCarried = MaxCarried / 2

// namespaceOf is the name of the Namespace that o is ("" when it is something else).
func namespaceOf(o token.Object) string {
	if o.APIVersion == "v1" && o.Kind == "Namespace" {
		return o.Name
	}
	return ""
}

func namespaceKey(ns string) string { return GrantKey("", "Namespace", ns) }

type nsClaim struct {
	c *token.Claims
	o token.Object
}

func (n nsClaim) entry() GrantObject {
	return GrantObject{Rendered: n.o.Rendered, Changed: n.o.Changed}
}

func (n nsClaim) expiresAt() string { return time.Unix(n.c.Expires, 0).UTC().Format(time.RFC3339) }

// alone is a carried tree with the Namespace only.
func (n nsClaim) alone(key string) CarriedTree {
	return CarriedTree{Change: n.c.Subject, Tree: n.c.Subjects.TreeRoot, ExpiresAt: n.expiresAt(), Objects: map[string]GrantObject{key: n.entry()}}
}

// withNamespaces is want with the entries of the Namespaces that the live changes of claims render. protected lists the protected
// namespaces; it is asked only when a Namespace has no grant. An error leaves the grants as they are: without the answer, a grant that
// is there for the Namespace alone would be removed.
func withNamespaces(want []Grant, claims []*token.Claims, now time.Time, protected func() (map[string]map[string]string, error)) ([]Grant, error) {
	byNS := map[string][]nsClaim{}
	live := append([]*token.Claims(nil), claims...)
	newestFirst(live)
	for _, c := range live {
		if !time.Unix(c.Expires, 0).After(now) {
			continue
		}
		for _, o := range c.Objects {
			if ns := namespaceOf(o); ns != "" {
				byNS[ns] = append(byNS[ns], nsClaim{c, o})
			}
		}
	}
	out := make([]Grant, 0, len(want))
	has := map[string]bool{} // the namespaces that have a grant, active or not
	for _, g := range want {
		has[g.Namespace] = true
		if g.Active() {
			g = withNamespace(g, byNS[g.Namespace])
		}
		out = append(out, g)
	}
	var prot map[string]map[string]string
	for ns, cs := range byNS {
		if has[ns] {
			continue
		}
		if prot == nil {
			p, err := protected()
			if err != nil {
				return nil, fmt.Errorf("listing the protected namespaces (the grants stay as they are): %w", err)
			}
			if prot = p; prot == nil {
				prot = map[string]map[string]string{}
			}
		}
		if _, ok := prot[ns]; !ok {
			continue
		}
		c := cs[0].c
		g := newGrant(c, ns)
		g.Labels[LabelActive] = "true"
		out = append(out, withNamespace(g, cs))
	}
	sortGrants(out)
	return out, nil
}

// withNamespace is the active grant g with an entry of its Namespace for each hash that one of cs (newest first) renders it at. What g
// says about the Namespace is replaced: a merged grant that was kept can still carry an entry of a change that is gone.
func withNamespace(g Grant, cs []nsClaim) Grant {
	key := namespaceKey(g.Namespace)
	objects := make(map[string]GrantObject, len(g.Spec.Objects)+1)
	for k, o := range g.Spec.Objects {
		if k != key {
			objects[k] = o
		}
	}
	g.Spec.Objects = objects
	var trees []CarriedTree
	for _, t := range g.Spec.Carried {
		if _, ok := t.Objects[key]; ok {
			rest := map[string]GrantObject{}
			for k, o := range t.Objects {
				if k != key {
					rest[k] = o
				}
			}
			if len(rest) == 0 {
				continue
			}
			t.Objects = rest
		}
		trees = append(trees, t)
	}
	listed := map[string]bool{} // the hashes the grant lists the Namespace at
	for _, n := range cs {
		if g.Labels[LabelMerged] != "true" && n.c.Subject == g.Name {
			g.Spec.Objects[key], listed[n.o.Rendered] = n.entry(), true
		}
	}
	var alone []CarriedTree
	by := map[string]int{} // the hashes that a tree of alone lists it at
	for _, n := range cs {
		if listed[n.o.Rendered] {
			// The change that expires last carries it: with no feed to read, the agent only takes out what has expired.
			if i, ok := by[n.o.Rendered]; ok && n.expiresAt() > alone[i].ExpiresAt {
				alone[i] = n.alone(key)
			}
			continue
		}
		at := -1
		for i, t := range trees {
			if t.Change == n.c.Subject {
				at = i
			}
		}
		switch {
		case at >= 0:
			obj := make(map[string]GrantObject, len(trees[at].Objects)+1)
			for k, o := range trees[at].Objects {
				obj[k] = o
			}
			obj[key] = n.entry()
			trees[at].Objects = obj
		case len(alone) < maxNamespaceCarried:
			by[n.o.Rendered] = len(alone)
			alone = append(alone, n.alone(key))
		default:
			continue
		}
		listed[n.o.Rendered] = true
	}
	// First, so that the limit takes the last of the others (the oldest that do not run) and never these.
	trees = append(alone, trees...)
	if len(trees) > MaxCarried {
		trees = trees[:MaxCarried]
	}
	g.Spec.Carried = trees
	return g
}

// reconcileAll is reconcile with the Namespaces' entries in the grants.
func (a *Agent) reconcileAll(ctx context.Context, claims []*token.Claims, want, have []Grant) error {
	all, err := withNamespaces(want, claims, a.now(), func() (map[string]map[string]string, error) { return a.kube.ProtectedNamespaces(ctx) })
	if err != nil {
		return err
	}
	return a.reconcile(ctx, all, have)
}
