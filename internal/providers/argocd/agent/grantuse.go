package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

// A new change can be registered before the core knows that the version it replaces was applied, or while Argo CD still applies
// it. The core then keeps the older version's token and asks this agent, in the answer to the granted report, whether the version
// is in use. The live objects say so: every object that the plugin rendered carries the digest of its tree.

// refusesInUse is whether err is the refusal of a core from before the in_use field, which takes no field it does not know.
func refusesInUse(err error) bool {
	var ae *client.APIError
	return errors.As(err, &ae) && ae.Status == 400 && strings.Contains(ae.Message, "unknown field") && strings.Contains(ae.Message, "in_use")
}

// usesOf is, for each of the asked changes, whether a live object carries its tree. A change is left out when that cannot be
// said: it is not in the verified feed, or a kind could not be listed in one of its namespaces (the error says which). An answer
// from a part of the objects could take the grant from a version that runs. A Namespace that the change renders counts like its other
// objects: the grant lists it too (nsgrant.go), and it can be all that the change has, or all that its sync has written so far.
func (a *Agent) usesOf(ctx context.Context, claims []*token.Claims, asked []string) (map[string]bool, error) {
	type seen struct {
		trees map[string]bool
		err   error
	}
	namespaces := map[string]seen{} // each listed once, for all the changes
	own := map[string]seen{}        // the Namespaces themselves, each read once
	out := map[string]bool{}
	var errs []error
	for _, c := range claims {
		tree := trimSHA(c.Subjects.TreeRoot)
		if !slices.Contains(asked, c.Subject) || tree == "" {
			continue
		}
		used, known := false, true
		for _, o := range c.Objects {
			from, look, name := namespaces, a.liveTrees, o.Namespace
			if n := namespaceOf(o); n != "" {
				from, look, name = own, a.namespaceTree, n
			}
			if name == "" {
				continue
			}
			ns, ok := from[name]
			if !ok {
				ns.trees, ns.err = look(ctx, name)
				from[name] = ns
				if ns.err != nil {
					errs = append(errs, fmt.Errorf("looking for the superseded changes that are in use: %w", ns.err))
				}
			}
			known = known && ns.err == nil
			used = used || ns.trees[tree]
		}
		if known {
			out[c.Subject] = used
		}
	}
	return out, errors.Join(errs...)
}

// namespaceTree is the tree that the live Namespace ns was rendered in; none when it is not there or has no stamp.
func (a *Agent) namespaceTree(ctx context.Context, ns string) (map[string]bool, error) {
	o, err := a.kube.GetNamespace(ctx, ns)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the Namespace %s: %w", ns, err)
	}
	if a.cfg.Product.Active() {
		o = normaliseStamp(o, a.cfg.Product)
	}
	if t := trimSHA(o.Annotations[AnnTree]); t != "" {
		return map[string]bool{t: true}, nil
	}
	return nil, nil
}

// liveTrees are the trees that the live objects of namespace ns were rendered in. An object that a controller made is left out: it
// can carry a copy of its owner's annotations from an earlier version (an old ReplicaSet does). So is the gate's own wait Job, which
// runs before anything of its change is applied.
func (a *Agent) liveTrees(ctx context.Context, ns string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, r := range a.cfg.Resources {
		objs, err := a.listObjects(ctx, r, ns)
		if err != nil {
			return nil, fmt.Errorf("listing %s in %s: %w", r.Plural, ns, err)
		}
		for _, o := range objs {
			if t := trimSHA(o.Annotations[AnnTree]); t != "" && !o.Owned && !isWaitJob(o, a.cfg.Wait) {
				out[t] = true
			}
		}
	}
	return out, nil
}
