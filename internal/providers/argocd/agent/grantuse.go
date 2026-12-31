package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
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

// objectKey names a live object. The version is left out: one object can be served in several.
type objectKey struct{ group, kind, namespace, name string }

func objectKeyOf(apiVersion, kind, namespace, name string) objectKey {
	group, _, ok := strings.Cut(apiVersion, "/")
	if !ok {
		group = "" // the core group: the version alone
	}
	return objectKey{group, kind, namespace, name}
}

// live is what one look at the cluster found: the trees that the objects were rendered in, and the objects that were looked at.
type live struct {
	trees   map[string]bool
	objects map[objectKey]bool
}

// usesOf is, for each of the asked changes, whether a live object carries its tree. A change is left out when that cannot be
// said: it is not in the verified feed, no stamp was found and a kind could not be listed in one of its namespaces (the error says
// which), or a sync wrote, or can have written, objects of the change that the agent does not look at (unseen). A wrong false could take the grant from a
// version that runs. A Namespace that the change renders counts like its other objects: the grant lists it too (nsgrant.go), and it
// can be all that the change has, or all that its sync has written so far.
func (a *Agent) usesOf(ctx context.Context, claims []*token.Claims, asked []string) (map[string]bool, error) {
	type seen struct {
		live
		err error
	}
	var errs []error
	// Before the objects: what a sync had written by now, the look that follows finds.
	apps, _, appsErr := a.kube.ListApplications(ctx)
	if appsErr != nil {
		appsErr = fmt.Errorf("listing the Applications, to see what their syncs wrote: %w", appsErr)
		errs = append(errs, appsErr)
	}
	namespaces := map[string]seen{} // each listed once, for all the changes
	own := map[string]seen{}        // the Namespaces themselves, each read once
	out := map[string]bool{}
	for _, c := range claims {
		tree := trimSHA(c.Subjects.TreeRoot)
		if !slices.Contains(asked, c.Subject) || tree == "" {
			continue
		}
		used, known, looked := false, appsErr == nil, map[objectKey]bool{}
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
				ns.live, ns.err = look(ctx, name)
				from[name] = ns
				if ns.err != nil {
					errs = append(errs, fmt.Errorf("looking for the superseded changes that are in use: %w", ns.err))
				}
			}
			known = known && ns.err == nil
			used = used || ns.trees[tree]
			maps.Copy(looked, ns.objects)
		}
		if used || (known && !a.unseen(apps, c, looked)) {
			out[c.Subject] = used
		}
	}
	return out, errors.Join(errs...)
}

// unseen is whether the last sync of one of apps can be c's although no object that was looked at says so: it wrote objects of c, and
// all of those are of kinds that the agent does not look at (a Secret, a ClusterRole, a custom resource). When it also wrote one that
// was looked at, that one would carry c's tree, so the sync was another version's.
//
// Argo CD saves what a step of a sync wrote after the step, so a sync of c's Application that still runs can have written more than
// it says. Until it names an object that was looked at, it can be c's too, when c has objects that the agent does not look at.
func (a *Agent) unseen(apps []Application, c *token.Claims, looked map[objectKey]bool) bool {
	mine, hidden := map[objectKey]bool{}, false
	for _, o := range c.Objects {
		mine[objectKeyOf(o.APIVersion, o.Kind, o.Namespace, o.Name)] = true
		hidden = hidden || !a.looksAt(o)
	}
	for _, app := range apps {
		if app.Op == nil {
			continue
		}
		wrote, seen := false, false
		for _, r := range app.Op.Resources {
			k := objectKey{r.Group, r.Kind, r.Namespace, r.Name}
			anywhere := objectKey{r.Group, r.Kind, "", r.Name} // a cluster-scoped object: Argo CD can name the destination's namespace
			if r.Status != "Synced" || !mine[k] && !mine[anywhere] {
				continue
			}
			wrote, seen = true, seen || looked[k] || looked[anywhere]
		}
		if !seen && (wrote || hidden && !Terminal(app.Op.Phase) && a.canApply(app, c)) {
			return true
		}
	}
	return false
}

// canApply is whether app can be the Application that applies c: it has the app's name, or it deploys to a namespace of c. Too many
// cost a wait; one that is missed can cost a version that runs its grant.
func (a *Agent) canApply(app Application, c *token.Claims) bool {
	return a.attributedApp(app) == c.Target.App ||
		app.DestNS != "" && slices.ContainsFunc(c.Objects, func(o token.Object) bool { return o.Namespace == app.DestNS || namespaceOf(o) == app.DestNS })
}

// looksAt is whether usesOf finds o when it is live: a Namespace, or an object in a namespace of a kind that is listed. A kind whose
// plural is not the regular one counts as not looked at.
func (a *Agent) looksAt(o token.Object) bool {
	if namespaceOf(o) != "" {
		return true
	}
	k, plural := objectKeyOf(o.APIVersion, o.Kind, "", ""), strings.ToLower(o.Kind)
	switch {
	case strings.HasSuffix(plural, "y"):
		plural = strings.TrimSuffix(plural, "y") + "ies"
	case strings.HasSuffix(plural, "s"):
		plural += "es"
	default:
		plural += "s"
	}
	return o.Namespace != "" && slices.ContainsFunc(a.cfg.Resources, func(r Resource) bool { return r.Group == k.group && r.Plural == plural })
}

// namespaceTree is the live Namespace ns and the tree it was rendered in; nothing when it is not there, no tree when it has no stamp.
func (a *Agent) namespaceTree(ctx context.Context, ns string) (live, error) {
	o, err := a.kube.GetNamespace(ctx, ns)
	if errors.Is(err, ErrNotFound) {
		return live{}, nil
	}
	if err != nil {
		return live{}, fmt.Errorf("reading the Namespace %s: %w", ns, err)
	}
	if a.cfg.Product.Active() {
		o = normaliseStamp(o, a.cfg.Product)
	}
	out := live{trees: map[string]bool{}, objects: map[objectKey]bool{{kind: "Namespace", name: ns}: true}}
	if t := trimSHA(o.Annotations[AnnTree]); t != "" {
		out.trees[t] = true
	}
	return out, nil
}

// liveTrees are the live objects of namespace ns and the trees they were rendered in. An object that a controller made is left out: it
// can carry a copy of its owner's annotations from an earlier version (an old ReplicaSet does). So is the gate's own wait Job, which
// runs before anything of its change is applied. With an error it is what the kinds that could be listed hold: a stamp among them
// still says that a version is in use.
func (a *Agent) liveTrees(ctx context.Context, ns string) (live, error) {
	out := live{trees: map[string]bool{}, objects: map[objectKey]bool{}}
	var errs []error
	for _, r := range a.cfg.Resources {
		objs, err := a.listObjects(ctx, r, ns)
		if err != nil {
			errs = append(errs, fmt.Errorf("listing %s in %s: %w", r.Plural, ns, err))
			continue
		}
		for _, o := range objs {
			if o.Owned || isWaitJob(o, a.cfg.Wait) {
				continue
			}
			out.objects[objectKeyOf(o.APIVersion, o.Kind, ns, o.Name)] = true
			if t := trimSHA(o.Annotations[AnnTree]); t != "" {
				out.trees[t] = true
			}
		}
	}
	return out, errors.Join(errs...)
}
