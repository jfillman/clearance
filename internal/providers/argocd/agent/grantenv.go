package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

// A protected namespace takes a grant only from a clearance that fits it: one for an environment that the core protects, and for the
// namespace's own environment where its label names one. The core decides over the environment that the change names, and does not know the
// namespaces; the agent knows both. What does not fit is taken out of the clearances before any grant is built from them, so it is
// in no grant of the namespace: not as the active one, not as a carried tree, not in a merged grant and not as the Namespace's
// entry. A grant that is there already from such a clearance goes in the same pass, like that of a revoked one.

// ResultNotFitting is the result of the record about a clearance that gives no grant in a protected namespace.
const ResultNotFitting = "no grant: the clearance does not fit the protected namespace"

// onceNotFitting starts the Once fingerprints of these records.
const onceNotFitting = "not-fitting|"

// notFitting is a clearance and the protected namespaces that take no grant from it.
type notFitting struct {
	c          *token.Claims // as the feed has it
	namespaces []string      // sorted
	why        []string      // for each of them
}

// touches is whether o is the Namespace ns or is in it.
func touches(o token.Object, ns string) bool { return o.Namespace == ns || namespaceOf(o) == ns }

// protectedOf are the protected namespaces that an object of c is in, or is, sorted.
func protectedOf(c *token.Claims, protected map[string]map[string]string) []string {
	var out []string
	for _, o := range c.Objects {
		for _, ns := range []string{o.Namespace, namespaceOf(o)} {
			if _, ok := protected[ns]; ok && !slices.Contains(out, ns) {
				out = append(out, ns)
			}
		}
	}
	slices.Sort(out)
	return out
}

// fitting is claims without the objects that a protected namespace takes no grant for, and the clearances that lost some because they do
// not fit. core is what coreProtects read: a clearance that it has no answer for keeps the grants that it has in have, and gets no new
// one. The claims themselves are not changed: what is said to the core is about all that a change has.
func fitting(claims []*token.Claims, protected map[string]map[string]string, core map[string]bool, have []Grant) (fit []*token.Claims, not []notFitting) {
	for _, c := range claims {
		n := notFitting{c: c}
		var without []string // the namespaces that take no grant from c
		for _, ns := range protectedOf(c, protected) {
			why, open := unfit(c, protected[ns], core)
			if why != "" {
				n.namespaces, n.why = append(n.namespaces, ns), append(n.why, "namespace "+ns+": "+why)
			}
			if why != "" || open && !grantedIn(have, c, ns) {
				without = append(without, ns)
			}
		}
		if len(n.namespaces) > 0 {
			not = append(not, n)
		}
		if len(without) == 0 {
			fit = append(fit, c)
			continue
		}
		rest := *c
		rest.Objects = nil
		for _, o := range c.Objects {
			if !slices.ContainsFunc(without, func(ns string) bool { return touches(o, ns) }) {
				rest.Objects = append(rest.Objects, o)
			}
		}
		if len(rest.Objects) > 0 {
			fit = append(fit, &rest)
		}
	}
	return fit, not
}

// unfit is why a protected namespace with these labels takes no grant from c ("" when it does), and open is whether that depends on an
// answer that core does not have. Without an environment label no environment is compared: the agent's own is only a default, and nobody
// said that it is this namespace's (noteUnlabelled warns). The core takes only lower case for an environment and a label can have either,
// so the case does not count.
func unfit(c *token.Claims, labels map[string]string, core map[string]bool) (why string, open bool) {
	if env := labels[LabelEnvironment]; env != "" && !strings.EqualFold(c.Target.Env, env) {
		return fmt.Sprintf("the clearance is for environment %q and the namespace's label says %q", c.Target.Env, env), false
	}
	if c.Tier != 0 {
		return "", false
	}
	protects, known := core[c.Subject]
	if known && !protects {
		return fmt.Sprintf("the core cleared the change without a check, because it does not protect %s/%s for app %s",
			c.Target.Cluster, c.Target.Env, c.Target.App), false
	}
	return "", !known
}

// noteUnlabelled warns about each protected namespace that does not say its environment: once, and again when a label that was there has
// gone. Only the grant pass calls it.
func (a *Agent) noteUnlabelled(protected map[string]map[string]string) {
	now := map[string]bool{}
	for _, ns := range slices.Sorted(maps.Keys(protected)) {
		if protected[ns][LabelEnvironment] != "" {
			continue
		}
		now[ns] = true
		if !a.unlabelled[ns] {
			a.log.Warn("a protected namespace has no environment label: it takes grants from clearances for every environment that the core protects",
				"namespace", ns, "label", LabelEnvironment)
		}
	}
	a.unlabelled = now
}

// reportNotFitting logs each clearance of not and tells the core, once for as long as it lasts: a deploy.exception that names the
// change. Its kind is attempted-refused, which leaves the change's state as it is: nothing landed through this. What runs already and
// is now in no grant is the exception scan's to report. What was said about a change that has no answer now (coreProtects) stays said.
func (a *Agent) reportNotFitting(ctx context.Context, not []notFitting) error {
	var errs []error
	now := map[string]bool{}
	for _, n := range not {
		fp := onceNotFitting + n.c.Subject + "|" + strings.Join(n.namespaces, ",")
		now[fp] = true
		a.mu.Lock()
		_, done := a.st.Once[fp]
		a.mu.Unlock()
		if done {
			continue
		}
		why := strings.Join(n.why, "; ")
		a.log.Warn("no grant from a clearance that does not fit the protected namespace", "change", n.c.Subject, "app", n.c.Target.App,
			"environment", n.c.Target.Env, "namespaces", n.namespaces, "why", why)
		if err := a.postNotFitting(ctx, n, why); err != nil {
			errs = append(errs, fmt.Errorf("posting deploy.exception for change %s, which gets no grant: %w", n.c.Subject, err))
			continue
		}
		a.mu.Lock()
		a.st.Once[fp] = a.now().UTC().Format(time.RFC3339)
		err := a.saveLocked(ctx)
		a.mu.Unlock()
		errs = append(errs, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	gone := false
	for fp := range a.st.Once {
		change, _, _ := strings.Cut(strings.TrimPrefix(fp, onceNotFitting), "|")
		if _, open := a.unanswered[change]; strings.HasPrefix(fp, onceNotFitting) && !now[fp] && !open {
			delete(a.st.Once, fp)
			gone = true
		}
	}
	if gone {
		errs = append(errs, a.saveLocked(ctx))
	}
	return errors.Join(errs...)
}

func (a *Agent) postNotFitting(ctx context.Context, n notFitting, why string) error {
	var objs []map[string]any
	for _, o := range n.c.Objects {
		if !slices.ContainsFunc(n.namespaces, func(ns string) bool { return touches(o, ns) }) {
			continue
		}
		ref := map[string]any{"apiVersion": o.APIVersion, "kind": o.Kind, "name": o.Name}
		if o.Namespace != "" {
			ref["namespace"] = o.Namespace
		}
		objs = append(objs, ref)
	}
	actor := n.c.Provenance.Proposer
	if actor == "" {
		actor = SourceName
	}
	target := "namespace/" + n.namespaces[0]
	if len(n.namespaces) > 1 {
		target = fmt.Sprintf("%d namespaces", len(n.namespaces))
	}
	_, err := a.core.Record(ctx, &client.RecordRequest{Kind: "deploy.exception", Record: client.ProviderEvent{
		Principal: client.String(SourceName),
		Target:    client.String(target),
		App:       client.String(n.c.Target.App),
		Result:    client.String(ResultNotFitting),
		// The change's own destination: the core ties a report to a change only when the two agree.
		Destination: map[string]any{"cluster": n.c.Target.Cluster, "environment": n.c.Target.Env},
		Change:      map[string]any{"id": n.c.Subject},
		Source:      map[string]any{"provider": a.Provider()},
		Exception: map[string]any{"kind": "attempted-refused", "actor": actor, "objects": objs,
			"detected_at": a.now().UTC().Format(time.RFC3339), "detail": truncate(why, 1000)}}})
	return err
}
