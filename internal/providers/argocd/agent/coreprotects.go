package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/jfillman/clearance/internal/token"
)

// Whether the core protects the environment of a change (grantenv.go) is not in the token. Outside the environments that it protects the
// core clears every change at tier 0, so a clearance at tier 1 or more says it. At tier 0 it can be either, and the agent reads the change's
// stored answer, `protected` of GET /v1/clearances/{id}: what the core worked out when it judged the change. A cleared change is not
// judged again and its token keeps its nonce, so one answer does for as long as the agent runs.
//
// The answer is not signed, as the feed is. It only leaves a grant that the signed feed allows, or takes it away.
//
// Without an answer nothing is assumed: the change gets no new grant in the protected namespace, a grant that it has there stays and is
// renewed (grantedIn), and the next pass asks again. Not found is no answer either.

// protectsKey is a clearance: the change, and the nonce of its token.
type protectsKey struct{ change, nonce string }

// protectsReads are the limits of the reads in one grant pass, so that a slow clearance-api does not hold up the other grants.
type protectsReads struct {
	atOnce    int
	each, all time.Duration
}

var defaultProtectsReads = protectsReads{atOnce: 8, each: 3 * time.Second, all: 10 * time.Second}

// errNotAsked is for a change that the pass had no time left to ask about. The next pass asks.
var errNotAsked = errors.New("not asked in this pass")

// coreProtects is, by change, whether the core protects its environment, for each tier 0 clearance that touches a protected namespace and
// fits its label. A change that is not in it has no answer. Only the grant pass calls it.
func (a *Agent) coreProtects(ctx context.Context, claims []*token.Claims, protected map[string]map[string]string) map[string]bool {
	out := map[string]bool{}
	answers, unanswered := map[protectsKey]bool{}, map[string]int{} // what is kept: the clearances that are still in the feed
	var ask []*token.Claims
	for _, c := range claims {
		k := protectsKey{c.Subject, c.Nonce}
		if p, ok := a.protects[k]; ok {
			out[c.Subject], answers[k] = p, p
			continue
		}
		if slices.ContainsFunc(protectedOf(c, protected), func(ns string) bool {
			_, open := unfit(c, protected[ns], nil)
			return open
		}) {
			ask = append(ask, c)
		}
	}
	// Those that were not asked yet first, and the newest of them first. Then those that had no answer, the one that has waited longest
	// first: they do not take the time of the others, and each gets its turn when a pass has no time for all.
	newestFirst(ask)
	slices.SortStableFunc(ask, func(x, y *token.Claims) int {
		return a.unanswered[x.Subject] - a.unanswered[y.Subject]
	})
	a.askings++
	type answer struct {
		protects bool
		err      error
	}
	got := make([]answer, len(ask))
	all, cancel := context.WithTimeout(ctx, a.reads.all)
	defer cancel()
	var g errgroup.Group
	g.SetLimit(a.reads.atOnce)
	for i, c := range ask {
		g.Go(func() error {
			got[i].protects, got[i].err = a.readProtects(all, c.Subject)
			return nil
		})
	}
	_ = g.Wait() // no error: each answer has its own
	var first error
	var which string
	later, failed := 0, 0
	for i, c := range ask {
		switch err := got[i].err; {
		case err == nil:
			out[c.Subject], answers[protectsKey{c.Subject, c.Nonce}] = got[i].protects, got[i].protects
		case errors.Is(err, errNotAsked):
			later++
			unanswered[c.Subject] = a.unanswered[c.Subject]
		default:
			unanswered[c.Subject] = a.askings
			if a.unanswered[c.Subject] == 0 {
				if failed++; failed == 1 {
					first, which = err, c.Subject
				}
			}
		}
	}
	a.protects, a.unanswered = answers, unanswered
	if ctx.Err() != nil {
		return out // the agent stops
	}
	if failed > 0 { // once for each change, and at most one line in a pass
		a.log.Warn("no new grant in a protected namespace from a change that was cleared at tier 0, until clearance-api says whether the core "+
			"protects its environment: the agent must be able to read this path (docs/gate/argo-agent.md, \"A clearance must fit the namespace\")",
			"path", clearancePath(which), "change", which, "changes", failed, "err", first)
	}
	if later > 0 {
		a.log.Info("the next grant pass asks clearance-api about the other changes that were cleared at tier 0", "changes", later)
	}
	return out
}

// readProtects is one read. An answer about another change, or one that does not say it, is an error.
func (a *Agent) readProtects(ctx context.Context, change string) (bool, error) {
	if ctx.Err() != nil {
		return false, errNotAsked
	}
	ctx, cancel := context.WithTimeout(ctx, a.reads.each)
	defer cancel()
	body, err := a.feeds.Clearance(ctx, change)
	if err != nil {
		return false, err
	}
	var c struct {
		ID        string `json:"id"`
		Protected *bool  `json:"protected"`
	}
	if err := json.Unmarshal(body, &c); err != nil {
		return false, fmt.Errorf("the answer is not a change: %w", err)
	}
	if c.ID != change {
		return false, fmt.Errorf("the answer is about change %q", c.ID)
	}
	if c.Protected == nil {
		return false, errors.New("the answer does not say whether the core protects the environment")
	}
	return *c.Protected, nil
}

// grantedIn is whether c has a grant in ns already, among the grants in the cluster: its own, or as a carried tree. A merged grant names the
// Application for its own objects and not the change, so c has one there when the grant lists all its objects at the same hashes. The same holds for
// a change that has only the Namespace there: the active grant lists it once for each hash, for one of the changes that render it so.
func grantedIn(have []Grant, c *token.Claims, ns string) bool {
	objs := objectsIn(c, ns)
	for _, g := range have {
		if g.Namespace != ns {
			continue
		}
		if g.Name == c.Subject || slices.ContainsFunc(g.Spec.Carried, func(t CarriedTree) bool { return t.Change == c.Subject }) {
			return true
		}
		if g.Name == MergedGrantName && len(objs) > 0 &&
			!slices.ContainsFunc(objs, func(o token.Object) bool { return g.Spec.Objects[keyOf(o)].Rendered != o.Rendered }) {
			return true
		}
		if len(objs) == 0 && g.Active() && listsNamespaceOf(g, c) {
			return true
		}
	}
	return false
}

// listsNamespaceOf is whether g lists its Namespace at the hash that c renders it at, for c or for another change.
func listsNamespaceOf(g Grant, c *token.Claims) bool {
	key := namespaceKey(g.Namespace)
	for _, o := range c.Objects {
		if namespaceOf(o) != g.Namespace {
			continue
		}
		at := func(objs map[string]GrantObject) bool { e, ok := objs[key]; return ok && e.Rendered == o.Rendered }
		return at(g.Spec.Objects) || slices.ContainsFunc(g.Spec.Carried, func(t CarriedTree) bool { return at(t.Objects) })
	}
	return false
}
