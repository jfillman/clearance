package collector

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/providers/observe-k8s/auditpolicy"
)

// DetailHold is how long one undetailed write keeps its namespace among the DetailGaps.
const DetailHold = time.Hour

// detailTimeout bounds one read of the policy mirror by JudgeDetail, which the start waits for.
const detailTimeout = 5 * time.Second

// DetailGap is a namespace of Config.DetailNS whose writes are, or would be, recorded without their content: who and when
// are known, and what changed is not.
type DetailGap struct {
	Namespace string
	// LastWrite is when the newest undetailed write there reached the collector; zero: none within DetailHold.
	LastWrite time.Time
	// Mirror: the mirrored audit policy would not record the namespace's writes with their content.
	Mirror bool
}

func (g DetailGap) why() string {
	switch {
	case g.Mirror && !g.LastWrite.IsZero():
		return "the policy mirror would not record them, and writes arrived without it"
	case g.Mirror:
		return "the policy mirror would not record them"
	}
	return "writes arrived without it"
}

// detailState is what JudgeDetail keeps between its passes. Collector.mu guards mirror; the rest is JudgeDetail's alone.
type detailState struct {
	mirror map[string]bool // the namespaces the mirror misses, as of its last good read
	read   bool            // the mirror was read and judged at least once
	noted  bool            // that it was not yet is logged
	open   map[string]bool // the namespaces whose gap is logged
}

// DetailGaps is what is known now, by namespace: from the events, which is proof, and from the last good read of the policy
// mirror, which is early. It reads only memory: JudgeDetail is what asks the API.
func (c *Collector) DetailGaps(now time.Time) []DetailGap {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []DetailGap
	for _, ns := range c.cfg.DetailNS {
		g := DetailGap{Namespace: ns, Mirror: c.detail.mirror[ns]}
		if last, ok := c.meta.Undetailed[ns]; ok && now.Sub(last) < DetailHold {
			g.LastWrite = last
		}
		if g.Mirror || !g.LastWrite.IsZero() {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b DetailGap) int { return strings.Compare(a.Namespace, b.Namespace) })
	return out
}

// JudgeDetail is one pass over the audit detail: it reads the policy mirror, when there is one, and logs each namespace's gap
// when it opens and when it closes. It is called once before the metrics are served, so that a restart does not show an open
// gap as closed, and then on the health interval; one call at a time. A read that fails leaves the last answer as it was: the
// audit-policy-mirror check reports it, and it must not look like a repair.
func (c *Collector) JudgeDetail(ctx context.Context) {
	if len(c.cfg.DetailNS) == 0 {
		return
	}
	log, d := c.cfg.Log, &c.detail
	if c.cfg.PolicyCM != "" && c.d.Kube != nil && c.d.PolicyDetail != nil {
		missing, err := c.mirrorMisses(ctx)
		switch {
		case err == nil:
			c.mu.Lock()
			d.mirror = missing
			c.mu.Unlock()
			d.read = true
		case !d.read && !d.noted:
			d.noted = true
			log.Warn("no answer from the audit policy mirror yet: until it is read, only writes that arrive without their content show a namespace the audit policy misses",
				"mirror", c.cfg.PolicyCM, "err", err)
		}
	}
	open := map[string]bool{}
	for _, g := range c.DetailGaps(c.cfg.Now()) {
		open[g.Namespace] = true
		if !d.open[g.Namespace] {
			log.Warn("the audit policy does not record this namespace's writes with their content: who and when are recorded, what changed is not",
				"namespace", g.Namespace, "why", g.why(),
				"fix", "observe-k8s policy render --namespaces "+strings.Join(c.cfg.DetailNS, ",")+" (add any other namespace the policy already lists), then replace the policy on the API server and its mirror")
		}
	}
	for ns := range d.open {
		if !open[ns] {
			log.Info("the audit detail gap is over: the policy mirror, if there is one, covers the namespace, and no write arrived without its content in the last "+
				DetailHold.String(), "namespace", ns)
		}
	}
	d.open = open
}

// mirrorMisses reads the policy mirror and names the namespaces it misses.
func (c *Collector) mirrorMisses(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.detailTimeout)
	defer cancel()
	raw, err := c.policyMirror(ctx)
	if err != nil {
		return nil, err
	}
	missing, err := c.d.PolicyDetail(raw, c.cfg.DetailNS)
	if err != nil {
		return nil, fmt.Errorf("the policy mirror does not parse: %w", err)
	}
	out := map[string]bool{}
	for _, ns := range missing {
		out[ns] = true
	}
	return out, nil
}

func (c *Collector) detailNS(ns string) bool { return slices.Contains(c.cfg.DetailNS, ns) }

// undetailed: a write that landed in a namespace of Config.DetailNS and was recorded below Request, so without its object.
// Not one: a subresource write (the audit policy keeps those at Metadata on purpose), a Secret (which must be), a kind the shipped
// policy drops (auditpolicy.Dropped: a policy that keeps it at Metadata is no worse), a refused write and a dry run (nothing
// changed). write() takes only the ResponseComplete stage, so a write audited at several stages is one.
//
// The event's own level decides, not its bodies: a delete or a patch recorded at Request may have none. Only an event with
// no level is judged by them. A source that makes the level up from the bodies (Config.LevelInferred) says nothing about a
// delete, which is then not counted.
func (c *Collector) undetailed(ev *auditEvent) bool {
	ref := ev.ObjectRef
	if !ev.write() || ref.Resource == "" || ref.Resource == "secrets" || ref.Subresource != "" || !c.detailNS(ref.Namespace) ||
		auditpolicy.Dropped(ref.APIGroup, ref.Resource) || ev.dryRunAll() {
		return false
	}
	if code := ev.ResponseStatus.Code; code != 0 && (code < 200 || code > 299) { // as the pipeline reads success
		return false
	}
	if c.cfg.LevelInferred && (ev.Verb == "delete" || ev.Verb == "deletecollection") {
		return false
	}
	switch ev.Level {
	case "Request", "RequestResponse":
		return false
	case "":
		return (len(ev.RequestObject) == 0 || string(ev.RequestObject) == "null") && ev.marked() == nil
	}
	return true
}

// undetailedAfter is the last undetailed write per namespace once b is committed. Entries past DetailHold are dropped, and
// so are those of a namespace no longer configured.
func (c *Collector) undetailedAfter(b *batch, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, m := range []map[string]time.Time{c.meta.Undetailed, b.undetailedAt} {
		for ns, t := range m {
			if c.detailNS(ns) && now.Sub(t) < DetailHold && t.After(out[ns]) {
				out[ns] = t
			}
		}
	}
	return out
}
