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

// DetailGap is a namespace of Config.DetailNS whose writes are, or would be, recorded without their content: who and when
// are known, and what changed is not.
type DetailGap struct {
	Namespace string
	// LastWrite is when the newest undetailed write there reached the collector; zero: none within DetailHold.
	LastWrite time.Time
	// Mirror: the mirrored audit policy would not record the namespace's writes with their content.
	Mirror bool
}

// DetailGaps is what is known now, by namespace: from the events, which is proof, and from the policy mirror when there is
// one, which is early. With an error the mirror was not judged, and the gaps are those the events show.
func (c *Collector) DetailGaps(ctx context.Context, now time.Time) ([]DetailGap, error) {
	by := map[string]*DetailGap{}
	at := func(ns string) *DetailGap {
		if by[ns] == nil {
			by[ns] = &DetailGap{Namespace: ns}
		}
		return by[ns]
	}
	c.mu.Lock()
	for ns, last := range c.meta.Undetailed {
		if c.detailNS(ns) && now.Sub(last) < DetailHold {
			at(ns).LastWrite = last
		}
	}
	c.mu.Unlock()
	var err error
	if c.cfg.PolicyCM != "" && c.d.Kube != nil && c.d.PolicyDetail != nil && len(c.cfg.DetailNS) > 0 {
		var raw []byte
		if raw, err = c.policyMirror(ctx); err == nil {
			var missing []string
			if missing, err = c.d.PolicyDetail(raw, c.cfg.DetailNS); err != nil {
				err = fmt.Errorf("the policy mirror does not parse: %w", err)
			}
			for _, ns := range missing {
				at(ns).Mirror = true
			}
		}
	}
	out := make([]DetailGap, 0, len(by))
	for _, g := range by {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b DetailGap) int { return strings.Compare(a.Namespace, b.Namespace) })
	return out, err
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
