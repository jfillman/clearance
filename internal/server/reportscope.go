package server

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// Which reports count. A deploy.outcome, deploy.exception or deploy.degraded can change what the gate knows: a change's
// outcome or state, the version its target runs, a token. Its destination is the sender's claim, so the core compares it
// with the clusters the sender may speak for (a provider's `protection` entries, "<principal glob>=<cluster>"):
//
//   - a provider with entries: only the clusters they name for this principal;
//   - a provider without, for a cluster another provider's entries name: none;
//   - a provider without, for a cluster nobody names: counted, as before the rule. New logs a warning that names it.
//
// A report that does not count is recorded as sent, answered 200 (403 when it asks for a gate exemption), and carries `unattached` with the reason: the gate
// changes nothing for it, gives it no break-glass window and no outage policy, and leaves it out of the window's closing record.
//
// A report that may be made for its cluster and names a change of another destination (the gate's check) leaves that change as it
// is, and is a report about its own destination all the same: its window, and an applied tree that ends what ran there.

// actedOn are the kinds of POST /v1/records that can change what the gate knows.
var actedOn = []string{"deploy.outcome", gate.KindException, gate.KindDegraded}

// The reason label of clearance_reports_not_acted_on_total.
const (
	notActedCluster     = "cluster"     // the sender may not speak for the report's cluster
	notActedDestination = "destination" // the report's destination or app is not that of the change it names
)

// scopeWarnEvery is how often the log names one sender and reason again; maxScopeWarned bounds what is remembered.
const (
	scopeWarnEvery = time.Hour
	maxScopeWarned = 1000
)

// notItsCluster is why a report of ev's kind from the principal does not count, "" when it does.
func (s *Server) notItsCluster(prov *Provider, principal string, ev store.Event) string {
	d, _ := ev["destination"].(map[string]any)
	cluster, _ := d["cluster"].(string)
	if len(prov.Protection) > 0 {
		if cluster != "" && prov.mayReportProtection(principal, cluster) {
			return ""
		}
		if cluster == "" {
			return gate.NotTheSendersCluster + "the report names no cluster, and the sender may report only for the clusters of its provider's protection entries: recorded, not acted on"
		}
		return gate.NotTheSendersCluster + "the sender may not report for this cluster (its provider's protection entries do not name it): recorded, not acted on"
	}
	if cluster == "" {
		return ""
	}
	for i := range s.opt.Providers {
		if s.opt.Providers[i].listsProtection(cluster) {
			return gate.NotTheSendersCluster + "the sender may not report for this cluster (another provider's protection entries name it): recorded, not acted on"
		}
	}
	return ""
}

// unscopedReporters are the providers that may report about changes and have no protection entries, sorted: named have kinds that
// name one of the three, anyKind have no kinds and so may write every kind (many never report a deployment).
func unscopedReporters(ps []Provider) (named, anyKind []string) {
	for i := range ps {
		p := &ps[i]
		if len(p.Protection) > 0 || !slices.ContainsFunc(actedOn, p.mayWrite) {
			continue
		}
		if p.Kinds == nil {
			anyKind = append(anyKind, p.Name)
		} else {
			named = append(named, p.Name)
		}
	}
	sort.Strings(named)
	sort.Strings(anyKind)
	return named, anyKind
}

func (s *Server) warnUnscopedReporters() {
	if s.opt.Gate == nil || s.opt.Gate.Config.Off {
		return
	}
	if named, anyKind := unscopedReporters(s.opt.Providers); len(named)+len(anyKind) > 0 {
		s.log.Warn("providers without protection entries: their deploy.outcome, deploy.exception and deploy.degraded reports count for every "+
			"cluster that no provider's entries name, and for no other; give each one that reports for a cluster a protection entry for it "+
			"(CLEARANCE_PROVIDERS), and none to one that reports about Terraform workspaces, which have no cluster",
			"providers", strings.Join(named, ", "), "providers_without_kinds", strings.Join(anyKind, ", "))
	}
}

// reportsIgnored counts the reports that were recorded and not acted on, by provider and reason, and says when the log may
// name one again. Safe for concurrent use.
type reportsIgnored struct {
	mu     sync.Mutex
	n      map[rejectKey]int64
	warned map[string]time.Time
}

func (c *reportsIgnored) add(source, reason, principal string, now time.Time) (warn bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n, c.warned = map[rejectKey]int64{}, map[string]time.Time{}
	}
	c.n[rejectKey{source, reason}]++
	k := source + "|" + reason + "|" + principal
	if at, ok := c.warned[k]; ok && now.Sub(at) < scopeWarnEvery && !now.Before(at) {
		return false
	}
	if len(c.warned) >= maxScopeWarned {
		clear(c.warned)
	}
	c.warned[k] = now
	return true
}

func (c *reportsIgnored) metrics() string {
	c.mu.Lock()
	lines := make([]string, 0, len(c.n))
	for k, n := range c.n {
		lines = append(lines, fmt.Sprintf("clearance_reports_not_acted_on_total{source=%q,reason=%q} %d\n", k.source, k.reason, n))
	}
	c.mu.Unlock()
	sort.Strings(lines)
	return "# HELP clearance_reports_not_acted_on_total Reports about a change that were recorded and changed nothing, by the registered provider that sent them and why.\n" +
		"# TYPE clearance_reports_not_acted_on_total counter\n" + strings.Join(lines, "")
}

// noteIgnored counts a report the gate recorded and did not act on for one of the two reasons above.
func (s *Server) noteIgnored(prov *Provider, principal, kind string, outOfScope bool, rec store.Record) {
	reason := notActedCluster
	if !outOfScope {
		if u, _ := rec["unattached"].(string); !strings.Contains(u, gate.NotTheChangesDestination) {
			return
		}
		reason = notActedDestination
	}
	if s.ignored.add(prov.Name, reason, principal, s.opt.Clock()) {
		s.log.Warn("a report was recorded and not acted on (named once an hour for a sender)", "provider", prov.Name, "principal", principal,
			"kind", kind, "reason", reason, "seq", rec["seq"])
	}
}
