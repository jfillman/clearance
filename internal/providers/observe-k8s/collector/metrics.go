package collector

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/observe/pipeline"
)

// DefaultMetricsLabelLimit is how many distinct values the kind and the actor label of clearance_observe_exceptions_total
// each take before the rest count under MetricsOther.
const DefaultMetricsLabelLimit = 20

// MetricsOther is the label value of every kind or actor first seen after the limit was reached.
const MetricsOther = "other"

// The names of the audit detail's two metrics, and their label. Not `namespace`: the scraper adds that one, the collector
// pod's, and would rename ours.
const (
	metricUndetailed    = "clearance_observe_undetailed_writes_total"
	metricDetailMissing = "clearance_observe_audit_detail_missing"
	labelObjectNS       = "object_namespace"
)

// maxLabel is the longest label value, in bytes: an actor is a name the cluster's authenticator chose.
const maxLabel = 253

// metrics are the collector's counters since it started. They are only for the metrics listener: what the health record
// reports is Counters, which is durable and cleared when it is reported.
type metrics struct {
	limit int

	mu         sync.Mutex
	filtered   map[string]int64 // by rule
	exceptions map[exceptionLabels]int64
	kinds      map[string]bool // the values that have their own series
	actors     map[string]bool
	undetailed map[string]int64 // by Config.DetailNS: every one from the start, and no other
	shorter    int64            // records the core refused and took in a shorter form
	sharedIDs  int64            // writes whose audit id was on another event
}

func (m *metrics) shortened() { m.mu.Lock(); m.shorter++; m.mu.Unlock() }
func (m *metrics) sharedID()  { m.mu.Lock(); m.sharedIDs++; m.mu.Unlock() }

type exceptionLabels struct{ exception, kind, actor string }

func newMetrics(limit int, detailNS []string) *metrics {
	m := &metrics{limit: limit, filtered: map[string]int64{}, exceptions: map[exceptionLabels]int64{}, kinds: map[string]bool{}, actors: map[string]bool{},
		undetailed: map[string]int64{}}
	for _, ns := range detailNS {
		m.undetailed[ns] = 0
	}
	return m
}

// committed counts a batch's filtered events and undetailed writes, once the batch is committed (so a retried batch counts once).
func (m *metrics) committed(d Counters, undetailed map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for rule, n := range d.Filtered {
		m.filtered[rule] += int64(n)
	}
	for ns, n := range undetailed {
		m.undetailed[ns] += int64(n)
	}
}

// exception counts one exception the pipeline closed.
func (m *metrics) exception(x pipeline.Exception) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exceptions[exceptionLabels{x.Kind, m.capped(m.kinds, x.ObjectKind), m.capped(m.actors, x.Actor)}]++
}

// capped is v while the label has fewer than limit values or already has v, else MetricsOther. The caller holds m.mu.
func (m *metrics) capped(seen map[string]bool, v string) string {
	v = cut(strings.ToValidUTF8(v, "�"), maxLabel)
	if seen[v] {
		return v
	}
	if len(seen) >= m.limit {
		return MetricsOther
	}
	seen[v] = true
	return v
}

// labelEscaper escapes a label value as the Prometheus text format does (Go's %q escapes more than its parser reads).
var labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

// WriteMetrics writes the collector's numbers as Prometheus text. It reads only memory.
//
//	clearance_observe_events_received_total                      counter  audit events written to the durable queue
//	clearance_observe_events_filtered_total{rule}                counter  events a noise rule dropped
//	clearance_observe_exceptions_total{exception,kind,actor}     counter  exceptions the pipeline closed (Flush)
//	clearance_observe_undetailed_writes_total{object_namespace}  counter  writes in a Config.DetailNS namespace recorded without their content
//	clearance_observe_audit_detail_missing{object_namespace}     gauge    1 while the policy mirror misses the namespace or an undetailed write arrived within DetailHold
//	clearance_observe_records_shortened_total                    counter  records the core refused and took in a shorter form
//	clearance_observe_shared_audit_ids_total                     counter  writes whose audit id was on another event
//	clearance_observe_queue_bytes                                gauge    the queue's bytes on disk
//	clearance_observe_queue_oldest_seconds                       gauge    the age of the oldest event not yet handled
func (c *Collector) WriteMetrics(w io.Writer) error {
	st := c.d.Queue.Stats()
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP clearance_observe_events_received_total Audit events written to the durable queue since the collector started.\n"+
		"# TYPE clearance_observe_events_received_total counter\nclearance_observe_events_received_total %d\n", st.Appended)
	esc := labelEscaper.Replace
	gap := map[string]int{}
	for _, g := range c.DetailGaps(c.cfg.Now()) {
		gap[g.Namespace] = 1
	}
	m := c.metrics
	m.mu.Lock()
	filtered, exceptions := make([]string, 0, len(m.filtered)), make([]string, 0, len(m.exceptions))
	for rule, n := range m.filtered {
		filtered = append(filtered, fmt.Sprintf("clearance_observe_events_filtered_total{rule=\"%s\"} %d\n", esc(rule), n))
	}
	for l, n := range m.exceptions {
		exceptions = append(exceptions, fmt.Sprintf("clearance_observe_exceptions_total{exception=\"%s\",kind=\"%s\",actor=\"%s\"} %d\n",
			esc(l.exception), esc(l.kind), esc(l.actor), n))
	}
	undetailed, missing := make([]string, 0, len(m.undetailed)), make([]string, 0, len(m.undetailed))
	for ns, n := range m.undetailed {
		undetailed = append(undetailed, fmt.Sprintf("%s{%s=\"%s\"} %d\n", metricUndetailed, labelObjectNS, esc(ns), n))
		missing = append(missing, fmt.Sprintf("%s{%s=\"%s\"} %d\n", metricDetailMissing, labelObjectNS, esc(ns), gap[ns]))
	}
	shorter, sharedIDs := m.shorter, m.sharedIDs
	m.mu.Unlock()
	sort.Strings(filtered)
	sort.Strings(exceptions)
	sort.Strings(undetailed)
	sort.Strings(missing)
	b.WriteString("# HELP clearance_observe_events_filtered_total Audit events dropped as noise since the collector started, by the rule that dropped them.\n" +
		"# TYPE clearance_observe_events_filtered_total counter\n" + strings.Join(filtered, ""))
	b.WriteString("# HELP clearance_observe_exceptions_total Exceptions found since the collector started, by exception kind, object kind and actor.\n" +
		"# TYPE clearance_observe_exceptions_total counter\n" + strings.Join(exceptions, ""))
	if len(undetailed) > 0 { // no namespace is judged: no series, and no zero that reads as "none found"
		b.WriteString("# HELP " + metricUndetailed + " Writes in a namespace of --detail-namespaces that the audit policy recorded without their content, since the collector started.\n" +
			"# TYPE " + metricUndetailed + " counter\n" + strings.Join(undetailed, ""))
		b.WriteString("# HELP " + metricDetailMissing + " 1 while the policy mirror misses the namespace, or a write there arrived without its content in the last hour; else 0.\n" +
			"# TYPE " + metricDetailMissing + " gauge\n" + strings.Join(missing, ""))
	}
	fmt.Fprintf(&b, "# HELP clearance_observe_records_shortened_total Records the core refused and took in a shorter form, since the collector started.\n"+
		"# TYPE clearance_observe_records_shortened_total counter\nclearance_observe_records_shortened_total %d\n"+
		"# HELP clearance_observe_shared_audit_ids_total Writes whose audit id was on another event, since the collector started.\n"+
		"# TYPE clearance_observe_shared_audit_ids_total counter\nclearance_observe_shared_audit_ids_total %d\n", shorter, sharedIDs)
	fmt.Fprintf(&b, "# HELP clearance_observe_queue_bytes Bytes the durable queue holds on disk.\n"+
		"# TYPE clearance_observe_queue_bytes gauge\nclearance_observe_queue_bytes %d\n"+
		"# HELP clearance_observe_queue_oldest_seconds Age of the oldest audit event not yet handled (0: none).\n"+
		"# TYPE clearance_observe_queue_oldest_seconds gauge\nclearance_observe_queue_oldest_seconds %g\n", st.Bytes, st.OldestAge.Seconds())
	// SEP-18: the deprecated reads (an own annotation under the legacy prefix at step 3), clearance_deprecated_use_total.
	_ = deprecation.WriteMetrics(&b)
	_, err := io.WriteString(w, b.String())
	return err
}

// MetricsHandler serves WriteMetrics on /metrics, and nothing else. It is unauthenticated: the network is the control.
func (c *Collector) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		_ = c.WriteMetrics(w)
	})
	return mux
}
