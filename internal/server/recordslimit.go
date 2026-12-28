package server

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// RecordsLimit is POST /v1/records' per-sender rate (SC-5, CLEARANCE_RECORDS_RATE and CLEARANCE_RECORDS_BURST): each
// authenticated sender may write PerSecond records a second on average and Burst at once. PerSecond 0 (the zero value)
// is no limit.
type RecordsLimit struct {
	PerSecond float64
	Burst     int
}

// The core's defaults: one runaway sender at most a quarter of the rate one core writes cleanly (SC-4's load runs).
const (
	DefaultRecordsRate  = 50
	DefaultRecordsBurst = 500
)

// Check refuses a limit that cannot work: a negative or non-finite rate, or a burst under 1 with a rate set.
func (l RecordsLimit) Check() error {
	if math.IsNaN(l.PerSecond) || math.IsInf(l.PerSecond, 0) || l.PerSecond < 0 || l.PerSecond > 1e6 {
		return errors.New("the records rate is a number of records a second from 0 (no limit) to 1000000")
	}
	if l.Burst < 0 || l.Burst > 1e7 {
		return errors.New("the records burst is a whole number from 0 to 10000000")
	}
	if l.PerSecond > 0 && l.Burst < 1 {
		return errors.New("the records burst is at least 1 when the records rate is set")
	}
	return nil
}

// ParseRecordsLimit reads CLEARANCE_RECORDS_RATE and CLEARANCE_RECORDS_BURST: "" is the default of each; a rate of 0 turns
// the limit off.
func ParseRecordsLimit(rate, burst string) (RecordsLimit, error) {
	l := RecordsLimit{PerSecond: DefaultRecordsRate, Burst: DefaultRecordsBurst}
	if rate != "" {
		v, err := strconv.ParseFloat(rate, 64)
		if err != nil {
			return l, fmt.Errorf("CLEARANCE_RECORDS_RATE %q is not a number of records a second", rate)
		}
		l.PerSecond = v
	}
	if burst != "" {
		v, err := strconv.Atoi(burst)
		if err != nil {
			return l, fmt.Errorf("CLEARANCE_RECORDS_BURST %q is not a whole number of records", burst)
		}
		l.Burst = v
	}
	if err := l.Check(); err != nil {
		return l, fmt.Errorf("CLEARANCE_RECORDS_RATE, CLEARANCE_RECORDS_BURST: %w", err)
	}
	return l, nil
}

// The reason label of clearance_records_rejected_total.
const (
	// RejectSenderRate is a write refused because its sender was over its rate (429). RejectBusy is the other value.
	RejectSenderRate = "sender-rate"
)

type rejectKey struct{ source, reason string }

// recordsRejected counts the writes POST /v1/records refused before anything was written, by the registered provider's
// name (the source label of clearance_records_written_total) and why. Safe for concurrent use.
type recordsRejected struct {
	mu sync.Mutex
	n  map[rejectKey]int64
}

func (c *recordsRejected) add(source, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[rejectKey]int64{}
	}
	c.n[rejectKey{source, reason}]++
}

// WriteMetrics writes the server's own series as Prometheus text for the core's metrics listener:
//
//	clearance_records_rejected_total{source,reason}   counter  POST /v1/records writes refused with nothing written
//	clearance_reports_not_acted_on_total{source,reason} counter  reports about a change recorded with nothing changed
//	clearance_records_inflight                         gauge    POST /v1/records writes in the lookup and the append now
func (s *Server) WriteMetrics(w io.Writer) error {
	c := &s.rejected
	c.mu.Lock()
	lines := make([]string, 0, len(c.n))
	for k, n := range c.n {
		lines = append(lines, fmt.Sprintf("clearance_records_rejected_total{source=%q,reason=%q} %d\n", k.source, k.reason, n))
	}
	c.mu.Unlock()
	sort.Strings(lines)
	_, err := io.WriteString(w, "# HELP clearance_records_rejected_total Records POST /v1/records refused before writing anything, by the registered provider that sent them and why.\n"+
		"# TYPE clearance_records_rejected_total counter\n"+strings.Join(lines, "")+
		"# HELP clearance_records_inflight Writes POST /v1/records holds a slot for now (in the duplicate lookup and the append).\n"+
		"# TYPE clearance_records_inflight gauge\n"+fmt.Sprintf("clearance_records_inflight %d\n", s.admission.inflight.Load())+
		s.ignored.metrics())
	return err
}

// overRecordsRate charges one record to the sender's bucket. Over it, it answers 429 with Retry-After (whole seconds, at
// least 1) and the usual error body naming the limit, counts the refusal under source, and returns true: the caller
// writes nothing.
func (s *Server) overRecordsRate(w http.ResponseWriter, sender, source string) bool {
	if s.recordsLimit == nil {
		return false
	}
	ok, wait := s.recordsLimit.allow(sender, s.opt.Clock())
	if ok {
		return false
	}
	s.rejected.add(source, RejectSenderRate)
	secs := max(1, int(math.Ceil(wait.Seconds())))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	w.Header().Set("Cache-Control", "no-store")
	lim := s.opt.RecordsLimit
	writeError(w, http.StatusTooManyRequests, fmt.Sprintf("over this sender's records rate limit (%s records a second, burst %d): retry after %d s",
		strconv.FormatFloat(lim.PerSecond, 'f', -1, 64), lim.Burst, secs))
	return true
}
