package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/internal/server"
)

// SwapHandler is the handler of the core's listeners: it serves whatever was last Set, so the early handler (health and
// progress only, while the store verifies) gives way to the full server without closing the port. Safe for concurrent use.
type SwapHandler struct{ h atomic.Pointer[http.Handler] }

// Set makes h the handler for every request that starts after it returns.
func (s *SwapHandler) Set(h http.Handler) { s.h.Store(&h) }

// ServeHTTP serves with the current handler (503 until one is set).
func (s *SwapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p := s.h.Load(); p != nil {
		(*p).ServeHTTP(w, r)
		return
	}
	http.Error(w, "starting", http.StatusServiceUnavailable)
}

// StartProgress is what the core knows of its own start while Build runs: whether the store is verifying its chain
// from genesis, and how far it is. It feeds the early /readyz and the verify gauges.
type StartProgress struct {
	verifying atomic.Bool
	verified  atomic.Int64
	of        atomic.Int64

	// The background verification (FS-5): the count of the last clean pass and when it ended, and whether a pass found a bad record.
	bgCount atomic.Int64
	bgAt    atomic.Int64 // unix seconds; 0 before the first clean pass
	suspect atomic.Bool

	// live are the metrics of the parts Build wires (the store, the ledger, the gate), set once Build has them; nil before.
	live atomic.Pointer[liveMetrics]
}

// liveMetrics writes the store's, the ledger's and the gate's metrics on the core's metrics listener.
type liveMetrics struct {
	written interface{ WriteMetrics(io.Writer) error } // the records appended to the chain, by kind and source
	ledger  interface{ WriteMetrics(io.Writer) error } // nil: the ledger is off, and no ledger series is written
	gate    interface{ WriteMetrics(io.Writer) error }
	server  interface{ WriteMetrics(io.Writer) error } // the API's own series: the records POST /v1/records refused
}

func (l *liveMetrics) write(w io.Writer) error {
	if l.written != nil {
		if err := l.written.WriteMetrics(w); err != nil {
			return err
		}
	}
	if l.ledger != nil {
		if err := l.ledger.WriteMetrics(w); err != nil {
			return err
		}
	}
	if l.server != nil {
		if err := l.server.WriteMetrics(w); err != nil {
			return err
		}
	}
	if l.gate != nil {
		return l.gate.WriteMetrics(w)
	}
	return nil
}

func (p *StartProgress) setVerified(count int64, at time.Time) {
	p.bgCount.Store(count)
	p.bgAt.Store(at.Unix())
}

func (p *StartProgress) setSuspect() { p.suspect.Store(true) }

func (p *StartProgress) setVerifying(verified, of int64) {
	p.verified.Store(verified)
	p.of.Store(of)
	p.verifying.Store(verified < of)
}

// Snapshot returns the verify progress: verifying says whether records remain to verify.
func (p *StartProgress) Snapshot() (verifying bool, verified, of int64) {
	return p.verifying.Load(), p.verified.Load(), p.of.Load()
}

// Handler answers /healthz (200: the process is up) and /readyz (503 with the progress) and nothing else: no API route
// exists on a chain that is not yet verified.
func (p *StartProgress) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/healthz":
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		case "/readyz":
			body := server.Starting{State: "starting"}
			if v, done, of := p.Snapshot(); v {
				body = server.Starting{State: "verifying", Verified: &done, Of: &of}
			}
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(body)
		default:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(server.Starting{State: "starting"})
		}
	})
}

// WriteMetrics writes the verify progress as Prometheus text, in the names the other gauges use (clearance_<component>_<what>):
//
//	clearance_core_verify_records        gauge  records of the chain verified so far at start
//	clearance_core_verify_total_records  gauge  records the chain held when the verification began
//	clearance_chain_verified_count                gauge  records the last clean background pass verified (0 before the first)
//	clearance_chain_verified_timestamp_seconds    gauge  when that pass ended, Unix seconds (0 before the first)
//	clearance_chain_suspect                       gauge  1 once a background pass found a bad record or the core started from an uncleared chain-suspect marker; else 0
func (p *StartProgress) WriteMetrics(w io.Writer) error {
	_, v, of := p.Snapshot()
	_, err := fmt.Fprintf(w, "# HELP clearance_core_verify_records Records of the evidence chain verified so far at start.\n"+
		"# TYPE clearance_core_verify_records gauge\nclearance_core_verify_records %d\n"+
		"# HELP clearance_core_verify_total_records Records the evidence chain held when verification began.\n"+
		"# TYPE clearance_core_verify_total_records gauge\nclearance_core_verify_total_records %d\n", v, of)
	if err != nil {
		return err
	}
	sus := 0
	if p.suspect.Load() {
		sus = 1
	}
	_, err = fmt.Fprintf(w, "# HELP clearance_chain_verified_count Records of the evidence chain the last clean background verification covered.\n"+
		"# TYPE clearance_chain_verified_count gauge\nclearance_chain_verified_count %d\n"+
		"# HELP clearance_chain_verified_timestamp_seconds When the last clean background verification ended, in Unix seconds.\n"+
		"# TYPE clearance_chain_verified_timestamp_seconds gauge\nclearance_chain_verified_timestamp_seconds %d\n"+
		"# HELP clearance_chain_suspect 1 when a background verification found a bad record: the core refuses writes; a restart does not clear it, clearance chain clear-suspect does.\n"+
		"# TYPE clearance_chain_suspect gauge\nclearance_chain_suspect %d\n", p.bgCount.Load(), p.bgAt.Load(), sus)
	return err
}
