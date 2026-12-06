package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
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
}

func (p *StartProgress) setVerifying(verified, of int64) {
	p.verified.Store(verified)
	p.of.Store(of)
	p.verifying.Store(verified < of)
}

// Snapshot returns the verify progress: verifying says whether records remain to verify.
func (p *StartProgress) Snapshot() (verifying bool, verified, of int64) {
	return p.verifying.Load(), p.verified.Load(), p.of.Load()
}

// startingBody is the early /readyz answer. state is "verifying" while the store verifies, then "starting".
type startingBody struct {
	State    string `json:"state"`
	Verified *int64 `json:"verified,omitempty"`
	Of       *int64 `json:"of,omitempty"`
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
			body := startingBody{State: "starting"}
			if v, done, of := p.Snapshot(); v {
				body = startingBody{State: "verifying", Verified: &done, Of: &of}
			}
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(body)
		default:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(startingBody{State: "starting"})
		}
	})
}

// WriteMetrics writes the verify progress as Prometheus text, in the names the other gauges use (clearance_<component>_<what>):
//
//	clearance_core_verify_records        gauge  records of the chain verified so far at start
//	clearance_core_verify_total_records  gauge  records the chain held when the verification began
func (p *StartProgress) WriteMetrics(w io.Writer) error {
	_, v, of := p.Snapshot()
	_, err := fmt.Fprintf(w, "# HELP clearance_core_verify_records Records of the evidence chain verified so far at start.\n"+
		"# TYPE clearance_core_verify_records gauge\nclearance_core_verify_records %d\n"+
		"# HELP clearance_core_verify_total_records Records the evidence chain held when verification began.\n"+
		"# TYPE clearance_core_verify_total_records gauge\nclearance_core_verify_total_records %d\n", v, of)
	return err
}
