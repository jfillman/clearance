package core

import (
	"net/http"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/runtimemetrics"
	"github.com/jfillman/clearance/internal/server"
)

// MetricsHandler serves the core's numbers as Prometheus text: the Go runtime's memory and goroutines, the verify-progress
// gauges (clearance_core_verify_records and _total_records, which move while the chain is verified at start) and the
// deprecation counter, and once the core is built the records written to the chain, the evidence ledger's series (only while it is on) and the gate's holding
// counts. Numbers only, and unauthenticated: the network is the control (CLEARANCE_METRICS_LISTEN).
func MetricsHandler(prog *StartProgress) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		_ = runtimemetrics.Write(w)
		if prog != nil {
			_ = prog.WriteMetrics(w)
			if l := prog.live.Load(); l != nil {
				_ = l.write(w)
			}
		}
		_ = deprecation.WriteMetrics(w)
	})
}

// MetricsServer serves /metrics on addr, and nothing else, on its own port (never the service port).
func MetricsServer(addr string, prog *StartProgress) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", MetricsHandler(prog))
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: server.ReadHeaderTimeout, ReadTimeout: server.ReadTimeout,
		WriteTimeout: server.WriteTimeout, IdleTimeout: server.IdleTimeout, MaxHeaderBytes: 64 << 10}
}
