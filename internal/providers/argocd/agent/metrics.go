package agent

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// errNoKeys is a feed that could not be checked because the verification keys could not be read.
var errNoKeys = errors.New("the verification keys")

// The results of a grant pass's read of the feed (docs/gate/argo-agent.md, "The agent's metrics").
const (
	feedVerified     = iota // the feed and every token in it verified
	feedUntrustedKey        // refused: signed by a key that is not a trusted one, or that clearance-api does not serve
	feedRefused             // refused for another reason: expired, replayed, incomplete, not this cluster's
	feedUnavailable         // the feed or the verification keys could not be read
	feedResults
)

var feedResultNames = [feedResults]string{"verified", "untrusted_key", "refused", "unavailable"}

// feedStats counts the grant feed's reads since the agent started.
type feedStats struct {
	results  [feedResults]atomic.Uint64
	verified atomic.Int64 // unix seconds of the last verified feed; 0: none yet
}

func (s *feedStats) read(err error, now time.Time) {
	switch {
	case err == nil:
		s.verified.Store(now.Unix())
		s.results[feedVerified].Add(1)
	case errors.Is(err, errNoKeys):
		s.results[feedUnavailable].Add(1)
	case errors.Is(err, token.ErrUnknownKey): // ErrUnpinnedKey is one too
		s.results[feedUntrustedKey].Add(1)
	default:
		s.results[feedRefused].Add(1)
	}
}

// ServeMetrics writes the agent's metrics as Prometheus text. A replica that does not hold the leader Lease reads no feed, so
// its counts stay 0 and it has no last-verified time.
func (a *Agent) ServeMetrics(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	trusted := 0
	if a.cfg.Pin != nil {
		trusted = len(a.cfg.Pin.Thumbprints())
	}
	b.WriteString("# HELP clearance_agent_trusted_keys The keys the grant feed must be signed by (trustedKeys). 0: any key clearance-api serves is taken.\n# TYPE clearance_agent_trusted_keys gauge\n")
	fmt.Fprintf(&b, "clearance_agent_trusted_keys %d\n", trusted)
	b.WriteString("# HELP clearance_agent_feed_reads_total Reads of the grant feed, by result. Every result but verified leaves the grants as they are, and they run out.\n# TYPE clearance_agent_feed_reads_total counter\n")
	for i, name := range feedResultNames {
		fmt.Fprintf(&b, "clearance_agent_feed_reads_total{result=%q} %d\n", name, a.feedStats.results[i].Load())
	}
	if at := a.feedStats.verified.Load(); at > 0 {
		b.WriteString("# HELP clearance_agent_feed_verified_timestamp_seconds When the grant feed last verified.\n# TYPE clearance_agent_feed_verified_timestamp_seconds gauge\n")
		fmt.Fprintf(&b, "clearance_agent_feed_verified_timestamp_seconds %d\n", at)
	}
	if a.cfg.OptIn.Enabled {
		b.WriteString("# HELP clearance_agent_unadopted_applications Applications created in the adoption form that the agent has not adopted, by reason. They render nothing until it does.\n# TYPE clearance_agent_unadopted_applications gauge\n")
		for i, name := range unadoptedReasonNames {
			fmt.Fprintf(&b, "clearance_agent_unadopted_applications{reason=%q} %d\n", name, a.unadopted[i].Load())
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
