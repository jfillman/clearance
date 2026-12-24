package api

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/store"
)

// OC-1: GET /v1/evidence?trace=<id> finds the records of one trace, on both stores.
func TestEvidenceFiltersByTraceID(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	events := []store.Event{
		ev(map[string]any{"principal": "user:alice", "tool": "repo.pr.open", "trace_id": a, "span_id": strings.Repeat("1", 16)}),
		ev(map[string]any{"principal": "user:alice", "tool": "repo.pr.open", "trace_id": b}),
		ev(map[string]any{"principal": "user:alice", "tool": "repo.pr.open"}),
		ev(map[string]any{"principal": "user:alice", "tool": "deploy.exception", "trace_id": a}),
	}
	each(t, world{events: events}, func(t *testing.T, h *harness) {
		eqSeqs(t, "one trace", seqs(h.ok("/v1/evidence?trace="+a, "audit")), 3, 0)
		eqSeqs(t, "another", seqs(h.ok("/v1/evidence?trace="+b, "audit")), 1)
		eqSeqs(t, "no such trace", seqs(h.ok("/v1/evidence?trace="+strings.Repeat("c", 32), "audit")))
		eqSeqs(t, "with another filter", seqs(h.ok("/v1/evidence?trace="+a+"&tool=deploy.exception", "audit")), 3)
		for _, bad := range []string{"abc", strings.ToUpper(a), a + "0", "zz" + a[2:]} {
			h.status(t, 400, "GET", "/v1/evidence?trace="+bad, "audit", "")
		}
	})
}
