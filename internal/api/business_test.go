package api

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/correlation"
	"github.com/jfillman/clearance/internal/store"
)

// OC-3: GET /v1/evidence?business=<raw> finds the records whose business_ref is the value's HMAC under the current key,
// newest first, within what the caller may see, on both stores; not one written under another key, and the raw value is
// in no log line.
func TestEvidenceFiltersByBusinessValue(t *testing.T) {
	cur, old := bytes.Repeat([]byte("c"), 32), bytes.Repeat([]byte("o"), 32)
	const value = "JIRA-4521 secret"
	rec := func(principal string, key []byte, v string) store.Event {
		return ev(map[string]any{"principal": principal, "tool": "repo.pr.open",
			"business_ref": correlation.Ref(key, v), "business_ref_key": correlation.KeyID(key)})
	}
	events := []store.Event{
		rec("user:alice", cur, value),
		rec("user:alice", old, value),
		rec("user:alice", cur, "other"),
		ev(map[string]any{"principal": "user:alice", "tool": "repo.pr.open", "business_ref": value}), // kept: intent_capture full
		rec("user:bob", cur, value),
	}
	var log bytes.Buffer
	keyed := func(o *Options) {
		o.CorrelationHMACKey = cur
		o.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	const path = "/v1/evidence?business=JIRA-4521%20secret"
	each(t, world{events: events}, func(t *testing.T, h *harness) {
		eqSeqs(t, "the value", seqs(h.ok(path, "audit")), 4, 0)
		eqSeqs(t, "what alice may see", seqs(h.ok(path, "alice")), 0)
		eqSeqs(t, "another value", seqs(h.ok("/v1/evidence?business=nobody", "audit")))
		h.status(t, 400, "GET", "/v1/evidence?business="+strings.Repeat("x", 257), "audit", "")
		h.status(t, 400, "GET", "/v1/evidence?business=a%0Ab", "audit", "")
	}, keyed)
	if log.Len() == 0 || strings.Contains(log.String(), "JIRA") {
		t.Errorf("the log is empty or names the raw value: %s", log.String())
	}
	each(t, world{events: events}, func(t *testing.T, h *harness) {
		h.status(t, 400, "GET", path, "audit", "") // no key configured
	})
}
