package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
)

// A long tool, agent or rule name is cut, on a character boundary, and says that it was.
func TestLongNamesAreCut(t *testing.T) {
	h := newHarness(t)
	long := strings.Repeat("é", 1<<19) // two bytes a character, 1 MiB
	h.api.add(with(decision(0), "tool", long, "agent", long, "rule", long), with(decision(1), "tool", strings.Repeat("a", 256)))
	h.setPosition("-1")
	h.start()
	h.wait("the delivery", func() bool { return h.position() == "1" })
	got := bySeq(h.collector.got())
	a := attrs(got["0"].Attributes)
	for _, k := range []string{"gen_ai.tool.name", "gen_ai.agent.name", "clearance.rule"} {
		if v := a[k]; len(v) > 256 || !utf8.ValidString(v) || !strings.HasPrefix(v, "éé") || !strings.HasSuffix(v, "...(cut)") {
			t.Errorf("%s: %d bytes, ending %q", k, len(v), v[max(0, len(v)-12):])
		}
	}
	if n := got["0"].Name; len(n) > 300 || !strings.HasSuffix(n, "...(cut)") {
		t.Errorf("span name: %d bytes", len(n))
	}
	if v := attrs(got["1"].Attributes)["gen_ai.tool.name"]; v != strings.Repeat("a", 256) {
		t.Errorf("a name at the limit is changed: %d bytes", len(v))
	}
}

// The events read ahead of the collector are bounded by their bytes, not only by their number.
func TestTheQueueIsBoundedByBytes(t *testing.T) {
	h := newHarness(t)
	for i := range 40 {
		h.api.add(with(decision(i), "reason", strings.Repeat("x", 1<<20)))
	}
	s := &source{url: h.env["CLEARANCE_API_URL"], tokenFile: h.env["CLEARANCE_OTEL_SA_TOKEN_FILE"], client: http.DefaultClient, idle: time.Minute}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan streamed, maxBatch)
	done := make(chan struct{})
	go func() { _ = s.stream(ctx, -1, out); close(done) }()
	for n := -1; n != len(out); time.Sleep(300 * time.Millisecond) { // until nothing more arrives
		n = len(out)
	}
	queued := 0
	cancel()
	<-done
	for ev := range out {
		queued += len(ev.data)
	}
	if queued == 0 || queued > 8<<20 {
		t.Errorf("%d bytes were queued with no reader, want at most 8 MiB", queued)
	}
}

// 400 and 413 are about what was sent: the batch is split until the refused record is alone, and that one is skipped,
// logged by its seq and counted. The rest is delivered.
func TestARefusedRecordIsSkippedAndTheRestDelivered(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		h := newHarness(t)
		h.collector.answer = func(spans []*tracev1.Span) (int, string) {
			for _, s := range spans {
				if strings.Contains(s.Name, "poison") {
					return status, "no"
				}
			}
			return 0, ""
		}
		for i := range 9 {
			r := decision(i)
			if i == 2 || i == 7 {
				r["tool"] = "poison"
			}
			h.api.add(r)
		}
		h.setPosition("-1")
		stop := h.start()
		h.wait("the position past the refused records", func() bool { return h.position() == "8" })
		stop()
		got := bySeq(h.collector.got())
		if len(got) != 7 || got["2"] != nil || got["7"] != nil {
			t.Errorf("%d: delivered %d spans, want the 7 others", status, len(got))
		}
		logs := h.logs.String()
		for _, want := range []string{`"seq":2,`, `"seq":7,`, `"refused_total":2`} {
			if !strings.Contains(logs, want) {
				t.Errorf("%d: the log has no %s:\n%s", status, want, logs)
			}
		}
	}
}

// Any other refusal is not about one record: the position holds.
func TestOtherRefusalsHold(t *testing.T) {
	for _, status := range []int{401, 403, 404, 500, 503} {
		h := newHarness(t)
		h.collector.answer = func([]*tracev1.Span) (int, string) { return status, "no" }
		h.api.add(decision(0), decision(1))
		h.setPosition("-1")
		stop := h.start()
		h.wait("two refused requests", func() bool { return h.collector.refusals() >= 2 })
		if p := h.position(); p != "-1" {
			t.Errorf("%d: position %s moved", status, p)
		}
		stop()
	}
}

// The receiver's text is logged as its status and a short excerpt.
func TestTheReceiversTextIsCutInTheLog(t *testing.T) {
	h := newHarness(t)
	h.collector.answer = func([]*tracev1.Span) (int, string) { return 500, strings.Repeat("why ", 50_000) }
	h.api.add(decision(0))
	h.setPosition("-1")
	stop := h.start()
	h.wait("two refused requests", func() bool { return h.collector.refusals() >= 2 })
	stop()
	logs := h.logs.String()
	if !strings.Contains(logs, "500") || !strings.Contains(logs, "why why") {
		t.Errorf("the log has no status or excerpt:\n%.600s", logs)
	}
	for _, line := range strings.Split(logs, "\n") {
		if len(line) > 1000 {
			t.Fatalf("a log line of %d bytes", len(line))
		}
	}
}

func TestAnEndpointWithACredentialIsRefused(t *testing.T) {
	for _, endpoint := range []string{"https://user:SENSITIVE@collector:4318", "https://collector:4318?key=SENSITIVE", "https://collector:4318#SENSITIVE"} {
		h := newHarness(t)
		h.env["OTEL_EXPORTER_OTLP_ENDPOINT"] = endpoint
		var errs bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		code := run(ctx, nil, func(k string) string { return h.env[k] }, io.Discard, &errs)
		cancel()
		if code != 2 || strings.Contains(errs.String(), "SENSITIVE") {
			t.Errorf("exit %d: %s", code, errs.String())
		}
	}
}

// Under the foreign profile an MCP protocol method is no tool the agent ran, and a refusal made before the policy ran
// (no tier) records whatever resource.id the request held: neither is exported as a tool name.
func TestForeignRecordsThatNameNoTool(t *testing.T) {
	h := newHarness(t)
	foreign := func(seq int, tool string, tier any) map[string]any {
		return with(decision(seq), "profile", "foreign", "tool", tool, "tier", tier)
	}
	records := []map[string]any{}
	for i, m := range []string{"initialize", "ping", "tools/list", "notifications/initialized", "notifications/tools/list_changed"} {
		records = append(records, foreign(i, m, 0))
	}
	records = append(records,
		with(foreign(5, "person@example.com", nil), "decision", "deny", "reason", "unsupported-action"),
		with(foreign(6, "person@example.com", nil), "decision", "deny", "agent", nil, "reason", "unknown-agent"),
		foreign(7, "repo.pr.open", 1),
		with(decision(8), "tool", "ping"), // a tool of that name asked for under the native profile
	)
	h.api.add(records...)
	h.setPosition("-1")
	h.start()
	h.wait("the delivery", func() bool { return h.position() == "8" })
	got := bySeq(h.collector.got())
	for _, seq := range []string{"0", "1", "2", "3", "4", "5", "6"} {
		s := got[seq]
		a := attrs(s.Attributes)
		if s.Name != "clearance.decision" || a["gen_ai.tool.name"] != "" || a["gen_ai.operation.name"] != "" {
			t.Errorf("seq %s: %q %v", seq, s.Name, a)
		}
	}
	for seq, name := range map[string]string{"7": "execute_tool repo.pr.open", "8": "execute_tool ping"} {
		if got[seq].Name != name {
			t.Errorf("seq %s: %q, want %q", seq, got[seq].Name, name)
		}
	}
}

func TestAGapAndAnUnknownSchemaAreLogged(t *testing.T) {
	h := newHarness(t)
	h.api.add(with(decision(0), "schema", "clearance.evidence/v1"), with(decision(1), "schema", "clearance.evidence/v1.1"),
		with(decision(5), "schema", "clearance.evidence/v9"), with(decision(6), "schema", "clearance.evidence/v0-draft"))
	h.setPosition("-1")
	stop := h.start()
	h.wait("the delivery", func() bool { return h.position() == "6" })
	stop()
	logs := h.logs.String()
	if len(h.collector.got()) != 4 {
		t.Errorf("%d spans, want 4: neither stops a record", len(h.collector.got()))
	}
	if strings.Count(logs, "seq gap") != 1 || !strings.Contains(logs, `"expected":2,"seq":5`) {
		t.Errorf("want one gap, expected 2 got 5:\n%s", logs)
	}
	if strings.Count(logs, "unknown schema") != 1 || !strings.Contains(logs, "clearance.evidence/v9") {
		t.Errorf("want one unknown schema:\n%s", logs)
	}
}

func TestABatchIsBoundedByBytes(t *testing.T) {
	events := make(chan streamed, 20)
	long := strings.Repeat("r", 1<<20)
	for seq := 0; seq < 20; seq++ {
		data, err := json.Marshal(map[string]any{"schema": "clearance.evidence/v1", "seq": seq, "hash": "ab12",
			"ts": "2026-12-24T10:00:00Z", "boundary": "runtime", "policy": map[string]any{}, "decision": "allow",
			"reason": long})
		if err != nil {
			t.Fatal(err)
		}
		events <- streamed{seq: int64(seq), data: data}
	}
	e := &exporter{log: slog.New(slog.NewTextHandler(io.Discard, nil)), spans: newSpanner("test"), last: -1}
	b := e.gather(<-events, events)
	if len(b.spans) != 4 || b.last != 3 || len(events) != 16 {
		t.Fatalf("one batch took %d spans up to seq %d, %d left", len(b.spans), b.last, len(events))
	}
}

func TestTheReceiversCAAndHeaders(t *testing.T) {
	h := newHarness(t)
	var token atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token.Store(r.Header.Get("x-token"))
		h.collector.ServeHTTP(w, r)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": srv.URL, "OTEL_EXPORTER_OTLP_CERTIFICATE": ca,
		"OTEL_EXPORTER_OTLP_HEADERS": "x-token=abc"} {
		t.Setenv(name, v) // the OTLP exporter reads the environment itself
		h.env[name] = v
	}
	h.api.add(decision(0))
	h.setPosition("-1")
	h.start()
	h.wait("the delivery over TLS", func() bool { return h.position() == "0" })
	if len(h.collector.got()) != 1 || token.Load() != "abc" {
		t.Errorf("%d spans, x-token %v", len(h.collector.got()), token.Load())
	}
}
