package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
)

func refusePoison(spans []*tracev1.Span) (int, string) {
	for _, s := range spans {
		if strings.Contains(s.Name, "poison") {
			return http.StatusBadRequest, "no"
		}
	}
	return 0, ""
}

// refuseAll is a collector that answers 400 to everything, and stops the test's context at the start of a round.
type refuseAll struct {
	answers *answers
	whole   int // the spans of the whole batch
	rounds  int
	stop    func()
}

func (c *refuseAll) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if len(spans) == c.whole {
		if c.rounds++; c.rounds == 4 {
			c.stop()
			return ctx.Err()
		}
	}
	c.answers.status = http.StatusBadRequest
	return io.ErrUnexpectedEOF
}

func (c *refuseAll) Shutdown(context.Context) error { return nil }

// While every record is refused nothing is skipped, and each round logs one line however many records it holds.
func TestARefusedBatchIsHeldWithOneLineARound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan streamed, 4)
	for seq := range 4 {
		data, err := json.Marshal(with(decision(seq), "schema", "clearance.evidence/v1"))
		if err != nil {
			t.Fatal(err)
		}
		events <- streamed{seq: int64(seq), data: data}
	}
	logs := &syncBuffer{}
	a := &answers{}
	e := &exporter{log: slog.New(slog.NewJSONHandler(logs, nil)), spans: newSpanner("test"), answers: a, last: -1,
		collect: &refuseAll{answers: a, whole: 4, stop: cancel}, minWait: time.Millisecond, maxWait: time.Millisecond}
	b := e.gather(<-events, events)
	if err := e.deliver(ctx, &feed{e: e, ctx: ctx, events: make(chan streamed)}, &b); err == nil {
		t.Fatal("a batch of refused records was delivered")
	}
	out := logs.String()
	if n := strings.Count(out, "refuses every record"); n != 3 || strings.Contains(out, "it is skipped") || e.refused != 0 {
		t.Errorf("%d lines for 3 rounds, %d skipped:\n%s", n, e.refused, out)
	}
}

// A record refused on a quiet stream is held, and skipped once a record the collector takes follows it.
func TestALoneRefusedRecordIsSkippedOnceAGoodOneFollows(t *testing.T) {
	h := newHarness(t)
	h.collector.answer = refusePoison
	h.api.add(with(decision(0), "tool", "poison"))
	h.setPosition("-1")
	stop := h.start()
	h.wait("two refused requests", func() bool { return h.collector.refusals() >= 2 })
	if p := h.position(); p != "-1" || strings.Contains(h.logs.String(), "it is skipped") {
		t.Fatalf("position %s: the lone record was not held\n%s", p, h.logs)
	}
	h.api.add(decision(1))
	h.wait("the position past both", func() bool { return h.position() == "1" })
	stop()
	if got := bySeq(h.collector.got()); len(got) != 1 || got["1"] == nil {
		t.Errorf("delivered %d spans, want seq 1", len(got))
	}
	if logs := h.logs.String(); !strings.Contains(logs, `"seq":0,`) || !strings.Contains(logs, `"refused_total":1`) {
		t.Errorf("the skip is not logged and counted:\n%s", logs)
	}
}

// A full batch of refused records takes no more, so it tries the records after it: it does not hold for ever.
func TestAFullRefusedBatchRecovers(t *testing.T) {
	h := newHarness(t)
	h.collector.answer = refusePoison
	for seq := range maxBatch + 1 {
		h.api.add(with(decision(seq), "tool", "poison"))
	}
	h.api.add(decision(maxBatch + 1))
	h.setPosition("-1")
	stop := h.start()
	h.wait("the position past the refused records", func() bool { return h.position() == "201" })
	stop()
	if got := bySeq(h.collector.got()); len(got) != 1 || got["201"] == nil {
		t.Errorf("delivered %d seqs, want seq 201", len(got))
	}
	if !strings.Contains(h.logs.String(), `"refused_total":201`) {
		t.Error("the 201 skips are not counted")
	}
}

// Each set OTEL_* variable with no effect is named at start, by name only, and the traces endpoint does not redirect.
func TestIgnoredVariablesAreNamed(t *testing.T) {
	h := newHarness(t)
	ignored := []string{"OTEL_EXPORTER_OTLP_TIMEOUT", "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_KEY", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_INSECURE",
		"OTEL_SERVICE_NAME", "OTEL_TRACES_SAMPLER"}
	for _, name := range ignored {
		t.Setenv(name, "SENSITIVE-value")
	}
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off") // an unknown sampler is reported by the SDK with its value
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://user:SENSITIVE@elsewhere.invalid:4318/v1/traces")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=test")
	h.api.add(decision(0))
	h.setPosition("-1")
	stop := h.start()
	h.wait("the delivery to the endpoint", func() bool { return h.position() == "0" && len(h.collector.got()) == 1 })
	stop()
	logs := h.logs.String()
	for _, name := range ignored {
		if !strings.Contains(logs, `"variable":"`+name+`"`) {
			t.Errorf("%s is not named:\n%s", name, logs)
		}
	}
	if strings.Contains(logs, "SENSITIVE") || strings.Contains(logs, `"variable":"OTEL_RESOURCE_ATTRIBUTES"`) {
		t.Errorf("a value is logged, or a variable that has an effect is named:\n%s", logs)
	}
}

func TestTracesHeadersAreCheckedAsHeadersAre(t *testing.T) {
	env := map[string]string{"CLEARANCE_API_URL": "http://api", "CLEARANCE_OTEL_SA_TOKEN_FILE": "/t",
		"CLEARANCE_OTEL_POSITION_FILE": "/p", "OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector:4318",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS": "SENSITIVE-header"}
	_, err := configFromEnv(func(k string) string { return env[k] })
	if err == nil || strings.Contains(err.Error(), "SENSITIVE") {
		t.Errorf("got %v", err)
	}
}
