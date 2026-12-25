package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// The clearance.* attribute names: the exporter's public surface (docs/core/otel.md).
const (
	attrDecisionID = "clearance.decision_id"
	attrRecordHash = "clearance.record.hash"
	attrDecision   = "clearance.decision"
	attrRule       = "clearance.rule"
	attrTier       = "clearance.tier"
)

// record is the allowlist: the only members of an evidence record the exporter decodes. A member that is not here
// (reason, intent, business_ref, principal, args_sha256, result, and any added later) never enters the process's
// memory as a value, so no span and no log line can carry it. Adding a field here is a change to what is exported.
type record struct {
	Seq      *int64 `json:"seq"`
	Hash     string `json:"hash"`
	TS       string `json:"ts"`
	Boundary string `json:"boundary"`
	// Schema and Profile decide how the record is read and logged; neither is sent.
	Schema  string `json:"schema"`
	Profile string `json:"profile"`
	// Policy and OutcomeOf are read for their presence only (isDecision).
	Policy    json.RawMessage `json:"policy"`
	OutcomeOf json.RawMessage `json:"outcome_of"`
	TraceID   string          `json:"trace_id"`
	SpanID    string          `json:"span_id"`
	Decision  *string         `json:"decision"`
	Rule      *string         `json:"rule"`
	Tier      *int64          `json:"tier"`
	Tool      *string         `json:"tool"`
	Agent     *string         `json:"agent"`
}

// isDecision is whether the record is a runtime decision: the core's own test for one (internal/api/mapstore.go).
func (r *record) isDecision() bool {
	return r.Boundary == "runtime" && r.Policy != nil && r.OutcomeOf == nil
}

// maxName is the longest rule, tool or agent name a span carries, in bytes. A longer one is cut and ends with cutMark.
const (
	maxName = 256
	cutMark = "...(cut)"
)

// capped is s, or its start and cutMark in n bytes, cut between characters.
func capped(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := n - len(cutMark)
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + cutMark
}

// tool is the name of the tool the record says the agent asked to run, "" when it names none. A foreign record with no
// tier was refused before a tool was classified, so its `tool` is whatever the caller sent as the resource.
func (r *record) tool() string {
	if r.Tool == nil || recordEvents[*r.Tool] || (r.Profile == "foreign" && (r.Tier == nil || protocolMethod(*r.Tool))) {
		return ""
	}
	return *r.Tool
}

// The errors of a record that cannot be mapped. None repeats a value of the record.
var (
	errUnreadable = errors.New("the record is not readable JSON of the expected types")
	errIncomplete = errors.New("the decision has no seq, hash, ts or verdict")
)

// parseRecord reads one record as the stream sends it.
func parseRecord(data []byte) (*record, error) {
	var r record
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, errUnreadable // the decoder's own message can quote the record
	}
	return &r, nil
}

// ids are the ids one span takes.
type ids struct {
	trace trace.TraceID
	span  trace.SpanID
}

type idsKey struct{}

// recordIDs gives the SDK the ids derived from the record, carried in the context of Start.
type recordIDs struct{}

func (recordIDs) NewIDs(ctx context.Context) (trace.TraceID, trace.SpanID) {
	i, _ := ctx.Value(idsKey{}).(ids)
	return i.trace, i.span
}

func (recordIDs) NewSpanID(ctx context.Context, _ trace.TraceID) trace.SpanID {
	i, _ := ctx.Value(idsKey{}).(ids)
	return i.span
}

// collected keeps the ended spans, so that the caller exports them itself and learns whether the collector took them
// (the SDK's batch processor drops a failed batch and says nothing to its caller).
type collected struct{ spans []sdktrace.ReadOnlySpan }

func (c *collected) OnStart(context.Context, sdktrace.ReadWriteSpan) {}
func (c *collected) OnEnd(s sdktrace.ReadOnlySpan)                   { c.spans = append(c.spans, s) }
func (c *collected) Shutdown(context.Context) error                  { return nil }
func (c *collected) ForceFlush(context.Context) error                { return nil }

// spanner builds spans from decision records. It is used by one goroutine.
type spanner struct {
	out    *collected
	tracer trace.Tracer
}

func newSpanner(version string) *spanner {
	out := &collected{}
	p := sdktrace.NewTracerProvider(
		// Every decision is a span, whatever the parent's sampled flag or OTEL_TRACES_SAMPLER say.
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithIDGenerator(recordIDs{}),
		sdktrace.WithResource(resource.NewSchemaless(
			attribute.String("service.name", "clearance-otel"), attribute.String("service.version", version))),
		sdktrace.WithSpanProcessor(out),
	)
	return &spanner{out: out, tracer: p.Tracer("clearance-otel", trace.WithInstrumentationVersion(version))}
}

// derived is the first n bytes of SHA-256 over prefix and the record hash, so a record sent twice gives the same ids.
func derived(prefix, hash string) []byte {
	sum := sha256.Sum256([]byte(prefix + hash))
	return sum[:]
}

// add builds the span of a decision record. The span starts and ends at the record's ts: it marks when the decision
// was recorded, not how long it took.
func (s *spanner) add(r *record) error {
	if r.Seq == nil || r.Hash == "" || r.Decision == nil || (*r.Decision != "allow" && *r.Decision != "deny") {
		return errIncomplete
	}
	ts, err := time.Parse(time.RFC3339, r.TS)
	if err != nil {
		return errIncomplete
	}
	var id ids
	copy(id.span[:], derived("span:", r.Hash))
	ctx := context.Background()
	// The record's trace_id and span_id are the caller's claim. Both valid: a child of that span. Else a root span.
	claimedTrace, errT := trace.TraceIDFromHex(r.TraceID)
	claimedSpan, errS := trace.SpanIDFromHex(r.SpanID)
	if errT == nil && errS == nil {
		id.trace = claimedTrace
		ctx = trace.ContextWithRemoteSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
			TraceID: claimedTrace, SpanID: claimedSpan, TraceFlags: trace.FlagsSampled, Remote: true}))
	} else {
		copy(id.trace[:], derived("trace:", r.Hash))
	}

	attrs := []attribute.KeyValue{
		attribute.String(attrDecisionID, strconv.FormatInt(*r.Seq, 10)), // a string, as the decision's answer gives it
		attribute.String(attrRecordHash, r.Hash),
		attribute.String(attrDecision, *r.Decision),
	}
	if r.Rule != nil && *r.Rule != "" {
		attrs = append(attrs, attribute.String(attrRule, capped(*r.Rule, maxName)))
	}
	if r.Tier != nil {
		attrs = append(attrs, attribute.Int64(attrTier, *r.Tier))
	}
	name := "clearance.decision"
	if tool := capped(r.tool(), maxName); tool != "" {
		name = operationExecuteTool + " " + tool
		attrs = append(attrs, attribute.String(attrOperationName, operationExecuteTool), attribute.String(attrToolName, tool))
	}
	if r.Agent != nil && *r.Agent != "" {
		attrs = append(attrs, attribute.String(attrAgentName, capped(*r.Agent, maxName)))
	}
	_, span := s.tracer.Start(context.WithValue(ctx, idsKey{}, id), name, trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithTimestamp(ts), trace.WithAttributes(attrs...))
	span.End(trace.WithTimestamp(ts)) // the status stays unset: a denial is the decision working, not an error
	return nil
}

// take returns the spans added since the last take.
func (s *spanner) take() []sdktrace.ReadOnlySpan {
	out := s.out.spans
	s.out.spans = nil
	return out
}
