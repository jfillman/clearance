package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// maxBatch is the most records one request to the collector covers.
const maxBatch = 200

// exporter reads the chain and sends a span for each decision. It writes nothing to Clearance.
type exporter struct {
	source   *source
	spans    *spanner
	collect  sdktrace.SpanExporter
	position position
	log      *slog.Logger
	// minWait and maxWait bound the backoff between retries.
	minWait, maxWait time.Duration
	// answers holds the receiver's last refusal.
	answers *answers
	// last is the seq of the last record read, unknownSchema the last one logged as unknown, and refused the decisions
	// the receiver refused since the start.
	last          int64
	unknownSchema string
	refused       int
}

// retry runs f until it succeeds or ctx ends, waiting longer after each failure.
func (e *exporter) retry(ctx context.Context, what string, f func() error) error {
	wait := e.minWait
	for {
		err := f()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		e.log.Warn(what+" failed; retrying", "error", err.Error(), "in", wait.String())
		if err := sleep(ctx, wait); err != nil {
			return err
		}
		wait = min(wait*2, e.maxWait)
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// run exports until ctx ends. The only other error it returns is a position file it cannot read.
func (e *exporter) run(ctx context.Context) error {
	seq, found, err := e.position.load()
	if err != nil {
		return err
	}
	if !found {
		if err := e.retry(ctx, "reading the head of the chain", func() (err error) {
			seq, err = e.source.head(ctx)
			return err
		}); err != nil {
			return err
		}
	}
	// Written at once: a restart before the first record must begin here, not at a later head.
	if err := e.save(ctx, seq); err != nil {
		return err
	}
	e.log.Info("exporting the decisions after this record", "seq", seq, "first_start", !found)
	e.last = seq
	wait := e.minWait
	for {
		next, err := e.follow(ctx, seq)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A stream the api closed (its lifetime) or one that delivered something: reconnect soon. A failure that
		// moved nothing: wait longer each time.
		if err == nil || next > seq {
			wait = e.minWait
		} else {
			wait = min(wait*2, e.maxWait)
		}
		seq = next
		if err != nil {
			e.log.Warn("the stream ended; reconnecting", "error", err.Error(), "after", seq)
		}
		if err := sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (e *exporter) save(ctx context.Context, seq int64) error {
	return e.retry(ctx, "writing the position file", func() error { return e.position.save(seq) })
}

// follow exports one stream's records and returns the new position.
func (e *exporter) follow(ctx context.Context, seq int64) (int64, error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan streamed, maxBatch)
	ended := make(chan error, 1)
	e.last = seq // a new stream starts again at the position
	go func() { ended <- e.source.stream(sctx, seq, events) }()

	for first := range events {
		b := e.gather(first, events)
		// The position moves only after every decision up to it was taken by the collector, or refused for itself.
		if err := e.deliver(ctx, b.spans, b.seqs); err != nil {
			return seq, err
		}
		if err := e.save(ctx, b.last); err != nil {
			return seq, err
		}
		seq = b.last
	}
	return seq, <-ended
}

// batch is what one request covers: the spans, the seq of each, and the seq of the last record read for them.
type batch struct {
	spans []sdktrace.ReadOnlySpan
	seqs  []int64
	last  int64
}

// gather adds first and what has already arrived, up to maxBatch records or maxBatchBytes, so one request carries them.
func (e *exporter) gather(first streamed, events <-chan streamed) batch {
	var b batch
	size := 0
	take := func(ev streamed) {
		b.last = e.add(ev)
		size += len(ev.data)
		if ev.free != nil {
			ev.free()
		}
		for _, s := range e.spans.take() {
			b.spans, b.seqs = append(b.spans, s), append(b.seqs, b.last)
		}
	}
	take(first)
	for n := 1; n < maxBatch && size < maxBatchBytes; n++ {
		select {
		case ev, ok := <-events:
			if !ok {
				return b
			}
			take(ev)
		default:
			return b
		}
	}
	return b
}

// deliver sends the spans, retrying until the collector takes them. A request it refuses for what it holds (400, 413)
// is sent again in halves, down to the one record it refuses, which is skipped. Every other refusal is retried whole.
func (e *exporter) deliver(ctx context.Context, spans []sdktrace.ReadOnlySpan, seqs []int64) error {
	if len(spans) == 0 {
		return nil
	}
	refused := 0
	if err := e.retry(ctx, "sending spans to the collector", func() error {
		status, err := e.send(ctx, spans)
		if status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge {
			refused = status
			return nil
		}
		return err
	}); err != nil {
		return err
	}
	switch {
	case refused == 0:
		return nil
	case len(spans) == 1:
		e.refused++
		e.log.Error("the collector refuses this record; it is skipped", "seq", seqs[0], "status", refused,
			"refused_total", e.refused)
		return nil
	}
	half := len(spans) / 2
	if err := e.deliver(ctx, spans[:half], seqs[:half]); err != nil {
		return err
	}
	return e.deliver(ctx, spans[half:], seqs[half:])
}

// send hands spans to the collector once, and returns the status of an answer that was not a success. A partial success
// is an accepted request: OTLP says a client must not resend it, since the collector would reject the same spans again,
// so it is logged and the position moves.
func (e *exporter) send(ctx context.Context, spans []sdktrace.ReadOnlySpan) (int, error) {
	e.answers.clear()
	err := e.collect.ExportSpans(ctx, spans)
	if err == nil {
		return 0, nil
	}
	// The OTLP exporter's partial-success type is internal to it; this method is its own.
	var partial interface{ ErrorType() string }
	if errors.As(err, &partial) && partial.ErrorType() == "rejected" {
		e.log.Error("the collector took the request and rejected part of it; it is not sent again",
			"error", capped(err.Error(), maxExcerpt))
		return 0, nil
	}
	if status, excerpt := e.answers.last(); status != 0 {
		return status, fmt.Errorf("the collector answered %d: %q", status, excerpt)
	}
	return 0, errors.New(capped(err.Error(), maxExcerpt))
}

// knownSchema is whether the record's schema is one the exporter was written for.
func knownSchema(s string) bool {
	switch s {
	case "clearance.evidence/v1", "clearance.evidence/v1.1", "clearance.evidence/v0-draft":
		return true
	}
	return false
}

// add builds the event's span, if it is a decision's, and returns its seq. A record that cannot be mapped is logged by
// its seq alone and skipped. A seq the stream left out, and a schema it does not know, are logged.
func (e *exporter) add(ev streamed) int64 {
	if ev.seq > e.last+1 {
		e.log.Warn("seq gap: the stream left records out", "expected", e.last+1, "seq", ev.seq)
	}
	e.last = ev.seq
	if ev.data == nil {
		e.log.Error("a record is too large and is skipped", "seq", ev.seq)
		return ev.seq
	}
	r, err := parseRecord(ev.data)
	if err == nil && !knownSchema(r.Schema) && r.Schema != e.unknownSchema {
		e.unknownSchema = r.Schema
		e.log.Warn("a record has an unknown schema; it is read as the known ones are", "seq", ev.seq,
			"schema", capped(r.Schema, maxExcerpt))
	}
	if err == nil && r.isDecision() {
		err = e.spans.add(r)
	}
	if err != nil {
		e.log.Error("a record cannot be mapped and is skipped", "seq", ev.seq, "error", err.Error())
	}
	return ev.seq
}
