package main

import (
	"context"
	"errors"
	"log/slog"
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
	go func() { ended <- e.source.stream(sctx, seq, events) }()

	for first := range events {
		last := e.add(first)
	more: // take what has already arrived, so one request carries it
		for n := 1; n < maxBatch; n++ {
			select {
			case ev, ok := <-events:
				if !ok {
					break more
				}
				last = e.add(ev)
			default:
				break more
			}
		}
		// The position moves only after the collector has taken every decision up to it.
		if spans := e.spans.take(); len(spans) > 0 {
			if err := e.retry(ctx, "sending spans to the collector", func() error {
				return e.send(ctx, spans)
			}); err != nil {
				return seq, err
			}
		}
		if err := e.save(ctx, last); err != nil {
			return seq, err
		}
		seq = last
	}
	return seq, <-ended
}

// send hands spans to the collector once. A partial success is an accepted request: OTLP says a client must not resend
// it, since the collector would reject the same spans again, so it is logged and the position moves.
func (e *exporter) send(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	err := e.collect.ExportSpans(ctx, spans)
	// The OTLP exporter's partial-success type is internal to it; this method is its own.
	var partial interface{ ErrorType() string }
	if errors.As(err, &partial) && partial.ErrorType() == "rejected" {
		e.log.Error("the collector took the request and rejected part of it; it is not sent again", "error", err.Error())
		return nil
	}
	return err
}

// add builds the event's span, if it is a decision's, and returns its seq. A record that cannot be mapped is logged by
// its seq alone and skipped.
func (e *exporter) add(ev streamed) int64 {
	if ev.data == nil {
		e.log.Error("a record is too large and is skipped", "seq", ev.seq)
		return ev.seq
	}
	r, err := parseRecord(ev.data)
	if err == nil && r.isDecision() {
		err = e.spans.add(r)
	}
	if err != nil {
		e.log.Error("a record cannot be mapped and is skipped", "seq", ev.seq, "error", err.Error())
	}
	return ev.seq
}
