package main

import (
	"context"
	"net/http"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// feed is the open stream of records. It is opened again, after the last record read, when it ends while a batch is
// held.
type feed struct {
	e      *exporter
	ctx    context.Context
	events chan streamed
	ended  chan error
	cancel context.CancelFunc
}

// open starts the stream of the records after seq.
func (f *feed) open(after int64) {
	sctx, cancel := context.WithCancel(f.ctx)
	events, ended := make(chan streamed, maxBatch), make(chan error, 1)
	f.events, f.ended, f.cancel = events, ended, cancel
	f.e.last = after
	go func() { ended <- f.e.source.stream(sctx, after, events) }()
}

// reopen drops the stream and starts one after seq.
func (f *feed) reopen(after int64) {
	f.cancel()
	f.open(after)
}

// resume follows a stream that has ended with one after the last record read.
func (f *feed) resume() {
	if err := <-f.ended; err != nil && f.ctx.Err() == nil {
		f.e.log.Warn("the stream ended; reconnecting", "error", err.Error(), "after", f.e.last)
	}
	f.reopen(f.e.last)
}

// batch is what one request covers: the spans, the seq of each, the seq of the last record read for them, and how many
// records and bytes were read.
type batch struct {
	spans         []sdktrace.ReadOnlySpan
	seqs          []int64
	last          int64
	records, size int
}

// full is whether the batch takes no more records.
func (b *batch) full() bool { return b.records >= maxBatch || b.size >= maxBatchBytes }

// read builds the span of one event, if it has one, and returns its seq.
func (e *exporter) read(ev streamed) ([]sdktrace.ReadOnlySpan, int64) {
	seq := e.add(ev)
	if ev.free != nil {
		ev.free()
	}
	return e.spans.take(), seq
}

func (e *exporter) put(b *batch, ev streamed) {
	spans, seq := e.read(ev)
	b.last = seq
	b.records++
	b.size += len(ev.data)
	for _, s := range spans {
		b.spans, b.seqs = append(b.spans, s), append(b.seqs, seq)
	}
}

// fill adds what has already arrived, up to the batch's bounds. closed is whether the stream has ended.
func (e *exporter) fill(b *batch, events <-chan streamed) (closed bool) {
	for !b.full() {
		select {
		case ev, ok := <-events:
			if !ok {
				return true
			}
			e.put(b, ev)
		default:
			return false
		}
	}
	return false
}

// gather adds first and what has already arrived, so one request carries them.
func (e *exporter) gather(first streamed, events <-chan streamed) batch {
	var b batch
	e.put(&b, first)
	e.fill(&b, events)
	return b
}

// refusal is one record the collector refused for what it holds.
type refusal struct {
	seq    int64
	status int
}

// split sends the spans, retrying until the collector takes them. A request it refuses for what it holds (400, 413) is
// sent again in halves, and the records it refuses alone are returned. Every other refusal is retried whole.
func (e *exporter) split(ctx context.Context, spans []sdktrace.ReadOnlySpan, seqs []int64) ([]refusal, error) {
	refused := 0
	if err := e.retry(ctx, "sending spans to the collector", func() error {
		status, err := e.send(ctx, spans)
		if status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge {
			refused = status
			return nil
		}
		return err
	}); err != nil {
		return nil, err
	}
	switch {
	case refused == 0:
		return nil, nil
	case len(spans) == 1:
		return []refusal{{seq: seqs[0], status: refused}}, nil
	}
	half := len(spans) / 2
	first, err := e.split(ctx, spans[:half], seqs[:half])
	if err != nil {
		return nil, err
	}
	second, err := e.split(ctx, spans[half:], seqs[half:])
	return append(first, second...), err
}

// deliver returns once the collector has taken the batch. A record it refuses is skipped only when it takes another
// one, which shows that the collector works and the record is what it refuses. While it refuses every record the batch
// is held: each round takes in what has arrived, and a full batch tries the records that follow it, one by one.
func (e *exporter) deliver(ctx context.Context, f *feed, b *batch) error {
	if len(b.spans) == 0 {
		return nil
	}
	wait := e.minWait
	passed := 0        // records read past a full batch
	taken := int64(-1) // the seq of the one of them the collector took
	var refused []refusal
	for {
		var err error
		if refused, err = e.split(ctx, b.spans, b.seqs); err != nil {
			return err
		}
		if len(refused) < len(b.spans) {
			break
		}
		for tries := 0; b.full() && taken < 0 && tries < maxBatch; {
			var ev streamed
			var ok bool
			select {
			case ev, ok = <-f.events:
				if !ok {
					f.resume()
				}
			default:
			}
			if !ok {
				break
			}
			spans, seq := e.read(ev)
			passed++
			if len(spans) == 0 {
				continue
			}
			tries++
			r, err := e.split(ctx, spans, []int64{seq})
			if err != nil {
				return err
			}
			if len(r) == 0 {
				taken = seq
			}
		}
		if taken >= 0 {
			break
		}
		e.log.Error("the collector refuses every record; the position is held", "status", refused[0].status,
			"records", len(b.spans), "first_seq", b.seqs[0], "last_seq", b.seqs[len(b.seqs)-1], "in", wait.String())
		if err := sleep(ctx, wait); err != nil {
			return err
		}
		wait = min(wait*2, e.maxWait)
		if e.fill(b, f.events) {
			f.resume()
		}
	}
	for _, r := range refused {
		e.refused++
		e.log.Error("the collector refuses this record; it is skipped", "seq", r.seq, "status", r.status,
			"refused_total", e.refused)
	}
	switch {
	case passed == 1 && taken >= 0:
		b.last = taken // the next record, and the collector has it
	case passed > 0:
		f.reopen(b.last) // the records read past the batch are read again
	}
	return nil
}
