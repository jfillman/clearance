// Package recordretry is how the senders in this repository honour the core's per-sender records rate (POST
// /v1/records, SC-5) and its bound on writes in flight (SC-9): a 429, or a 503 with Retry-After, means the core wrote
// nothing, so the record is kept and sent again after the answer's Retry-After, until it is written or the caller's
// context ends. Nothing is dropped and nothing spins: every wait is at least MinWait.
package recordretry

import (
	"context"
	"errors"
	"time"

	"github.com/jfillman/clearance/client"
)

// MinWait is the shortest wait between two sends of one record, whatever Retry-After says (a proxy's 0 must not spin).
const MinWait = time.Second

// MaxWait caps one wait: a Retry-After longer than this (a misconfigured proxy) is waited in steps of it, so the
// sender's context is still the only bound.
const MaxWait = time.Minute

// Wait is how long to wait before sending again after err, and whether err is a refusal that wrote nothing at all: the
// core's rate refusal (429), or the core busy (503 with Retry-After, SC-9).
func Wait(err error) (time.Duration, bool) {
	var ae *client.APIError
	if errors.Is(err, client.ErrRateLimited) && errors.As(err, &ae) {
		return min(max(ae.RetryAfter, MinWait), MaxWait), true
	}
	var ue *client.UnavailableError
	if errors.As(err, &ue) && ue.Status == 503 && ue.RetryAfter > 0 {
		return min(max(ue.RetryAfter, MinWait), MaxWait), true
	}
	return 0, false
}

// Do calls send until it returns anything but a refusal Wait recognises (429, or 503 with Retry-After): after each
// refusal it waits the answer's Retry-After (at least MinWait) and calls send again. When ctx ends during a wait it
// returns the last refusal joined with ctx's error, so the caller still sees a 429 (and keeps the record) rather than a
// success.
func Do[T any](ctx context.Context, send func(context.Context) (T, error)) (T, error) {
	for {
		v, err := send(ctx)
		d, limited := Wait(err)
		if !limited {
			return v, err
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return v, errors.Join(err, ctx.Err())
		case <-t.C:
		}
	}
}

// Recorder is what posts a record: the Go client, or a sender's wrapper of it.
type Recorder interface {
	Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error)
}

// Record posts req through r, waiting out every 429 and every 503 with Retry-After (Do).
func Record(ctx context.Context, r Recorder, req *client.RecordRequest) (*client.RecordRef, error) {
	return Do(ctx, func(ctx context.Context) (*client.RecordRef, error) { return r.Record(ctx, req) })
}
