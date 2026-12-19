package client_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
)

// SC-5: a 429 with Retry-After (the sender is over the core's records rate; nothing was written) is waited out and the
// record sent again, once: the core is asked twice and the record is delivered once.
func TestRecordWaitsOutA429AndSendsTheRecordOnce(t *testing.T) {
	var written atomic.Int64
	var first atomic.Bool
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if first.CompareAndSwap(false, true) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error": "over this sender's records rate limit (50 records a second, burst 500): retry after 1 s"}`)
			return
		}
		written.Add(1)
		_, _ = io.WriteString(w, `{"seq": 7, "hash": "h"}`)
	})
	c := newClient(t, f.srv.URL, gw, func(o *client.Options) { o.Timeout = 5 * time.Second })
	t0 := time.Now()
	ref, err := c.Record(context.Background(), &client.RecordRequest{Kind: "run.launch", Record: client.ProviderEvent{}})
	if err != nil || ref.Seq != 7 {
		t.Fatalf("%+v %v", ref, err)
	}
	if d := time.Since(t0); d < 900*time.Millisecond {
		t.Errorf("sent again after %s, before the Retry-After", d)
	}
	if f.hits.Load() != 2 || written.Load() != 1 {
		t.Fatalf("%d requests, %d written", f.hits.Load(), written.Load())
	}
	if c.BreakerState() != client.BreakerClosed {
		t.Error("a 429 moved the breaker")
	}
}

// Past the retries, or when the wait would pass the caller's deadline, the 429 is returned with its Retry-After, for the
// caller to keep the record: ErrRateLimited, not ErrCoreUnavailable.
func TestA429PastTheRetriesIsErrRateLimitedWithRetryAfter(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error": "over"}`)
	})
	c := newClient(t, f.srv.URL, gw, func(o *client.Options) { o.Retries = -1 })
	_, err := c.Record(context.Background(), &client.RecordRequest{Kind: "run.launch"})
	var ae *client.APIError
	if !errors.Is(err, client.ErrRateLimited) || errors.Is(err, client.ErrCoreUnavailable) || !errors.As(err, &ae) ||
		ae.Status != 429 || ae.RetryAfter != 3*time.Second {
		t.Fatalf("%#v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	t0 := time.Now()
	_, err = newClient(t, f.srv.URL, gw).Record(ctx, &client.RecordRequest{Kind: "run.launch"})
	if !errors.Is(err, client.ErrRateLimited) || time.Since(t0) > 500*time.Millisecond {
		t.Fatalf("a Retry-After past the deadline: %v after %s", err, time.Since(t0))
	}
	// A 429 without Retry-After (a cap counted by the hour) is not waited out: one request.
	h := newFake(t, status(http.StatusTooManyRequests, `{"error": "30 reports an hour"}`))
	_, err = newClient(t, h.srv.URL, gw).Record(context.Background(), &client.RecordRequest{Kind: "run.launch"})
	if !errors.As(err, &ae) || ae.Status != 429 || ae.RetryAfter != 0 || h.hits.Load() != 1 {
		t.Fatalf("%#v after %d requests", err, h.hits.Load())
	}
	if errors.Is(&client.APIError{Status: 400}, client.ErrRateLimited) {
		t.Error("a 400 is ErrRateLimited")
	}
}
