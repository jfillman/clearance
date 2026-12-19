package recordretry_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/recordretry"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// Two 429s (the client waits out the first itself, Record the second), then the record is written, once.
func TestRecordWaitsOutEvery429AndWritesTheRecordOnce(t *testing.T) {
	for _, status := range retrytest.Statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			core := retrytest.NewStatus(t, status, 2, nil)
			t0 := time.Now()
			ref, err := recordretry.Record(context.Background(), core.Client(t, "p"), &client.RecordRequest{Kind: "run.launch"})
			if err != nil || ref == nil {
				t.Fatalf("%v %v", ref, err)
			}
			if d := time.Since(t0); d < 1900*time.Millisecond {
				t.Errorf("written after %s: the Retry-After waits were not made", d)
			}
			if core.Posts() != 3 || len(core.Written()) != 1 {
				t.Fatalf("%d posts, %d written", core.Posts(), len(core.Written()))
			}
		})
	}
}

// The caller's context still bounds it: the record is not written, and the error is still the 429 (the caller keeps it).
func TestRecordStopsWhenTheContextEnds(t *testing.T) {
	core := retrytest.New(t, 1000, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err := recordretry.Record(ctx, core.Client(t, "p"), &client.RecordRequest{Kind: "run.launch"})
	if !errors.Is(err, client.ErrRateLimited) || !errors.Is(err, context.DeadlineExceeded) || len(core.Written()) != 0 {
		t.Fatalf("%v, %d written", err, len(core.Written()))
	}
}

// Other errors are returned at once; a Retry-After of 0 does not spin.
func TestOnlyA429IsWaitedOutAndNeverForLessThanMinWait(t *testing.T) {
	calls := 0
	boom := errors.New("boom")
	if _, err := recordretry.Do(context.Background(), func(context.Context) (int, error) { calls++; return 0, boom }); err != boom || calls != 1 {
		t.Fatalf("%v after %d calls", err, calls)
	}
	if d, ok := recordretry.Wait(&client.APIError{Status: 429}); !ok || d != recordretry.MinWait {
		t.Fatalf("Retry-After 0: wait %s %v", d, ok)
	}
	if d, ok := recordretry.Wait(&client.APIError{Status: 429, RetryAfter: time.Hour}); !ok || d != recordretry.MaxWait {
		t.Fatalf("Retry-After 1h: wait %s %v", d, ok)
	}
	if _, ok := recordretry.Wait(&client.APIError{Status: 400}); ok {
		t.Fatal("a 400 is waited out")
	}
}

// SC-9: a 503 with Retry-After (the core is busy, nothing written) is waited out; a 503 without one (the store failed,
// the record may be written) is not: the caller's outage handling keeps it.
func TestABusy503IsWaitedOutAndAPlain503IsNot(t *testing.T) {
	if d, ok := recordretry.Wait(&client.UnavailableError{Status: 503, RetryAfter: 2 * time.Second}); !ok || d != 2*time.Second {
		t.Fatalf("busy 503: wait %s %v", d, ok)
	}
	if _, ok := recordretry.Wait(&client.UnavailableError{Status: 503}); ok {
		t.Fatal("a 503 without Retry-After is waited out")
	}
	if _, ok := recordretry.Wait(&client.UnavailableError{Status: 500, RetryAfter: time.Second}); ok {
		t.Fatal("a 500 is waited out")
	}
}
