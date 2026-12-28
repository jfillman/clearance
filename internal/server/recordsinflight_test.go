package server_test

// SC-9: a bound on POST /v1/records' writes in flight, through the whole core over HTTP.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

// inflightFixture is the observed fixture with the records rate off (SC-5 is not under test) and the given bound.
func inflightFixture(t *testing.T, b server.RecordsInflight) *fixture {
	t.Helper()
	f := observedFixture(t)
	cfg := f.core.Config
	cfg.RecordsLimit = server.RecordsLimit{}
	cfg.RecordsInflight = b
	return newFixture(t, cfg)
}

// countingStore counts the duplicate lookups (EventRecord) made through the server.
type countingStore struct {
	store.Store
	lookups atomic.Int64
}

func (c *countingStore) EventRecord(ctx context.Context, provider, kind, source, eventID string, outside bool) (store.Record, error) {
	c.lookups.Add(1)
	return c.Store.EventRecord(ctx, provider, kind, source, eventID, outside)
}

func (f *fixture) inChain(t *testing.T, eventID string) bool {
	t.Helper()
	for _, r := range f.records() {
		if src, _ := r["source"].(map[string]any); src != nil && src["event_id"] == eventID {
			return true
		}
	}
	return false
}

func TestWithTheSlotsFullAWriteIs503WithRetryAfterWithinTheWaitAndWritesNothing(t *testing.T) {
	f := inflightFixture(t, server.RecordsInflight{Max: 2, Wait: 300 * time.Millisecond})
	release := f.core.Server.HoldRecordSlots(2)
	defer func() { release() }()
	if m := f.rejectedMetrics(t); !strings.Contains(m, "clearance_records_inflight 2\n") {
		t.Errorf("gauge with two slots held:\n%s", m)
	}
	before := len(f.records())
	t0 := time.Now()
	code, retry, body := f.postRaw(t, observer, "fake-trail", "observation", observation("busy-1", "RunInstances", true))
	took := time.Since(t0)
	if code != http.StatusServiceUnavailable || retry != "1" {
		t.Fatalf("slots full: %d Retry-After %q %v", code, retry, body)
	}
	if took < 250*time.Millisecond || took > 2*time.Second {
		t.Errorf("answered after %s: want about the 300ms wait", took)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "busy") {
		t.Errorf("the error body does not say the core is busy: %v", body)
	}
	if len(f.records()) != before || f.inChain(t, "busy-1") {
		t.Fatal("a refused write changed the chain")
	}
	if m := f.rejectedMetrics(t); !strings.Contains(m, `clearance_records_rejected_total{source="fake-trail",reason="busy"} 1`+"\n") {
		t.Errorf("counter:\n%s", m)
	}
	// Released, the same record is written: nothing of it was kept (no de-duplication key was taken).
	release()
	release = func() {}
	if code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("busy-1", "RunInstances", true)); code != 200 || body["duplicate"] == true {
		t.Fatalf("sent again: %d %v", code, body)
	}
	if m := f.rejectedMetrics(t); !strings.Contains(m, "clearance_records_inflight 0\n") {
		t.Errorf("gauge after the write:\n%s", m)
	}
}

func TestAFreedSlotLetsAWaiterIn(t *testing.T) {
	f := inflightFixture(t, server.RecordsInflight{Max: 1, Wait: 5 * time.Second})
	release := f.core.Server.HoldRecordSlots(1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		release()
	}()
	t0 := time.Now()
	code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("waiter", "RunInstances", true))
	if code != 200 {
		t.Fatalf("the waiter: %d %v", code, body)
	}
	if d := time.Since(t0); d < 250*time.Millisecond {
		t.Errorf("written after %s, before the slot was freed", d)
	}
	if !f.inChain(t, "waiter") {
		t.Fatal("the waiter's record is not in the chain")
	}
}

func TestARequestWhoseContextEndsWhileItWaitsForTheEventLockDoesNoLookup(t *testing.T) {
	f := inflightFixture(t, server.RecordsInflight{Max: 4, Wait: time.Second})
	cs := &countingStore{}
	cs.Store = f.core.Server.SwapStore(cs)
	var once sync.Once
	held := f.core.Server.HoldEventLock()
	unlock := func() { once.Do(held) }
	defer unlock()
	raw, _ := json.Marshal(map[string]any{"provider": "fake-trail", "kind": "observation", "record": observation("gave-up", "RunInstances", true)})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", f.srv.URL+"/v1/records", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+observer)
	if resp, err := f.srv.Client().Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("answered %d with the event lock held", resp.StatusCode)
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	// The server sees the client go and the request's context end; it leaves the lock's queue and frees its slot.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.rejectedMetrics(t), "clearance_records_inflight 0\n") {
		if time.Now().After(deadline) {
			t.Fatalf("the request did not give up:\n%s", f.rejectedMetrics(t))
		}
		time.Sleep(20 * time.Millisecond)
	}
	unlock()
	if n := cs.lookups.Load(); n != 0 {
		t.Fatalf("%d lookups by a request that gave up", n)
	}
	if f.inChain(t, "gave-up") {
		t.Fatal("the record of a request that gave up is in the chain")
	}
	// A client that went away is not load: it is not counted as busy.
	if m := f.rejectedMetrics(t); strings.Contains(m, `reason="busy"`) {
		t.Errorf("a request that gave up was counted as busy:\n%s", m)
	}
	// The lock works afterwards: the next write looks up once and is written.
	if code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("after", "RunInstances", true)); code != 200 || cs.lookups.Load() != 1 {
		t.Fatalf("after: %d %v, %d lookups", code, body, cs.lookups.Load())
	}
}

func TestZeroSlotsTurnTheGateOff(t *testing.T) {
	f := inflightFixture(t, server.RecordsInflight{})
	for i := range 20 {
		if code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("off-"+strconv.Itoa(i), "RunInstances", true)); code != 200 {
			t.Fatalf("write %d with no bound: %d %v", i, code, body)
		}
	}
	if m := f.rejectedMetrics(t); strings.Contains(m, `reason="busy"`) || !strings.Contains(m, "clearance_records_inflight 0\n") {
		t.Errorf("metrics with no bound:\n%s", m)
	}
	if b, err := server.ParseRecordsInflight("0", ""); err != nil || b.Max != 0 {
		t.Fatalf("CLEARANCE_RECORDS_INFLIGHT=0: %+v %v", b, err)
	}
}

func TestParseRecordsInflight(t *testing.T) {
	if b, err := server.ParseRecordsInflight("", ""); err != nil || b.Max != 64 || b.Wait != 2*time.Second {
		t.Errorf("defaults %+v %v, want 64 and 2s", b, err)
	}
	if b, err := server.ParseRecordsInflight("128", "500ms"); err != nil || b.Max != 128 || b.Wait != 500*time.Millisecond {
		t.Errorf("128/500ms: %+v %v", b, err)
	}
	if b, err := server.ParseRecordsInflight("8", "0s"); err != nil || b.Wait != 0 {
		t.Errorf("a wait of 0: %+v %v", b, err)
	}
	for _, c := range [][2]string{{"-1", ""}, {"x", ""}, {"1.5", ""}, {"100001", ""}, {"", "-1s"}, {"", "2"}, {"", "21s"}} {
		if _, err := server.ParseRecordsInflight(c[0], c[1]); err == nil {
			t.Errorf("slots %q wait %q accepted", c[0], c[1])
		}
	}
}

// A request whose own context ends while it waits for a slot is not load: it leaves the wait early and is not counted as
// busy.
func TestARequestThatGivesUpWaitingForASlotIsNotCountedAsBusy(t *testing.T) {
	f := inflightFixture(t, server.RecordsInflight{Max: 1, Wait: 10 * time.Second})
	release := f.core.Server.HoldRecordSlots(1)
	defer func() { release() }()
	raw, _ := json.Marshal(map[string]any{"provider": "fake-trail", "kind": "observation", "record": observation("left", "RunInstances", true)})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", f.srv.URL+"/v1/records", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+observer)
	if resp, err := f.srv.Client().Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("answered %d with the slots full", resp.StatusCode)
	}
	time.Sleep(time.Second)
	if m := f.rejectedMetrics(t); strings.Contains(m, `reason="busy"`) {
		t.Errorf("a request that gave up was counted as busy:\n%s", m)
	}
	release()
	release = func() {}
	if f.inChain(t, "left") {
		t.Fatal("the record of a request that gave up is in the chain")
	}
}

// refusingStore refuses every write with err.
type refusingStore struct {
	store.Store
	err error
}

func (f *refusingStore) Atomic(context.Context, func(store.Tx) error) error { return f.err }

// A core in chain-suspect tells a provider so: a retry does not help. Any other failure of the store keeps the plain message.
func TestARecordRefusedForChainSuspectSaysSo(t *testing.T) {
	f := inflightFixture(t, server.RecordsInflight{})
	fs := &refusingStore{}
	fs.Store = f.core.Server.SwapStore(fs)
	for _, c := range []struct {
		err     error
		suspect bool
	}{{fmt.Errorf("pg: %w", store.ErrChainSuspect), true}, {errors.New("the database is away"), false}} {
		fs.err = c.err
		code, retry, body := f.postRaw(t, observer, "fake-trail", "observation", observation("suspect", "RunInstances", true))
		msg, _ := body["error"].(string)
		if code != http.StatusServiceUnavailable || retry != "" || len(body) != 1 || strings.Contains(msg, "chain-suspect") != c.suspect ||
			(msg == "the record could not be recorded") == c.suspect {
			t.Errorf("%v: %d Retry-After %q %v", c.err, code, retry, body)
		}
	}
}
