package server

import (
	"strconv"
	"testing"
	"time"
)

// The per-sender table cannot grow without bound: a bucket idle for a full refill is dropped, and past the bound a new
// sender shares the overflow bucket instead of adding one.
func TestSenderLimiterIsBounded(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newSenderLimiter(10, 20) // refills in 2 s
	l.limit = 8
	for i := range 8 {
		if ok, _ := l.allow("s-"+strconv.Itoa(i), now); !ok {
			t.Fatalf("sender %d refused its first record", i)
		}
	}
	if l.size() != 8 {
		t.Fatalf("%d buckets", l.size())
	}
	// Full: a new sender shares the overflow bucket; the table does not grow.
	for i := range 20 {
		if ok, _ := l.allow("new-"+strconv.Itoa(i), now); !ok {
			t.Fatalf("overflow record %d refused within the burst", i)
		}
	}
	if ok, _ := l.allow("new-x", now); ok {
		t.Error("the overflow bucket has no limit")
	}
	if l.size() != 8 {
		t.Fatalf("the table grew to %d", l.size())
	}
	// After a full refill of idleness every bucket is the same as a new one and is dropped.
	later := now.Add(3 * time.Second)
	if ok, _ := l.allow("fresh", later); !ok {
		t.Fatal("a new sender refused after the sweep")
	}
	if l.size() != 1 {
		t.Fatalf("%d buckets after the idle ones were swept, want 1", l.size())
	}
}

// A sender's own bucket: the burst, then one record per 1/perSecond, and the wait it is told.
func TestSenderLimiterRefusesPastTheBurstAndRefills(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newSenderLimiter(2, 3)
	for i := range 3 {
		if ok, _ := l.allow("a", now); !ok {
			t.Fatalf("record %d of the burst refused", i)
		}
	}
	ok, wait := l.allow("a", now)
	if ok || wait <= 0 || wait > 500*time.Millisecond {
		t.Fatalf("past the burst: ok %v wait %s", ok, wait)
	}
	if ok, _ := l.allow("b", now); !ok {
		t.Fatal("another sender refused")
	}
	if ok, _ := l.allow("a", now.Add(500*time.Millisecond)); !ok {
		t.Fatal("refused after the refill of one record")
	}
}

// A tiny rate with a large burst does not overflow the idle time (which would sweep every bucket and lift the limit).
func TestSenderLimiterRefillIsCapped(t *testing.T) {
	l := newSenderLimiter(1e-6, 10_000_000)
	if got := l.refill(); got != 24*time.Hour {
		t.Fatalf("refill %s", got)
	}
	now := time.Unix(1_000_000, 0)
	l = newSenderLimiter(1e-6, 1)
	l.allow("a", now)
	if ok, _ := l.allow("a", now.Add(time.Hour)); ok {
		t.Fatal("a bucket refilled at one record in 11 days took a second record within the hour")
	}
}
