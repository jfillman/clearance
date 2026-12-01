package syncrecv

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestOffByDefaultAndASettingWithItOffIsRefused(t *testing.T) {
	if c, err := FromEnv(env(nil)); c != nil || err != nil {
		t.Fatalf("%v %v", c, err)
	}
	if c, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "false"})); c != nil || err != nil {
		t.Fatalf("%v %v", c, err)
	}
	for _, k := range envNames {
		_, err := FromEnv(env(map[string]string{k: "1"}))
		if err == nil || !strings.Contains(err.Error(), k) || !strings.Contains(err.Error(), "silently do nothing") {
			t.Errorf("%s with the receiver off: %v", k, err)
		}
	}
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "yes"})); err == nil {
		t.Error("yes is not true")
	}
	// The sender's settings are not the receiver's.
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_SEND_MAX_BODY": "1"})); err != nil {
		t.Errorf("a sender setting is the sender's: %v", err)
	}
}

func TestDefaultsAndRefusals(t *testing.T) {
	c, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "true"}))
	if err != nil || c.MaxEntries != 100 || c.MaxBody != 1<<20 || c.RequestsPerSecond != 20 || c.BytesPerSecond != 4<<20 ||
		c.MaxQueue != 32 || c.RefusalInterval != time.Hour {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_MAX_ENTRIES": "7", "CLEARANCE_SYNC_MAX_BODY": "65536",
		"CLEARANCE_SYNC_RATE": "5, 1000", "CLEARANCE_SYNC_MAX_QUEUE": "2", "CLEARANCE_SYNC_REFUSAL_INTERVAL": "10m"}))
	if err != nil || c.MaxEntries != 7 || c.MaxBody != 65536 || c.RequestsPerSecond != 5 || c.BytesPerSecond != 1000 || c.MaxQueue != 2 ||
		c.RefusalInterval != 10*time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"entries over the ceiling":  {"CLEARANCE_SYNC_MAX_ENTRIES": "501"},
		"body over the ceiling":     {"CLEARANCE_SYNC_MAX_BODY": "4194305"},
		"a body under one entry":    {"CLEARANCE_SYNC_MAX_BODY": "16384"},
		"not a number":              {"CLEARANCE_SYNC_MAX_ENTRIES": "many"},
		"zero":                      {"CLEARANCE_SYNC_MAX_QUEUE": "0"},
		"a rate that is one number": {"CLEARANCE_SYNC_RATE": "20"},
		"a rate of zero":            {"CLEARANCE_SYNC_RATE": "0,100"},
		"a rate over the ceiling":   {"CLEARANCE_SYNC_RATE": "2000000000,1"},
		"an interval too short":     {"CLEARANCE_SYNC_REFUSAL_INTERVAL": "1s"},
		"an interval too long":      {"CLEARANCE_SYNC_REFUSAL_INTERVAL": "48h"},
		"an interval that is not":   {"CLEARANCE_SYNC_REFUSAL_INTERVAL": "soon"},
	} {
		m["CLEARANCE_SYNC_RECEIVE"] = "true"
		if c, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
}

func TestLimiter(t *testing.T) {
	c, _ := Config{RequestsPerSecond: 2, BytesPerSecond: 100, MaxBody: 20000}.Resolved()
	l := NewLimiter(c)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if ok, _ := l.Request("a", now); !ok {
			t.Fatalf("request %d", i)
		}
	}
	ok, wait := l.Request("a", now)
	if ok || wait != 1 {
		t.Fatalf("third: %v %d", ok, wait)
	}
	if ok, _ := l.Request("b", now); !ok {
		t.Fatal("another principal has its own bucket")
	}
	if ok, _ := l.Request("a", now.Add(500*time.Millisecond)); !ok {
		t.Fatal("half a second at 2 per second is one request")
	}
	// Bytes: the bucket holds at least one maximal body, so one is never refused for its size, and then waits are exact.
	if ok, _ := l.Bytes("a", 20000, now); !ok {
		t.Fatal("a body at the limit")
	}
	ok, wait = l.Bytes("a", 1000, now)
	if ok || wait != 10 {
		t.Fatalf("bytes: %v %d", ok, wait)
	}
	if ok, _ := l.Bytes("a", 1000, now.Add(11*time.Second)); !ok {
		t.Fatal("after the wait it said")
	}
}

func TestQueueAndCounters(t *testing.T) {
	s := NewStats(2)
	if !s.Enter() || !s.Enter() || s.Enter() {
		t.Fatal("two places")
	}
	s.Leave()
	if !s.Enter() {
		t.Fatal("a place was given back")
	}
	s.Entries.Count(ResultOK)
	s.Entries.Batch(5, 4, 1)
	s.Entries.Batch(3, 3, 0)
	st := s.Status()
	if st.Queue.Depth != 2 || st.Queue.Limit != 2 || st.Entries.Requests.OK != 1 || st.Entries.Acked != 7 || st.Entries.Duplicate != 1 ||
		st.Entries.BatchSize != (BatchSize{Batches: 2, Entries: 8, Last: 3, Max: 5}) {
		t.Errorf("%+v", st)
	}
}

// An explicit zero (or any interval outside the documented range) is refused, not silently replaced by the default.
func TestAnExplicitRefusalIntervalOutsideTheRangeIsRefused(t *testing.T) {
	for _, v := range []string{"0s", "0", "59s", "25h"} {
		if c, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_REFUSAL_INTERVAL": v})); err == nil {
			t.Errorf("%s accepted: %+v", v, c)
		}
	}
	if c, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_REFUSAL_INTERVAL": "1m"})); err != nil || c.RefusalInterval != time.Minute {
		t.Errorf("1m: %v %v", c, err)
	}
}

// An idle bucket that still owes bytes is not reclaimed to make room, and a full table of debtors refuses a new principal
// instead of handing anyone a fresh budget.
func TestTheLimiterKeepsDebtWhenTheTableIsFull(t *testing.T) {
	c, _ := Config{RequestsPerSecond: 2, BytesPerSecond: 100, MaxBody: 20000}.Resolved()
	l := NewLimiter(c)
	l.max = 3
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if ok, _ := l.Bytes("debtor", 20000, now); !ok {
		t.Fatal("first body")
	}
	l.Request("b", now)
	l.Request("c", now)
	// Table full (3). Two seconds on: "b" and "c" still owe a request token each (2 per second refills them in a second, so
	// they are full again), "debtor" owes 19800 bytes.
	later := now.Add(2 * time.Second)
	if ok, _ := l.Request("d", later); !ok {
		t.Fatal("a new principal is admitted once b and c have recovered")
	}
	if ok, wait := l.Bytes("debtor", 20000, later); ok || wait < 190 {
		t.Fatalf("the debtor was handed a fresh budget: ok=%v wait=%d", ok, wait)
	}
	// Now fill the table with debtors only: a new principal is refused, and nobody's debt is cleared.
	l2 := NewLimiter(c)
	l2.max = 2
	l2.Request("x", now)
	l2.Request("x", now) // x has no request tokens left
	l2.Request("y", now)
	l2.Request("y", now)
	if ok, wait := l2.Request("z", now); ok || wait < 1 {
		t.Fatalf("a new principal in a table of debtors: ok=%v wait=%d", ok, wait)
	}
	if ok, _ := l2.Request("x", now); ok {
		t.Fatal("x was handed a fresh request budget by the crowding")
	}
	if ok, _ := l2.Request("z", now.Add(time.Second)); !ok {
		t.Fatal("z is admitted when a bucket has recovered")
	}
}

func TestHasBytesTakesNothing(t *testing.T) {
	c, _ := Config{RequestsPerSecond: 2, BytesPerSecond: 100, MaxBody: 20000}.Resolved()
	l := NewLimiter(c)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if ok, _ := l.HasBytes("a", now); !ok {
			t.Fatal("a full bucket has bytes")
		}
	}
	if ok, _ := l.Bytes("a", 20000, now); !ok {
		t.Fatal("HasBytes took from the bucket")
	}
	if ok, wait := l.HasBytes("a", now); ok || wait != 1 {
		t.Fatalf("an empty bucket: %v %d", ok, wait)
	}
	if ok, _ := l.HasBytes("a", now.Add(time.Second)); !ok {
		t.Fatal("a second refills 100 bytes")
	}
}
