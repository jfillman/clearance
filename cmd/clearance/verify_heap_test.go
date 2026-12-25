package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/verify"
)

// The limits are about a third over what was first measured (2026-12-25): 21.7 MiB for 100,000 records, while the text of
// packet.json is held, and 221 bytes a record between 10,000 and 100,000. Before, the verifier held about 5,900 bytes a
// record (measured at 10,000).
const (
	// verifyHeapLimit is the most the verifier may hold at any point of a packet of 100,000 records, in bytes.
	verifyHeapLimit = 30 << 20
	// verifyHeapPerRecord is the most that may grow by, in bytes a record, from 10,000 records to 100,000.
	verifyHeapPerRecord = 300
)

// verifyHeap is the most the heap holds, over what it held before, at the points of verifying a packet of n records.
func verifyHeap(t *testing.T, n int64) (most int64, at string) {
	t.Helper()
	held := func() int64 {
		runtime.GC()
		runtime.GC() // what the first one let finalizers free
		var s runtime.MemStats
		runtime.ReadMemStats(&s)
		return int64(s.HeapAlloc)
	}
	dir := verifyLongPacket(t, n)
	o := verifyGoldKeys(t)
	base := held()
	seen := map[string]int{}
	o.Probe = func(point string) {
		seen[point]++
		if every := map[string]int{"records": 10, "proofs": 10}[point]; every > 0 && seen[point]%every != 0 {
			return
		}
		h := held() - base
		if h > most {
			most, at = h, point
		}
		t.Logf("%d records, %s %d: %.1f MiB", n, point, seen[point], float64(h)/(1<<20))
	}
	rep := verify.Verify(dir, o)
	if seen["records"] != int(n/1000) || seen["proofs"] != int(n/1000) || seen["packet.json"] != 1 || seen["end"] != 1 {
		t.Fatalf("the points passed: %v", seen)
	}
	for _, c := range rep.Checks {
		// The bundle is made up, and nothing says who the witnesses are.
		if c.Status != verify.Pass && !strings.HasPrefix(c.Name, "attestation of ") && c.Name != "ledger: witness countersignatures" {
			t.Fatalf("%s: %s: %s %v", c.Name, c.Status, c.Detail, c.Findings)
		}
	}
	return most, at
}

// The verifier's memory stays under a limit for the packet TestPacketHeapIsBounded makes: 100,000 records of about 1 KB,
// all under the checkpoint. The heap is read after a forced collection, so this is what the verifier holds, not what
// the process has at a moment.
func TestVerifyHeapIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes what the heap holds")
	}
	if testing.Short() {
		t.Skip("a packet of 100,000 records")
	}
	const few, many = 10_000, 100_000
	small, smallAt := verifyHeap(t, few)
	large, largeAt := verifyHeap(t, many)
	perRecord := (large - small) / (many - few)
	t.Logf("%d records: %.1f MiB (at %q); %d records: %.1f MiB (at %q); %d bytes a record between them",
		few, float64(small)/(1<<20), smallAt, many, float64(large)/(1<<20), largeAt, perRecord)
	if large > verifyHeapLimit {
		t.Errorf("%d bytes for %d records, the limit is %d", large, many, verifyHeapLimit)
	}
	if perRecord > verifyHeapPerRecord {
		t.Errorf("%d bytes a record, the limit is %d", perRecord, verifyHeapPerRecord)
	}
}
