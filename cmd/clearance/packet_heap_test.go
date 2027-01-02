package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	f_log "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// The limits are about a third over what was first measured (2026-12-24): 47.2 MiB for 100,000 records, and 488 bytes a
// record between 10,000 and 100,000.
const (
	// goldHeapLimit is the most the job may hold at any point of a packet of 100,000 records, in bytes.
	goldHeapLimit = 64 << 20
	// goldHeapPerRecord is the most that may grow by, in bytes a record, from 10,000 records to 100,000.
	goldHeapPerRecord = 640
	// compareHeapPerRecord is the most that a comparison may grow by, in bytes for each record of the chain, before the packet's
	// window or after it.
	compareHeapPerRecord = 30
)

// goldGenerating is goldGenerated's chain made as it is read, with a checkpoint of all of it: the test never holds it.
type goldGenerating struct {
	t    *testing.T
	n    int64
	head evidence.Checkpoint
	part int
	next []goldStep
	tree *syncverify.Accumulator
}

func newGoldGenerating(t *testing.T, n int64) *goldGenerating {
	t.Helper()
	tree, err := syncverify.NewAccumulator(syncverify.Frontier{})
	if err != nil {
		t.Fatal(err)
	}
	return &goldGenerating{t: t, n: n, head: evidence.Start, tree: tree}
}

func (g *goldGenerating) Records(_ context.Context, from int64, limit int) ([]store.Record, error) {
	if from != g.head.Count {
		return nil, fmt.Errorf("record %d was asked for, the next is %d: the chain is read once, in order", from, g.head.Count)
	}
	var out []store.Record
	for len(out) < limit && g.head.Count < g.n {
		if len(g.next) == 0 {
			g.next = goldGeneratedPart(g.part, int(g.head.Count))
			g.part++
		}
		s := g.next[0]
		g.next = g.next[1:]
		r, _, err := evidence.Seal(g.head, s.ev, s.w)
		if err != nil {
			return nil, err
		}
		g.head = evidence.Checkpoint{Count: g.head.Count + 1, Head: r["hash"].(string)}
		if err := g.tree.Add(g.head.Head); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (g *goldGenerating) LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error) {
	root, err := g.tree.Root()
	if err != nil {
		return store.LedgerCheckpoint{}, err
	}
	signer, _ := goldKey(g.t, goldOrigin)
	n, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: goldOrigin, Size: uint64(g.head.Count), Hash: root}.Marshal())}, signer)
	return store.LedgerCheckpoint{Origin: goldOrigin, Size: g.head.Count, Root: hex.EncodeToString(root), Note: []byte(n),
		At: time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)}, err
}

func (g *goldGenerating) Attestation(context.Context, string) (store.Attestation, error) {
	return store.Attestation{Bundle: []byte(`{"made-up": true}`)}, nil
}

// goldHeap is the most the heap holds, over what it held before, at the points of a packet of n records.
func goldHeap(t *testing.T, n int64) (most int64, at string) {
	t.Helper()
	held := func() int64 {
		runtime.GC()
		runtime.GC() // what the first one let finalizers free
		var s runtime.MemStats
		runtime.ReadMemStats(&s)
		return int64(s.HeapAlloc)
	}
	src := newGoldGenerating(t, n)
	_, vkey := goldKey(t, goldOrigin)
	p := goldParams(t, packet.Params{LogKeys: []string{vkey}})
	base := held()
	seen := map[string]int{}
	ctx := packet.WithProbe(t.Context(), func(point string) {
		// Every point but these is passed once or twice.
		if every := map[string]int{"page": 20, "proofs": 10}[point]; every > 0 {
			if seen[point]++; seen[point]%every != 0 {
				return
			}
		}
		if strings.HasPrefix(point, "begin ") {
			return // the "end" before it held as much
		}
		if h := held() - base; h > most {
			most, at = h, point
		}
	})
	res, err := packet.Build(ctx, src, p)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	man, err := packet.Write(ctx, filepath.Join(t.TempDir(), "p"), res, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, v := res.Packet.Header.Chain, res.Packet.Verification
	if int64(h.Window) != n || int64(h.Carried) != n || int64(v.Ledger.ProofsCarried) != n || v.Attestations != 1 || len(man.Files) < 10 {
		t.Fatalf("the packet of %d records: %+v, %+v, %d files", n, h, v.Ledger, len(man.Files))
	}
	return most, at
}

// The job's memory stays under a limit for a window of 100,000 records of about 1 KB, all under the checkpoint. What
// grows with the window is an index, the hashes and the tree, and what the packet prints. The heap is read after a
// forced collection, so this is what the job holds, not what the process has at a moment.
func TestPacketHeapIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes what the heap holds")
	}
	if testing.Short() {
		t.Skip("a chain of 100,000 records")
	}
	const few, many = 10_000, 100_000
	small, smallAt := goldHeap(t, few)
	large, largeAt := goldHeap(t, many)
	perRecord := (large - small) / (many - few)
	t.Logf("%d records: %.1f MiB (at %q); %d records: %.1f MiB (at %q); %d bytes a record between them",
		few, float64(small)/(1<<20), smallAt, many, float64(large)/(1<<20), largeAt, perRecord)
	if large > goldHeapLimit {
		t.Errorf("%d bytes for %d records, the limit is %d", large, many, goldHeapLimit)
	}
	if perRecord > goldHeapPerRecord {
		t.Errorf("%d bytes a record, the limit is %d", perRecord, goldHeapPerRecord)
	}
}

// goldCompareHeap is the most the heap holds while a packet of window records of a chain of n is built, as the command does, and
// while it is compared with the chain, as a core does. The records are the chain's last, or its first. bundle is the packet's size
// as a core stores it.
func goldCompareHeap(t *testing.T, n, window int64, last bool) (built, compared, bundle int64) {
	t.Helper()
	held := func() int64 {
		runtime.GC()
		runtime.GC()
		var s runtime.MemStats
		runtime.ReadMemStats(&s)
		return int64(s.HeapAlloc)
	}
	_, vkey := goldKey(t, goldOrigin)
	p := goldParams(t, packet.Params{LogKeys: []string{vkey}})
	start := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	if last {
		p.From = start.Add(time.Duration(n-window) * 20 * time.Second)
	} else {
		p.To = start.Add(time.Duration(window) * 20 * time.Second)
	}
	most := func(into *int64) context.Context {
		base, pages := held(), 0
		return packet.WithProbe(t.Context(), func(point string) {
			if point == "page" {
				if pages++; pages%20 != 0 {
					return
				}
			}
			*into = max(*into, held()-base)
		})
	}
	src := newGoldGenerating(t, n)
	res, err := packet.Build(most(&built), src, p)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "p")
	if _, err := packet.Write(t.Context(), dir, res, []string{"json"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := int64(res.Packet.Header.Chain.Window); got < window-5 || got > window+5 {
		t.Fatalf("%d records in the window, not about %d", got, window)
	}
	if err := res.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := packet.PackDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	src = newGoldGenerating(t, n)
	why, err := packet.Differs(most(&compared), src, b)
	if err != nil || len(why) > 0 {
		t.Fatalf("the packet is the chain's: %v %v", why, err)
	}
	runtime.KeepAlive(b)
	return built, compared, int64(len(b.JSON))
}

// A core compares a packet with its chain in memory alone. What that takes beside the packet grows with the chain by a few bytes for
// each record and an entry for each change, and not by the records or their hashes.
func TestComparingAPacketWithALongChainIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector changes what the heap holds")
	}
	if testing.Short() {
		t.Skip("a chain of 100,000 records")
	}
	const few, many, window = 10_000, 100_000, 2_000
	mib := func(n int64) float64 { return float64(n) / (1 << 20) }
	for _, last := range []bool{true, false} {
		smallBuilt, small, _ := goldCompareHeap(t, few, window, last)
		largeBuilt, large, _ := goldCompareHeap(t, many, window, last)
		perRecord := (large - small) / (many - few)
		t.Logf("a window of %d records, the chain's last %v, of %d: built %.1f MiB, compared %.1f MiB; of %d: built %.1f MiB, compared %.1f MiB; for each record between them: built %d bytes, compared %d",
			window, last, few, mib(smallBuilt), mib(small), many, mib(largeBuilt), mib(large), (largeBuilt-smallBuilt)/(many-few), perRecord)
		if perRecord > compareHeapPerRecord {
			t.Errorf("%d bytes a record of the chain, the limit is %d", perRecord, compareHeapPerRecord)
		}
	}
	wideBuilt, wide, bundle := goldCompareHeap(t, few, few, true)
	t.Logf("a window of all %d records, a packet of %.1f MiB: built %.1f MiB, compared %.1f MiB", few, mib(bundle), mib(wideBuilt), mib(wide))
	// The largest packet a core takes, nearly: the proofs of a longer chain are longer, so a little is left.
	most := few * (packet.MaxBundleBytes * 9 / 10) / bundle
	mostBuilt, compared, bundle := goldCompareHeap(t, most, most, true)
	t.Logf("a window of all %d records, a packet of %.1f MiB: built %.1f MiB, compared %.1f MiB", most, mib(bundle), mib(mostBuilt), mib(compared))
	if bundle > packet.MaxBundleBytes || bundle < packet.MaxBundleBytes*3/4 {
		t.Errorf("a packet of %d bytes, not one near the limit of %d", bundle, packet.MaxBundleBytes)
	}
}
