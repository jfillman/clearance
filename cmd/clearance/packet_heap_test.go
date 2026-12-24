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

// ===== NOT SET YET: these two are set from the first measured run. =====
// The test prints both figures. Until they are set it holds the packet to goldHeapCeiling only.
const (
	// goldHeapLimit is the most the job may hold at any point of a packet of 100,000 records, in bytes.
	goldHeapLimit = 0
	// goldHeapPerRecord is the most that may grow by, in bytes a record, from 10,000 records to 100,000.
	goldHeapPerRecord = 0
)

// goldHeapCeiling is what goldHeapLimit must stay under, whatever is measured.
const goldHeapCeiling = 200 << 20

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
	if large >= goldHeapCeiling {
		t.Errorf("%d bytes for %d records, the ceiling is %d", large, many, int64(goldHeapCeiling))
	}
	if goldHeapLimit == 0 || goldHeapPerRecord == 0 {
		t.Log("goldHeapLimit and goldHeapPerRecord are NOT SET: only the ceiling was checked")
		return
	}
	if large > goldHeapLimit {
		t.Errorf("%d bytes for %d records, the limit is %d", large, many, int64(goldHeapLimit))
	}
	if perRecord > goldHeapPerRecord {
		t.Errorf("%d bytes a record, the limit is %d", perRecord, int64(goldHeapPerRecord))
	}
}
