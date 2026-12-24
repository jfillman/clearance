package main

// A memory harness for `clearance packet`, not a regression test. It runs only with CLEARANCE_PACKET_MEM=1:
//
//	CLEARANCE_PACKET_MEM=1 CLEARANCE_PACKET_MEM_DIR=/path/to/profiles \
//	  go test ./cmd/clearance -run TestPacketMemoryProfile -count=1 -v -timeout 60m
//	go tool pprof -top -inuse_space /path/to/profiles/n100000-file-nocp-04-built.pprof
//	go tool pprof -top -inuse_space -base <dir>/n100000-file-nocp-00-base.pprof <dir>/n100000-file-nocp-04-built.pprof
//
// CLEARANCE_PACKET_MEM_N is the record counts (default "10000,100000"). CLEARANCE_TEST_DSN adds the Postgres source.
//
// At each point it forces a collection, prints HeapAlloc (and what it gained over the point 00-base) and TotalAlloc
// since 00-base, and writes a heap profile. The points come from the job itself (packet.WithProbe): of the pages of the
// chain every fiftieth is one, of the proofs every tenth thousand; the last line gives the largest of a run.
//
// TestPacketProcessMemory, under the same setting, runs the built command as a process of its own and prints the most
// memory the system says it had (docs/packet.md gives the number). CLEARANCE_PACKET_MEM_BIN names another clearance
// binary to run instead, an older one for example.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// goldGenerated is n records shaped like a working chain, all in the window: observations with their assessments, health,
// changes with their clearances and outcomes, and one attested change. Records are about 1 KB.
func goldGenerated(n int) *goldChain {
	c := &goldChain{name: "generated", steps: make([]goldStep, 0, n)}
	for i := 0; len(c.steps) < n; i++ {
		c.steps = append(c.steps, goldGeneratedPart(i, len(c.steps))...)
	}
	c.steps = c.steps[:n]
	return c
}

// goldGeneratedPart is the i-th few records of such a chain, the first of them at seq first.
func goldGeneratedPart(i, first int) []goldStep {
	c := &goldChain{}
	start := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	blob := strings.Repeat("x", 400)
	ts := start.Add(time.Duration(first) * 20 * time.Second).Format(time.RFC3339)
	id := fmt.Sprintf("ch-%016x", i)
	ch := goldChange(id, "app-one", "prod", "cluster-one", 2)
	switch i % 5 {
	case 0:
		c.add(goldObs, goldObsEv(ts, "acct-one", "PutBucketPolicy", map[string]any{"state_change": map[string]any{"after": blob}}))
		c.add(goldObs, goldAbout(ts, "assessment", "acct-one", first, map[string]any{"coverage": "authorized-and-verified"}))
	case 1:
		c.add(goldObs, goldHealth(ts, "acct-one", "cloudtrail", "healthy", 300))
	default:
		c.add(goldCore, goldGateEv(ts, "deploy.request", "app-one", "prod", "cluster-one", map[string]any{"change": ch, "note": blob}))
		c.add(goldCore, goldGateEv(ts, "deploy.clear", "app-one", "prod", "cluster-one", map[string]any{"change": ch, "cleared_by": "policy", "note": blob}))
		c.add(goldGate, goldGateEv(ts, "deploy.outcome", "app-one", "prod", "cluster-one", map[string]any{"change": ch, "note": blob,
			"outcome": map[string]any{"applied": true, "health": "Healthy"}}))
	}
	if i == 2 {
		c.add(goldCore, goldGateEv(ts, "deploy.attestation", "app-one", "prod", "cluster-one", map[string]any{"change": ch,
			"attestation": map[string]any{"digest": goldHex('9'), "backend": "keyless"}}))
	}
	return c.steps
}

type goldMeter struct {
	t           *testing.T
	dir, prefix string
	baseHeap    int64
	baseTotal   uint64
	peak        int64
	peakAt      string
}

func (m *goldMeter) at(point string) {
	m.t.Helper()
	runtime.GC()
	runtime.GC() // the profile is of the last completed collection
	var s runtime.MemStats
	runtime.ReadMemStats(&s)
	if point == "00-base" {
		m.baseHeap, m.baseTotal = int64(s.HeapAlloc), s.TotalAlloc
	}
	if gained := int64(s.HeapAlloc) - m.baseHeap; gained > m.peak {
		m.peak, m.peakAt = gained, point
	}
	fmt.Printf("%-32s %-44s HeapAlloc=%8.1fMiB (%+9.1f) TotalAlloc=%9.1fMiB\n", m.prefix, point,
		float64(s.HeapAlloc)/(1<<20), float64(int64(s.HeapAlloc)-m.baseHeap)/(1<<20), float64(s.TotalAlloc-m.baseTotal)/(1<<20))
	f, err := os.Create(filepath.Join(m.dir, m.prefix+"-"+point+".pprof"))
	if err != nil {
		m.t.Fatal(err)
	}
	defer f.Close()
	if err := pprof.Lookup("heap").WriteTo(f, 0); err != nil {
		m.t.Fatal(err)
	}
}

// goldPoints takes the meter's points from the job's own.
func goldPoints(m *goldMeter) context.Context {
	pages, proofs := 0, 0
	stage := map[string]string{"chain-read": "02-chain-read", "replayed": "03-sections", "built": "04-built"}
	return packet.WithProbe(context.Background(), func(point string) {
		switch point {
		case "page":
			if pages++; pages%50 == 0 {
				m.at(fmt.Sprintf("01-page-%04d", pages))
			}
		case "proofs":
			if proofs++; proofs%10 == 0 {
				m.at(fmt.Sprintf("10-proofs-%06d", proofs*1000))
			}
		default:
			if p, ok := stage[point]; ok {
				m.at(p)
			} else if !strings.HasPrefix(point, "begin ") {
				m.at("10-" + strings.NewReplacer(" ", "-", "/", "-").Replace(point))
			}
		}
	})
}

// goldMeasure builds and writes one packet from r with the points.
func goldMeasure(t *testing.T, m *goldMeter, r packet.Source) {
	t.Helper()
	ctx := goldPoints(m)
	res, err := packet.Build(ctx, r, goldParams(t, packet.Params{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := packet.Write(ctx, filepath.Join(t.TempDir(), "p"), res, nil, nil); err != nil {
		t.Fatal(err)
	}
	m.at("20-written")
	if err := res.Close(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%-32s largest: %+.1fMiB at %s\n", m.prefix, float64(m.peak)/(1<<20), m.peakAt)
}

// goldDumpLedger is a dump beside the checkpoint of its chain, which a dump alone does not have.
type goldDumpLedger struct {
	*dump
	cp store.LedgerCheckpoint
}

func (g goldDumpLedger) LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error) {
	return g.cp, nil
}

func goldDump(t *testing.T, path string, st *memory.Store, n int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	for from := 0; from < n; from += 500 {
		recs, err := st.Records(context.Background(), int64(from), 500)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			c, err := canon.Canonical(r)
			if err != nil {
				t.Fatal(err)
			}
			w.Write(c)
			w.WriteByte('\n')
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPacketMemoryProfile(t *testing.T) {
	if os.Getenv("CLEARANCE_PACKET_MEM") != "1" {
		t.Skip("set CLEARANCE_PACKET_MEM=1")
	}
	runtime.MemProfileRate = 64 << 10
	dir := os.Getenv("CLEARANCE_PACKET_MEM_DIR")
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "packet-mem-"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fmt.Println("profiles in", dir)
	sizes := os.Getenv("CLEARANCE_PACKET_MEM_N")
	if sizes == "" {
		sizes = "10000,100000"
	}
	for _, s := range strings.Split(sizes, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			t.Fatal(err)
		}
		for _, checkpointed := range []bool{false, true} {
			tag := "nocp"
			if checkpointed {
				tag = "cp"
			}
			meter := func(t *testing.T, source string) *goldMeter {
				return &goldMeter{t: t, dir: dir, prefix: fmt.Sprintf("n%d-%s-%s", n, source, tag)}
			}
			// fill returns a memory store of the chain; only the hashes of what was appended are kept.
			fill := func(t *testing.T) (*memory.Store, []store.Record) {
				st := memory.New() // no Cleanup: it would keep the generating store alive under --file
				recs, _ := goldAppend(t, st, goldGenerated(n))
				for i, r := range recs {
					recs[i] = store.Record{"hash": r["hash"]}
				}
				return st, recs
			}
			// --file. A dump holds no checkpoint, so the command cannot make a checkpointed packet of one; "file-cp" adds
			// one, to show what the proofs cost beside the dump's own reading.
			t.Run(fmt.Sprintf("n%d-file-%s", n, tag), func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "chain.jsonl")
				src, hashes := fill(t)
				goldDump(t, file, src, n)
				var cp store.LedgerCheckpoint
				if checkpointed {
					goldCheckpoint(t, src, hashes, int64(n))
					var err error
					if cp, err = src.LedgerCheckpoint(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
				src.Close()
				src, hashes = nil, nil
				d, err := openDump(context.Background(), file)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close()
				m := meter(t, "file")
				m.at("00-base")
				if checkpointed {
					goldMeasure(t, m, goldDumpLedger{d, cp})
				} else {
					goldMeasure(t, m, d)
				}
			})
			// The memory store: 00-base holds the store's own copy of the chain.
			t.Run(fmt.Sprintf("n%d-memory-%s", n, tag), func(t *testing.T) {
				st, hashes := fill(t)
				if checkpointed {
					goldCheckpoint(t, st, hashes, int64(n))
				}
				m := meter(t, "memory")
				m.at("00-base")
				goldMeasure(t, m, st)
				runtime.KeepAlive(hashes)
			})
			t.Run(fmt.Sprintf("n%d-postgres-%s", n, tag), func(t *testing.T) {
				dsn := goldScratchDSN(t)
				if dsn == "" {
					t.Skip("CLEARANCE_TEST_DSN not set")
				}
				st, r := goldOpenPG(t, dsn)
				recs, _ := goldAppend(t, st, goldGenerated(n))
				if checkpointed {
					goldCheckpoint(t, st, recs, int64(n))
				}
				clear(recs)
				m := meter(t, "postgres")
				m.at("00-base")
				goldMeasure(t, m, r)
			})
		}
	}
}

// packetPeakEnv makes this test binary a small process that runs its arguments as a command and writes the command's peak
// resident memory to the file it names (TestMain). It has to be a process of its own: Linux carries the peak of the process
// that starts a command over into the command's, and the test holds the whole chain.
const packetPeakEnv = "CLEARANCE_PACKET_MEM_PEAK_FILE"

func packetPeak(file string) int {
	cmd := exec.Command(os.Args[1], os.Args[2:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	most := cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss
	if err := os.WriteFile(file, []byte(strconv.FormatInt(int64(most), 10)), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func TestPacketProcessMemory(t *testing.T) {
	if os.Getenv("CLEARANCE_PACKET_MEM") != "1" {
		t.Skip("set CLEARANCE_PACKET_MEM=1")
	}
	bin := os.Getenv("CLEARANCE_PACKET_MEM_BIN")
	if bin == "" {
		bin = filepath.Join(t.TempDir(), "clearance")
		if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	const n = 100_000
	run := func(t *testing.T, source ...string) {
		out := filepath.Join(t.TempDir(), "p")
		peak := filepath.Join(t.TempDir(), "peak")
		cmd := exec.Command(os.Args[0], append([]string{bin, "packet", "--from", "2026-10-10", "--to", "2026-11-09", "--out", out}, source...)...)
		cmd.Env = append(os.Environ(), packetPeakEnv+"="+peak)
		start := time.Now()
		if said, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, said)
		}
		raw, err := os.ReadFile(filepath.Join(out, "packet.json"))
		if err != nil {
			t.Fatal(err)
		}
		var pk struct {
			Header struct {
				Chain struct {
					Window  int `json:"records_in_window"`
					Carried int `json:"records_carried"`
				} `json:"chain"`
			} `json:"header"`
		}
		if err := json.Unmarshal(raw, &pk); err != nil || pk.Header.Chain.Window != n || pk.Header.Chain.Carried != n {
			t.Fatalf("the packet is not of %d records: %+v, %v", n, pk.Header.Chain, err)
		}
		said, err := os.ReadFile(peak)
		if err != nil {
			t.Fatal(err)
		}
		most, err := strconv.ParseInt(string(said), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "darwin" {
			most *= 1024 // kilobytes there, bytes on macOS
		}
		t.Logf("%d records on %s/%s: the process had %.0f MiB at most, in %s", n, runtime.GOOS, runtime.GOARCH, float64(most)/(1<<20), time.Since(start).Round(time.Second))
	}
	t.Run("file", func(t *testing.T) {
		st := memory.New()
		defer st.Close()
		goldAppend(t, st, goldGenerated(n))
		file := filepath.Join(t.TempDir(), "chain.jsonl")
		goldDump(t, file, st, n)
		run(t, "--file", file)
	})
	t.Run("postgres, with a checkpoint", func(t *testing.T) {
		dsn := goldScratchDSN(t)
		if dsn == "" {
			t.Skip("CLEARANCE_TEST_DSN not set")
		}
		st, _ := goldOpenPG(t, dsn)
		recs, _ := goldAppend(t, st, goldGenerated(n))
		goldCheckpoint(t, st, recs, n)
		run(t, "--dsn", dsn)
	})
}
