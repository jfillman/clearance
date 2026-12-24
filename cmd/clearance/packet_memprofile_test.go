package main

// A memory harness for `clearance packet`, not a regression test. It runs only with CLEARANCE_PACKET_MEM=1:
//
//	CLEARANCE_PACKET_MEM=1 CLEARANCE_PACKET_MEM_DIR=/path/to/profiles \
//	  go test ./cmd/clearance -run TestPacketMemoryProfile -count=1 -v -timeout 60m
//	go tool pprof -top -inuse_space /path/to/profiles/n100000-file-nocp-05-built.pprof
//	go tool pprof -top -inuse_space -base <dir>/n100000-file-nocp-00-base.pprof <dir>/n100000-file-nocp-05-built.pprof
//
// CLEARANCE_PACKET_MEM_N is the record counts (default "10000,100000"). CLEARANCE_TEST_DSN adds the Postgres source.
//
// At each point it forces a collection, prints HeapAlloc (and what it gained over the point 00-base) and TotalAlloc
// since 00-base, and writes a heap profile. The points inside Build come from the store's calls. packet.Write has no
// hook, so its files are made here a second time, the way write.go makes them and held as it holds them; the harness
// fails if those bytes are not the ones Write wrote.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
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
	start := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	blob := strings.Repeat("x", 400)
	for i := 0; len(c.steps) < n; i++ {
		ts := start.Add(time.Duration(len(c.steps)) * 20 * time.Second).Format(time.RFC3339)
		id := fmt.Sprintf("ch-%016x", i)
		ch := goldChange(id, "app-one", "prod", "cluster-one", 2)
		switch i % 5 {
		case 0:
			c.add(goldObs, goldObsEv(ts, "acct-one", "PutBucketPolicy", map[string]any{"state_change": map[string]any{"after": blob}}))
			c.add(goldObs, goldAbout(ts, "assessment", "acct-one", c.last(), map[string]any{"coverage": "authorized-and-verified"}))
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
	}
	c.steps = c.steps[:n]
	return c
}

type goldMeter struct {
	t           *testing.T
	dir, prefix string
	baseHeap    int64
	baseTotal   uint64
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
	fmt.Printf("%-32s %-28s HeapAlloc=%8.1fMiB (%+9.1f) TotalAlloc=%9.1fMiB\n", m.prefix, point,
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

// goldMetered takes points from the calls Build makes: the checkpoint is asked for once the chain has been read, and
// the first attestation once the sections and the proofs are built.
type goldMetered struct {
	store.Reader
	m        *goldMeter
	attested bool
}

func (g *goldMetered) LedgerCheckpoint(ctx context.Context) (store.LedgerCheckpoint, error) {
	g.m.at("03-chain-read")
	return g.Reader.(interface {
		LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error)
	}).LedgerCheckpoint(ctx)
}

func (g *goldMetered) Attestation(ctx context.Context, id string) (store.Attestation, error) {
	if !g.attested {
		g.attested = true
		g.m.at("04-sections-and-proofs")
	}
	return g.Reader.Attestation(ctx, id)
}

// goldReplay makes the files of res as write.go does, taking a point after each step, and returns their digests.
func goldReplay(t *testing.T, m *goldMeter, res *packet.Result) map[string]string {
	t.Helper()
	files := map[string][]byte{}
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	// canonJSON, step by step.
	encode := func(point string, v any) []byte {
		raw, err := json.Marshal(v)
		check(err)
		m.at(point + "-a-marshalled")
		parsed, err := canon.Parse(raw)
		check(err)
		m.at(point + "-b-parsed")
		out, err := canon.Canonical(parsed)
		check(err)
		m.at(point + "-c-canonical")
		runtime.KeepAlive(raw)
		runtime.KeepAlive(parsed)
		return out
	}
	pk := res.Packet
	oscal, err := packet.OSCAL(res.Mappings)
	check(err)
	files[packet.FileOSCAL] = oscal
	pk.Verification.OSCAL = packet.FileOSCAL + " (unsigned: no signing key was given to the job)"
	var rec []byte
	for _, r := range res.Records {
		c, err := canon.Canonical(r)
		check(err)
		rec = append(append(rec, c...), '\n')
	}
	files[packet.FileRecords] = rec
	m.at("10-records-jsonl")
	if len(res.Proofs) > 0 {
		files[packet.FileProofs] = encode("11-proofs", map[string]any{"schema": "clearance.packet-proofs/v1", "origin": pk.Verification.Ledger.Origin,
			"tree_size": pk.Verification.Ledger.Size, "root": pk.Verification.Ledger.Root, "proofs": res.Proofs})
	}
	for n, b := range map[string][]byte{packet.FileCheckpoint: res.Checkpoint, packet.FileLogKeys: res.LogKeys, packet.FilePolicy: res.WitnessPolicy} {
		if len(b) > 0 {
			files[n] = b
		}
	}
	for id, b := range res.Bundles {
		files[packet.DirAttestations+"/"+id+".json"] = b
	}
	files["packet.json"] = append(encode("12-packet-json", pk), '\n')
	m.at("12-packet-json-d-held")
	csvs, err := packet.CSVs(pk)
	check(err)
	for n, b := range csvs {
		files["csv/"+n] = b
	}
	m.at("13-csv")
	files["packet.pdf"] = packet.PDF(pk)
	m.at("14-pdf")
	out := map[string]string{}
	for n, b := range files {
		out[n] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	runtime.KeepAlive(res)
	return out
}

// goldMeasure builds and writes one packet from r with the points.
func goldMeasure(t *testing.T, m *goldMeter, r store.Reader) {
	t.Helper()
	ctx := context.Background()
	res, err := packet.Build(ctx, &goldMetered{Reader: r, m: m}, goldParams(t, packet.Params{}))
	if err != nil {
		t.Fatal(err)
	}
	m.at("05-built")
	replayed := goldReplay(t, m, res)
	m.at("20-before-write")
	man, err := packet.Write(ctx, filepath.Join(t.TempDir(), "p"), res, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.at("21-written")
	goldSame(t, "the harness's copy of write.go has drifted", man.Files, replayed)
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
			// --file. A dump holds no checkpoint, so the command cannot make a checkpointed packet of one; "file-cp" adds a
			// checkpoint to the loaded store, to show what the proofs cost beside the dump's own reading.
			t.Run(fmt.Sprintf("n%d-file-%s", n, tag), func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "chain.jsonl")
				src, hashes := fill(t)
				goldDump(t, file, src, n)
				src.Close()
				src = nil
				m := meter(t, "file")
				m.at("00-base")
				recs, err := readJSONL(file)
				if err != nil {
					t.Fatal(err)
				}
				m.at("01-dump-parsed")
				st, err := memory.Load(recs)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				m.at("02-dump-loaded")
				runtime.KeepAlive(recs)
				recs = nil
				if checkpointed {
					goldCheckpoint(t, st, hashes, int64(n))
				}
				goldMeasure(t, m, st)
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
