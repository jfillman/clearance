package main

// Golden packets: what `clearance packet` writes for fixed chains, compared file by file, by digest, with a committed
// MANIFEST.json (which lists the SHA-256 of every other file of a packet; goldDigests checks that it does). They were
// made before the packet stopped holding the whole chain in memory, so a difference is a change in the output.
//
//	go test ./cmd/clearance -run 'TestPacketGolden' -count=1            compare
//	go test ./cmd/clearance -run 'TestPacketGolden' -count=1 -update    write testdata/packet-goldens
//
// With CLEARANCE_TEST_DSN set every case also runs on Postgres. CLEARANCE_GOLDEN_OUT=<dir> keeps the written packets
// there, to read what differs.
//
// A golden <chain>.<case>.json is what every store gives. <chain>.<case>.file.json exists only where a dump cannot give
// the same bytes, because a dump holds records and nothing else: a chain with a ledger checkpoint (no checkpoint, so no
// proofs and another ledger state) or with a stored attestation bundle (none, so it is listed as missing).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	f_log "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

var goldUpdate = flag.Bool("update", false, "write testdata/packet-goldens")

const (
	goldDir    = "testdata/packet-goldens"
	goldOrigin = "made-up-log"
	goldStream = "site-a"
)

// goldKey is a log key fixed by its name, in the signed-note text forms.
func goldKey(t testing.TB, name string) (note.Signer, string) {
	t.Helper()
	seed := sha256.Sum256([]byte("packet-golden:" + name))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	tagged := append([]byte{1}, pub...)
	id := sha256.Sum256(append([]byte(name+"\n"), tagged...))
	hash := binary.BigEndian.Uint32(id[:4])
	signer, err := note.NewSigner(fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, hash, base64.StdEncoding.EncodeToString(append([]byte{1}, seed[:]...))))
	if err != nil {
		t.Fatal(err)
	}
	return signer, fmt.Sprintf("%s+%08x+%s", name, hash, base64.StdEncoding.EncodeToString(tagged))
}

// goldSigner signs OSCAL with its own digest, so the DSSE file is the same every run (ECDSA signatures are not).
type goldSigner struct{ err error }

func (goldSigner) KeyID() string            { return "made-up-key" }
func (goldSigner) Public() *ecdsa.PublicKey { return nil }
func (s goldSigner) Sign(_ context.Context, d []byte) ([]byte, error) {
	return slices.Clone(d), s.err
}

// goldStore is what a chain is written into: the memory store or store/pg.
type goldStore interface {
	Atomic(ctx context.Context, fn func(store.Tx) error) error
	PutLedgerCheckpoint(ctx context.Context, cp store.LedgerCheckpoint) error
}

// goldAppend writes c into st, 500 records a transaction, and returns the records' hashes and the marked seqs.
func goldAppend(t testing.TB, st goldStore, c *goldChain) (recs []store.Record, marks map[string]int64) {
	t.Helper()
	ctx := context.Background()
	marks = map[string]int64{}
	for i := 0; i < len(c.steps); i += 500 {
		if err := st.Atomic(ctx, func(tx store.Tx) error {
			for j := i; j < min(i+500, len(c.steps)); j++ {
				s := c.steps[j]
				rec, err := tx.Append(ctx, s.ev, s.w)
				if err != nil {
					return fmt.Errorf("record %d: %w", j, err)
				}
				recs = append(recs, rec)
				if s.mark != "" {
					marks[s.mark] = int64(j)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 10, 12, 8, 22, 0, 0, time.UTC)
	for id, bundle := range c.atts {
		if err := st.Atomic(ctx, func(tx store.Tx) error {
			return tx.PutAttestation(ctx, store.Attestation{ChangeID: id, Digest: goldHex('9'), Backend: "keyless", KeyID: "k1", CreatedAt: at, Bundle: []byte(bundle)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	return recs, marks
}

func goldHashes(t testing.TB, recs []store.Record) [][]byte {
	t.Helper()
	out := make([][]byte, len(recs))
	for i, r := range recs {
		h, err := hex.DecodeString(r["hash"].(string))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = h
	}
	return out
}

// goldNote is the signed checkpoint over the first size records, and its root in hex.
func goldNote(t testing.TB, origin string, hashes [][]byte, size int64) (string, string) {
	t.Helper()
	root, err := ledger.NewTree(hashes).Root(size)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := goldKey(t, origin)
	n, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: origin, Size: uint64(size), Hash: root}.Marshal())}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(n), hex.EncodeToString(root)
}

func goldCheckpoint(t testing.TB, st goldStore, recs []store.Record, size int64) {
	t.Helper()
	n, root := goldNote(t, goldOrigin, goldHashes(t, recs), size)
	if err := st.PutLedgerCheckpoint(context.Background(), store.LedgerCheckpoint{Origin: goldOrigin, Size: size, Root: root, Note: []byte(n),
		At: time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
}

// goldLoadStream puts recs into st as a mirrored stream, with a checkpoint of size records when size > 0.
func goldLoadStream(t testing.TB, st goldStore, recs []store.Record, size int64) {
	t.Helper()
	ctx := context.Background()
	_, vkey := goldKey(t, goldOrigin)
	acc, err := syncverify.NewAccumulator(syncverify.Frontier{})
	if err != nil {
		t.Fatal(err)
	}
	var rows []store.SyncRecord
	var fronts []syncverify.Frontier
	fronts = append(fronts, acc.Frontier())
	for i, r := range recs {
		c, err := canon.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		h := r["hash"].(string)
		rows = append(rows, store.SyncRecord{Seq: int64(i), Hash: h, Tool: fmt.Sprint(r["tool"]), Raw: c})
		if err := acc.Add(h); err != nil {
			t.Fatal(err)
		}
		fronts = append(fronts, acc.Frontier())
	}
	write := func(fn func(store.SyncWriter) error) {
		if err := st.Atomic(ctx, func(tx store.Tx) error { return fn(tx.(store.SyncWriter)) }); err != nil {
			t.Fatal(err)
		}
	}
	write(func(w store.SyncWriter) error {
		return w.RegisterSyncStream(ctx, store.SyncStream{ID: goldStream, Origin: goldOrigin, VKeys: []string{vkey}, Principals: []string{"a"},
			Binding: store.SyncBindingCheckpoint, AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}})
	})
	var was int64
	push := func(to, attested int64, cp *store.SyncCheckpoint) {
		hash := syncverify.Genesis
		if was > 0 {
			hash = rows[was-1].Hash
		}
		b := store.SyncBatch{Stream: goldStream, WasCount: was, WasHash: hash, Records: rows[was:to], HeadCount: to, HeadHash: rows[to-1].Hash,
			Frontier: syncstream.Hex(fronts[to]), AttestedCount: attested, Checkpoint: cp}
		write(func(w store.SyncWriter) error { return w.AppendSyncBatch(ctx, b) })
		was = to
	}
	if size > 0 {
		n, root := goldNote(t, goldOrigin, goldHashes(t, recs), size)
		push(size, size, &store.SyncCheckpoint{Stream: goldStream, Size: size, Root: root, Note: n})
	}
	if was < int64(len(rows)) {
		push(int64(len(rows)), size, nil)
	}
}

var goldDBs atomic.Int64

// goldScratchDSN is a new database on CLEARANCE_TEST_DSN's server, "" when that is not set.
func goldScratchDSN(t testing.TB) string {
	t.Helper()
	admin := os.Getenv("CLEARANCE_TEST_DSN")
	if admin == "" {
		return ""
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("clr_gold_%d_%d", os.Getpid(), goldDBs.Add(1))
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		conn.Close(ctx)
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func goldOpenPG(t testing.TB, dsn string) (*pg.Store, *pg.Reader) {
	t.Helper()
	ctx := context.Background()
	st, err := pg.Open(ctx, dsn, pg.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	r, err := pg.OpenReader(ctx, dsn, pg.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return st, r
}

// goldFileReader is what packetRun does with --file. It is the one place here that knows how: a change that reads the
// dump another way changes this function (TestPacketGoldenFileCommand runs the command itself).
func goldFileReader(t testing.TB, recs []store.Record) packet.Source {
	t.Helper()
	var b bytes.Buffer
	for _, r := range recs {
		c, err := canon.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(c)
		b.WriteByte('\n')
	}
	f := filepath.Join(t.TempDir(), "chain.jsonl")
	if err := os.WriteFile(f, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := openDump(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

type goldCase struct {
	name    string
	p       packet.Params // From, To, Now and Version are filled in
	cp      string        // a mark, or "all": a ledger checkpoint up to there
	keys    bool          // the job is given the log's public key
	signed  bool
	formats []string
}

func goldParams(t testing.TB, p packet.Params) packet.Params {
	t.Helper()
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	p.From, p.To, p.Now, p.Version = at(goldFrom), at(goldTo), at(goldNow), goldVer
	return p
}

// goldWrite writes res to a directory and returns its MANIFEST.json and the directory.
func goldWrite(t testing.TB, res *packet.Result, c goldCase, label string) ([]byte, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "packet")
	if out := os.Getenv("CLEARANCE_GOLDEN_OUT"); out != "" {
		dir = filepath.Join(out, label)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if c.signed {
		_, err = packet.Write(context.Background(), dir, res, c.formats, goldSigner{})
	} else {
		_, err = packet.Write(context.Background(), dir, res, c.formats, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	man, err := os.ReadFile(filepath.Join(dir, "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	return man, dir
}

// goldDigests reads a manifest.
func goldDigests(t testing.TB, man []byte) map[string]string {
	t.Helper()
	var m packet.Manifest
	if err := json.Unmarshal(man, &m); err != nil {
		t.Fatal(err)
	}
	return m.Files
}

// goldListsEveryFile fails unless the manifest names exactly the files of dir (itself aside), each with its digest.
func goldListsEveryFile(t testing.TB, dir string, man []byte) {
	t.Helper()
	got := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "MANIFEST.json" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		got[filepath.ToSlash(rel)] = fmt.Sprintf("%x", sha256.Sum256(b))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	goldSame(t, "the manifest and the directory", goldDigests(t, man), got)
}

func goldSame(t testing.TB, what string, want, got map[string]string) {
	t.Helper()
	var diff []string
	for n, d := range want {
		switch g, ok := got[n]; {
		case !ok:
			diff = append(diff, n+" is missing")
		case g != d:
			diff = append(diff, n+" differs")
		}
	}
	for n := range got {
		if _, ok := want[n]; !ok {
			diff = append(diff, n+" is new")
		}
	}
	if len(diff) > 0 {
		slices.Sort(diff)
		t.Errorf("%s: %s", what, strings.Join(diff, ", "))
	}
}

func goldCompare(t testing.TB, golden string, man []byte, write bool) {
	t.Helper()
	path := filepath.Join(goldDir, golden)
	if write {
		if err := os.MkdirAll(goldDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, man, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no golden (generate with -update): %v", err)
	}
	goldSame(t, golden, goldDigests(t, want), goldDigests(t, man))
}

// goldExpect guards against a golden of a packet that does not exercise what its chain is for.
func goldExpect(t *testing.T, chain string, res *packet.Result) {
	t.Helper()
	pk := res.Packet
	h := pk.Header.Chain
	has := func(prefix string) bool {
		return slices.ContainsFunc(pk.Exceptions.Rows, func(e packet.Exception) bool { return strings.HasPrefix(e.Resolution, prefix) })
	}
	ok := true
	switch chain {
	case "empty":
		ok = h.Count == 0
	case "nothing-in-window":
		ok = h.Count > 0 && h.Window == 0
	case "out-of-order-ts":
		ok = h.Carried > h.Window
	case "late-verdicts":
		ok = has("re-cleared at seq") && h.Carried > h.Window
	case "receipts-revocations":
		ok = len(pk.Acceptances.Receipts) == 2 && len(pk.Acceptances.KeyRevocations) == 1
	case "breakglass-closed-outside":
		ok = has("closed (admin)")
	case "mixed":
		ok = h.Window > 0
	}
	if !ok {
		t.Errorf("the %s chain does not exercise what it is for: chain %+v, exceptions %+v, receipts %+v", chain, h, pk.Exceptions.Rows, pk.Acceptances)
	}
}

func goldSet() (chains []*goldChain, cases map[string][]goldCase) {
	plain := []goldCase{{name: "packet"}, {name: "incident", p: packet.Params{View: packet.ViewIncident, Title: "made-up incident"}}}
	chains = []*goldChain{goldEmpty(), goldNothingInWindow(), goldOutOfOrder(), goldLateVerdicts(), goldReceipts(), goldBreakGlass(), goldMixed()}
	cases = map[string][]goldCase{}
	for _, c := range chains {
		cases[c.name] = plain
	}
	freeze := packet.Params{View: packet.ViewFreeze, Title: "made-up freeze"}
	incident := packet.Params{View: packet.ViewIncident, Title: "made-up incident"}
	cases["mixed"] = []goldCase{
		{name: "packet"},
		{name: "freeze", p: freeze},
		{name: "incident", p: incident},
		{name: "scope-one", p: packet.Params{Scopes: []string{"acct-one"}}},
		{name: "scope-two", p: packet.Params{Scopes: []string{"cluster-one", "acct-one"}}},
		{name: "scope-unknown", p: packet.Params{Scopes: []string{"acct-nobody"}}},
		{name: "app", p: packet.Params{App: "app-one"}},
		{name: "env", p: packet.Params{Env: "dev"}},
		{name: "cluster", p: packet.Params{Cluster: "cluster-two"}},
		{name: "app-env-cluster", p: packet.Params{App: "app-one", Env: "prod", Cluster: "cluster-one"}},
		{name: "freeze-filtered", p: packet.Params{View: packet.ViewFreeze, App: "app-one", Scopes: []string{"cluster-one"}}},
		{name: "mapping", p: packet.Params{Mappings: []string{"soc2/2017"}}},
		{name: "json-only", formats: []string{packet.FormatJSON}},
		{name: "signed", signed: true},
		{name: "cp-mid", cp: "cp"},
		{name: "cp-mid-keys", cp: "cp", keys: true},
		{name: "cp-mid-incident", cp: "cp", keys: true, p: incident},
		{name: "cp-all", cp: "all", keys: true},
	}
	if os.Getenv("CLEARANCE_GOLDEN_CORE_FLIP") == "1" {
		flip := goldCoreFlip() // held back: see goldCoreFlip
		chains = append(chains, flip)
		cases[flip.name] = []goldCase{{name: "packet"}}
	}
	return chains, cases
}

func TestPacketGoldens(t *testing.T) {
	chains, cases := goldSet()
	for _, ch := range chains {
		for _, c := range cases[ch.name] {
			label := ch.name + "." + c.name
			t.Run(label, func(t *testing.T) {
				mem := memory.New()
				t.Cleanup(mem.Close)
				recs, marks := goldAppend(t, mem, ch)
				size := int64(len(recs))
				if c.cp != "" && c.cp != "all" {
					size = marks[c.cp] + 1
				}
				p := goldParams(t, c.p)
				if c.keys {
					_, vkey := goldKey(t, goldOrigin)
					p.LogKeys = []string{vkey}
				}
				run := func(t *testing.T, r packet.Source, source string) []byte {
					res, err := packet.Build(context.Background(), r, p)
					if err != nil {
						t.Fatal(err)
					}
					defer res.Close()
					goldExpect(t, ch.name, res)
					if c.cp != "" && source != "file" && (res.Packet.Verification.Ledger.State != "checkpointed" || res.Packet.Verification.Ledger.ProofsCarried == 0) {
						t.Errorf("no checkpoint in the packet: %+v", res.Packet.Verification.Ledger)
					}
					man, dir := goldWrite(t, res, c, label+"."+source)
					goldListsEveryFile(t, dir, man)
					return man
				}
				if c.cp != "" {
					goldCheckpoint(t, mem, recs, size)
				}
				t.Run("memory", func(t *testing.T) {
					man := run(t, mem, "memory")
					goldSame(t, "a second build of the same chain", goldDigests(t, man), goldDigests(t, run(t, mem, "memory")))
					goldCompare(t, label+".json", man, *goldUpdate)
				})
				t.Run("file", func(t *testing.T) {
					man := run(t, goldFileReader(t, recs), "file")
					if c.cp != "" || len(ch.atts) > 0 {
						goldCompare(t, label+".file.json", man, *goldUpdate)
					} else {
						goldCompare(t, label+".json", man, false)
					}
				})
				t.Run("postgres", func(t *testing.T) {
					dsn := goldScratchDSN(t)
					if dsn == "" {
						t.Skip("CLEARANCE_TEST_DSN not set")
					}
					st, r := goldOpenPG(t, dsn)
					pgRecs, _ := goldAppend(t, st, ch)
					if len(recs) > 0 && pgRecs[len(pgRecs)-1]["hash"] != recs[len(recs)-1]["hash"] {
						t.Fatal("Postgres holds another chain")
					}
					if c.cp != "" {
						goldCheckpoint(t, st, pgRecs, size)
					}
					goldCompare(t, label+".json", run(t, r, "postgres"), false)
				})
			})
		}
	}
}

// A mirrored stream is read from a database, so there is no --file source; the memory store stands in for one where no
// Postgres is set.
func TestPacketGoldenStreams(t *testing.T) {
	ch := goldMixed()
	for _, c := range []goldCase{
		{name: "no-checkpoint"},
		{name: "checkpoint-mid", cp: "cp"},
		{name: "checkpoint-all", cp: "all"},
		{name: "checkpoint-mid-incident", cp: "cp", p: packet.Params{View: packet.ViewIncident, Title: "made-up incident", App: "app-two"}},
	} {
		label := "stream." + c.name
		t.Run(label, func(t *testing.T) {
			src := memory.New()
			t.Cleanup(src.Close)
			recs, marks := goldAppend(t, src, ch)
			var size int64
			switch c.cp {
			case "":
			case "all":
				size = int64(len(recs))
			default:
				size = marks[c.cp] + 1
			}
			p := goldParams(t, c.p)
			run := func(t *testing.T, r store.SyncReader, source string) []byte {
				res, err := packet.BuildStream(context.Background(), r, goldStream, p)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Close()
				if n := res.Packet.Verification.Ledger.ProofsCarried; (size > 0) != (n > 0) {
					t.Errorf("%d proofs with a checkpoint of %d", n, size)
				}
				man, dir := goldWrite(t, res, c, label+"."+source)
				goldListsEveryFile(t, dir, man)
				return man
			}
			t.Run("memory", func(t *testing.T) {
				st := memory.New()
				t.Cleanup(st.Close)
				goldLoadStream(t, st, recs, size)
				goldCompare(t, label+".json", run(t, st, "memory"), *goldUpdate)
			})
			t.Run("postgres", func(t *testing.T) {
				dsn := goldScratchDSN(t)
				if dsn == "" {
					t.Skip("CLEARANCE_TEST_DSN not set")
				}
				st, r := goldOpenPG(t, dsn)
				goldLoadStream(t, st, recs, size)
				goldCompare(t, label+".json", run(t, r, "postgres"), false)
			})
		})
	}
}

// The command itself, with --file. It takes the time from the clock, printed in packet.json and packet.pdf as
// generated_at; putting the golden's time back gives the golden's bytes. It never writes a golden.
func TestPacketGoldenFileCommand(t *testing.T) {
	if *goldUpdate {
		t.Skip("compares with goldens TestPacketGoldens writes")
	}
	was := version
	version = goldVer
	t.Cleanup(func() { version = was })
	for _, ch := range []*goldChain{goldLateVerdicts(), goldMixed()} {
		t.Run(ch.name, func(t *testing.T) {
			mem := memory.New()
			t.Cleanup(mem.Close)
			recs, _ := goldAppend(t, mem, ch)
			var b bytes.Buffer
			for _, r := range recs {
				c, err := canon.Canonical(r)
				if err != nil {
					t.Fatal(err)
				}
				b.Write(c)
				b.WriteByte('\n')
			}
			file, out := filepath.Join(t.TempDir(), "chain.jsonl"), filepath.Join(t.TempDir(), "p")
			if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			if code, so, se := runCLI("packet", "--file", file, "--from", goldFrom, "--to", goldTo, "--out", out); code != 0 {
				t.Fatalf("%d %q %q", code, so, se)
			}
			man, err := os.ReadFile(filepath.Join(out, "MANIFEST.json"))
			if err != nil {
				t.Fatal(err)
			}
			goldListsEveryFile(t, out, man)
			got := goldDigests(t, man)
			raw, err := os.ReadFile(filepath.Join(out, "packet.json"))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Header struct {
					GeneratedAt string `json:"generated_at"`
				} `json:"header"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Header.GeneratedAt) != len(goldNow) {
				t.Fatalf("generated_at %q: %v", doc.Header.GeneratedAt, err)
			}
			for _, n := range []string{"packet.json", "packet.pdf"} {
				body, err := os.ReadFile(filepath.Join(out, n))
				if err != nil {
					t.Fatal(err)
				}
				got[n] = fmt.Sprintf("%x", sha256.Sum256(bytes.ReplaceAll(body, []byte(doc.Header.GeneratedAt), []byte(goldNow))))
			}
			golden := ch.name + ".packet.json"
			if len(ch.atts) > 0 {
				golden = ch.name + ".packet.file.json"
			}
			want, err := os.ReadFile(filepath.Join(goldDir, golden))
			if err != nil {
				t.Fatalf("no golden (generate with -update): %v", err)
			}
			goldSame(t, golden, goldDigests(t, want), got)
		})
	}
}
