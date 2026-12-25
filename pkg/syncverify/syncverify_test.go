package syncverify_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	sv "github.com/jfillman/clearance/pkg/syncverify"
)

// ---- chains

var writer = evidence.Writer{Provider: evidence.Provider{Name: "sender", Version: "1.0.0"}, Verified: evidence.ProviderVerified}

// chain seals n records from genesis; tag changes their bodies, so two chains with different tags diverge from record 0.
func chain(t testing.TB, n int, tag string) []map[string]any {
	return chainFrom(t, evidence.Start, n, tag)
}

func chainFrom(t testing.TB, head evidence.Checkpoint, n int, tag string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for i := 0; i < n; i++ {
		rec, _, err := evidence.Seal(head, map[string]any{"ts": "2026-11-29T10:00:00Z", "tool": "session.open",
			"session": fmt.Sprintf("%s-%d", tag, int(head.Count))}, writer)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rec)
		head = evidence.Checkpoint{Count: head.Count + 1, Head: rec["hash"].(string)}
	}
	return out
}

func hashes(recs []map[string]any) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r["hash"].(string)
	}
	return out
}

// clone is a deep copy of a record, as the receiver would parse it.
func clone(t testing.TB, r map[string]any) map[string]any {
	t.Helper()
	b, err := canon.Canonical(r)
	if err != nil {
		t.Fatal(err)
	}
	v, err := canon.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func clones(t testing.TB, rs []map[string]any) []map[string]any {
	out := make([]map[string]any, len(rs))
	for i, r := range rs {
		out[i] = clone(t, r)
	}
	return out
}

// heldOf is the head and the hash lookup of a receiver that holds recs.
func heldOf(recs []map[string]any) (sv.Head, sv.HeldHash) {
	h := sv.Start()
	if len(recs) > 0 {
		h = sv.Head{Count: int64(len(recs)), Hash: recs[len(recs)-1]["hash"].(string)}
	}
	return h, func(seq int64) (string, bool) {
		if seq < 0 || seq >= int64(len(recs)) {
			return "", false
		}
		return recs[seq]["hash"].(string), true
	}
}

func prevOf(recs []map[string]any, from int) string {
	if from == 0 {
		return sv.Genesis
	}
	return recs[from-1]["hash"].(string)
}

func wantFail(t *testing.T, f *sv.Failure, code string, index int) {
	t.Helper()
	if f == nil {
		t.Fatalf("no failure, want %s at %d", code, index)
	}
	if f.Code != code || f.Index != index {
		t.Fatalf("failure %v, want %s at index %d", f, code, index)
	}
}

func TestAGoodChainFromGenesisAndFromAHeldHead(t *testing.T) {
	recs := chain(t, 12, "a")
	held, hh := heldOf(nil)
	res, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: clones(t, recs)}, hh, sv.Limits{})
	if f != nil || res.Accepted != 12 || res.Skipped != 0 || res.Head.Count != 12 || res.Head.Hash != recs[11]["hash"] {
		t.Fatalf("from genesis: %+v %v", res, f)
	}
	held, hh = heldOf(recs[:5])
	res, f = sv.VerifyBatch(held, sv.Batch{From: 5, PrevHash: prevOf(recs, 5), Records: clones(t, recs[5:])}, hh, sv.Limits{})
	if f != nil || res.Accepted != 7 || res.Head.Count != 12 {
		t.Fatalf("from a held head: %+v %v", res, f)
	}
}

func TestAnOverlapIsSkippedAndAResendChangesNothing(t *testing.T) {
	recs := chain(t, 10, "a")
	held, hh := heldOf(recs)
	res, f := sv.VerifyBatch(held, sv.Batch{From: 3, PrevHash: prevOf(recs, 3), Records: clones(t, recs[3:])}, hh, sv.Limits{})
	if f != nil || res.Skipped != 7 || res.Accepted != 0 || res.Head != held {
		t.Fatalf("a pure resend: %+v %v", res, f)
	}
	more := chainFrom(t, evidence.Checkpoint{Count: 10, Head: recs[9]["hash"].(string)}, 4, "a")
	all := append(slices.Clone(recs), more...)
	res, f = sv.VerifyBatch(held, sv.Batch{From: 6, PrevHash: prevOf(all, 6), Records: clones(t, all[6:])}, hh, sv.Limits{})
	if f != nil || res.Skipped != 4 || res.Accepted != 4 || res.Head.Count != 14 {
		t.Fatalf("overlap and new: %+v %v", res, f)
	}
}

func TestABatchInsideTheOverlapKeepsTheHeldHead(t *testing.T) {
	recs := chain(t, 10, "a")
	held, hh := heldOf(recs)
	res, f := sv.VerifyBatch(held, sv.Batch{From: 2, PrevHash: prevOf(recs, 2), Records: clones(t, recs[2:5])}, hh, sv.Limits{})
	if f != nil || res.Head != held || res.Skipped != 3 || res.Accepted != 0 {
		t.Fatalf("the head must stay %+v: %+v %v", held, res, f)
	}
}

func TestARecordJsonbWouldChangeIsInvalid(t *testing.T) {
	recs := clones(t, chain(t, 3, "a"))
	recs[1]["session"] = "a\u0000b"
	held, hh := heldOf(nil)
	_, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: recs}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeInvalidRecord, 1)
}

func TestANullAfterAValidItemIsRefusedAtItsIndex(t *testing.T) {
	validEntry := `{"key":"k-1","kind":"audit.event","ts":"2026-11-29T10:00:00Z","record":{"action":"a.b","actor":{"type":"x","id":"y"},"result":"ok"}}`
	if _, f := sv.ParseEntry(0, []byte(validEntry), sv.Limits{}); f != nil {
		t.Fatal(f)
	}
	for _, raw := range []string{`null`, `[]`, `"x"`, `{"key":"k","kind":"audit.event","ts":"2026-11-29T10:00:00Z","extra":1,"record":{}}`} {
		_, f := sv.ParseEntry(1, []byte(raw), sv.Limits{})
		wantFail(t, f, sv.CodeInvalidEntry, 1)
	}
	// Records: the first is a real record, the second is null.
	recs := chain(t, 1, "a")
	_, f := sv.ParseRecord(1, []byte(`null`), sv.Limits{})
	wantFail(t, f, sv.CodeInvalidRecord, 1)
	// A valid sealed record at index 0, then a record with no hash at index 1: refused at 1, the prefix is kept.
	sealed, _, err := evidence.Seal(evidence.Start, map[string]any{"ts": "2026-11-29T10:00:00Z", "tool": "session.open", "session": "s-0"}, writer)
	if err != nil {
		t.Fatal(err)
	}
	second := chainFrom(t, evidence.Checkpoint{Count: 1, Head: sealed["hash"].(string)}, 1, "s")[0]
	noHash := clone(t, second)
	delete(noHash, "hash")
	heldNone, hhNone := heldOf(nil)
	res, f := sv.VerifyBatch(heldNone, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: []map[string]any{clone(t, sealed), noHash}}, hhNone, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 1)
	if res.Accepted != 1 || res.Head != (sv.Head{Count: 1, Hash: sealed["hash"].(string)}) {
		t.Fatalf("the valid prefix is kept: %+v", res)
	}
	noHash0 := clone(t, recs[0])
	delete(noHash0, "hash")
	held, hh := heldOf(nil)
	_, f = sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: []map[string]any{noHash0}}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 0)
}

func TestExtendingAFrontierTwiceLeavesItUnchanged(t *testing.T) {
	hs := hashes(chain(t, 8, "a"))
	f, _ := sv.FrontierOf(hs[:3])
	snap := make([][]byte, len(f.Hashes))
	for i, h := range f.Hashes {
		snap[i] = bytes.Clone(h)
	}
	r1, err := sv.Root(f, hs[3:6])
	if err != nil {
		t.Fatal(err)
	}
	r2, err := sv.Root(f, hs[3:6])
	if err != nil || !bytes.Equal(r1, r2) || !bytes.Equal(r1, reference(hs[:6]).Hash()) {
		t.Fatalf("two extensions differ: %x %x %v", r1, r2, err)
	}
	if f.Count != 3 || len(f.Hashes) != len(snap) {
		t.Fatal("the frontier changed shape")
	}
	for i := range snap {
		if !bytes.Equal(snap[i], f.Hashes[i]) {
			t.Fatal("extending rewrote the frontier")
		}
	}
}

func TestRootIsPureAndDoesNotChangeTheFrontier(t *testing.T) {
	hs := hashes(chain(t, 13, "a"))
	f, _ := sv.FrontierOf(hs)
	before := make([][]byte, len(f.Hashes))
	for i, h := range f.Hashes {
		before[i] = bytes.Clone(h)
	}
	r1, err1 := f.Root()
	r2, err2 := f.Root()
	if err1 != nil || err2 != nil || !bytes.Equal(r1, r2) {
		t.Fatalf("two calls differ: %x %x %v %v", r1, r2, err1, err2)
	}
	for i := range before {
		if !bytes.Equal(before[i], f.Hashes[i]) {
			t.Fatal("Root rewrote the frontier")
		}
	}
	if x, _ := sv.Root(f, nil); !bytes.Equal(x, r1) {
		t.Fatal("Root over a frontier alone is its root")
	}
}

func TestAGapIsRefusedWithTheHeadToRewindTo(t *testing.T) {
	recs := chain(t, 10, "a")
	held, hh := heldOf(recs[:4])
	res, f := sv.VerifyBatch(held, sv.Batch{From: 6, PrevHash: prevOf(recs, 6), Records: clones(t, recs[6:])}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeGap, 0)
	if res.Accepted != 0 || res.Head != held || f.Retryable {
		t.Fatalf("a gap stores nothing: %+v %+v", res, f)
	}
}

func TestAForkIsRefused(t *testing.T) {
	a := chain(t, 10, "a")
	b := chain(t, 10, "b") // another chain from genesis
	held, hh := heldOf(a)
	// Another chain's records over the held positions.
	_, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: clones(t, b[:3])}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeFork, 0)
	// A chain that shares the first five and then diverges, sent over the held positions.
	shared := chainFrom(t, evidence.Checkpoint{Count: 5, Head: a[4]["hash"].(string)}, 5, "diverged")
	_, f = sv.VerifyBatch(held, sv.Batch{From: 3, PrevHash: prevOf(a, 3), Records: clones(t, append(slices.Clone(a[3:5]), shared...))}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeFork, 2)
	if f.Seq != 5 {
		t.Fatalf("the fork is at seq 5, got %d", f.Seq)
	}
	// A continuation of another chain at the tip: its prev_hash is not the held hash.
	short, hhs := heldOf(a[:5])
	_, f = sv.VerifyBatch(short, sv.Batch{From: 5, PrevHash: b[4]["hash"].(string), Records: clones(t, b[5:])}, hhs, sv.Limits{})
	wantFail(t, f, sv.CodeFork, 0)
}

func TestAnAlteredByteIsRefusedAtItsIndex(t *testing.T) {
	recs := chain(t, 8, "a")
	bad := clones(t, recs)
	bad[3]["session"] = "tampered"
	held, hh := heldOf(nil)
	res, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: bad}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 3)
	if f.Seq != 3 || !strings.Contains(f.Message, "hash does not match") || f.Retryable {
		t.Fatalf("%+v", f)
	}
	if res.Accepted != 3 || res.Head.Count != 3 || res.Head.Hash != recs[2]["hash"] {
		t.Fatalf("the valid prefix is 3 records: %+v", res)
	}
	// An altered record inside an overlap is a broken record, not a silent skip.
	held, hh = heldOf(recs)
	_, f = sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: bad}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 3)
}

func TestAWrongLinkIsRefused(t *testing.T) {
	recs := chain(t, 6, "a")
	held, hh := heldOf(nil)
	// prev_hash of record 2 changed (and so its hash no longer matches).
	bad := clones(t, recs)
	bad[2]["prev_hash"] = strings.Repeat("1", 64)
	_, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: bad}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 2)
	// Reordered records.
	re := clones(t, recs)
	re[2], re[3] = re[3], re[2]
	_, f = sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: re}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 2)
	// A repeated seq.
	dup := clones(t, recs)
	dup[3] = dup[2]
	_, f = sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: dup}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeChainBroken, 3)
	// A batch whose prev_hash is wrong but whose records are the right ones: the continuation is not this stream's.
	h5, hh5 := heldOf(recs[:5])
	_, f = sv.VerifyBatch(h5, sv.Batch{From: 5, PrevHash: strings.Repeat("2", 64), Records: clones(t, recs[5:])}, hh5, sv.Limits{})
	wantFail(t, f, sv.CodeFork, 0)
}

func TestARequestOutOfShapeIsRefusedWhole(t *testing.T) {
	recs := chain(t, 3, "a")
	held, hh := heldOf(nil)
	_, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeInvalidRequest, 0)
	_, f = sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: clones(t, recs)}, hh, sv.Limits{MaxRecords: 2})
	wantFail(t, f, sv.CodeInvalidRequest, 0)
	_, f = sv.VerifyBatch(held, sv.Batch{From: -1, PrevHash: sv.Genesis, Records: clones(t, recs)}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeInvalidRequest, 0)
	_, f = sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: "nothex", Records: clones(t, recs)}, hh, sv.Limits{})
	wantFail(t, f, sv.CodeInvalidRequest, 0)
}

func TestAnOversizeRecordIsRefusedNotTruncated(t *testing.T) {
	recs := chain(t, 4, "a")
	held, hh := heldOf(nil)
	res, f := sv.VerifyBatch(held, sv.Batch{From: 0, PrevHash: sv.Genesis, Records: clones(t, recs)}, hh, sv.Limits{MaxRecordBytes: 100})
	wantFail(t, f, sv.CodeInvalidRecord, 0)
	if res.Accepted != 0 {
		t.Fatal("nothing accepted")
	}
	if _, f := sv.ParseRecord(0, bytes.Repeat([]byte("x"), 70<<10), sv.Limits{}); f == nil || f.Code != sv.CodeInvalidRecord {
		t.Fatalf("a 70 KiB record is over the 64 KiB default: %v", f)
	}
	if _, f := sv.ParseRecord(0, []byte(`[1]`), sv.Limits{}); f == nil {
		t.Fatal("a record is an object")
	}
	r, f := sv.ParseRecord(0, []byte(`{"seq":1.0}`), sv.Limits{})
	if f != nil || fmt.Sprintf("%T", r["seq"]) != "json.Number" {
		t.Fatalf("numbers stay exact: %v %T", f, r["seq"])
	}
}

func TestLimitsHaveCeilings(t *testing.T) {
	if err := (sv.Limits{}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, l := range []sv.Limits{{MaxEntries: 501}, {MaxRecords: 2001}, {MaxRecordBytes: 256<<10 + 1}, {MaxEntryBytes: 64<<10 + 1},
		{MaxNoteBytes: 16<<10 + 1}, {MaxEntries: -1}} {
		if err := l.Validate(); err == nil {
			t.Errorf("%+v is over a ceiling", l)
		}
	}
}

func FuzzVerifyBatch(f *testing.F) {
	f.Add(int64(0), strings.Repeat("0", 64), []byte(`{"seq":0,"prev_hash":"00","hash":"x"}`))
	f.Fuzz(func(t *testing.T, from int64, prev string, rec []byte) {
		r, fl := sv.ParseRecord(0, rec, sv.Limits{})
		if fl != nil {
			return
		}
		held, hh := heldOf(nil)
		res, _ := sv.VerifyBatch(held, sv.Batch{From: from, PrevHash: prev, Records: []map[string]any{r}}, hh, sv.Limits{})
		if res.Head.Count < held.Count {
			t.Fatal("a head never goes back")
		}
	})
}

// ---- the tree

// entry is the 32 bytes the ledger holds for a record hash.
func entry(h string) []byte { b, _ := hex.DecodeString(h); return b }

// reference builds the transparency-dev reference tree over the chain hashes, as the ledger does.
func reference(hs []string) *testonly.Tree {
	tr := testonly.New(rfc6962.DefaultHasher)
	for _, h := range hs {
		tr.AppendData(entry(h))
	}
	return tr
}

func TestRootsEqualTheReferenceTreeWithAndWithoutAFrontier(t *testing.T) {
	hs := hashes(chain(t, 40, "a"))
	ref := reference(hs)
	for n := 0; n <= len(hs); n++ {
		got, err := sv.Root(sv.Frontier{}, hs[:n])
		if err != nil || !bytes.Equal(got, ref.HashAt(uint64(n))) {
			t.Fatalf("root of %d: %x %v, reference %x", n, got, err, ref.HashAt(uint64(n)))
		}
		// An anchored stream: the frontier of the first k and the hashes from k on.
		for _, k := range []int{0, 1, 5, 8, 17, n / 2} {
			if k > n {
				continue
			}
			f, err := sv.FrontierOf(hs[:k])
			if err != nil || f.Count != int64(k) {
				t.Fatal(err)
			}
			got, err := sv.Root(f, hs[k:n])
			if err != nil || !bytes.Equal(got, ref.HashAt(uint64(n))) {
				t.Fatalf("root of %d from a frontier at %d: %x %v", n, k, got, err)
			}
		}
	}
}

// TestFrontiersAgainstTheKnownAnswerTrees: transparency-dev's own vectors (the RFC 6962 tree over its eight leaf
// inputs): a compact range of each size folds to the published root.
func TestFrontiersAgainstTheKnownAnswerTrees(t *testing.T) {
	roots, compacts := testonly.RootHashes(), testonly.CompactTrees()
	for n := 1; n <= 8; n++ {
		f := sv.Frontier{Count: int64(n), Hashes: compacts[n]}
		if err := f.Validate(); err != nil {
			t.Fatalf("size %d: %v", n, err)
		}
		got, err := f.Root()
		if err != nil || !bytes.Equal(got, roots[n]) {
			t.Fatalf("size %d: root %x %v, want %x", n, got, err, roots[n])
		}
	}
	if got, _ := (sv.Frontier{}).Root(); !bytes.Equal(got, testonly.EmptyRootHash()) {
		t.Fatal("the empty tree's root is the RFC 6962 empty root")
	}
	// A wrong frontier: a changed hash folds to another root, a wrong number of hashes is not a frontier.
	bad := sv.Frontier{Count: 5, Hashes: slices.Clone(compacts[5])}
	bad.Hashes[0] = bytes.Clone(bad.Hashes[0])
	bad.Hashes[0][0] ^= 1
	if got, err := bad.Root(); err != nil || bytes.Equal(got, roots[5]) {
		t.Fatalf("a changed frontier hash must change the root: %v", err)
	}
	for _, f := range []sv.Frontier{{Count: 5, Hashes: compacts[5][:1]}, {Count: 4, Hashes: compacts[5]}, {Count: -1},
		{Count: 1, Hashes: [][]byte{{1, 2, 3}}}, {Count: 0, Hashes: compacts[1]}} {
		if f.Validate() == nil {
			t.Errorf("%d with %d hashes is not a frontier", f.Count, len(f.Hashes))
		}
	}
	// An accumulator refuses what is not a record hash.
	a, _ := sv.NewAccumulator(sv.Frontier{})
	if a.Add("zz") == nil || a.Add(strings.ToUpper(strings.Repeat("a", 64))) == nil {
		t.Fatal("a record hash is lowercase hex")
	}
}

func TestAccumulatorFrontierIsACopy(t *testing.T) {
	hs := hashes(chain(t, 9, "a"))
	a, _ := sv.NewAccumulator(sv.Frontier{})
	for _, h := range hs {
		if err := a.Add(h); err != nil {
			t.Fatal(err)
		}
	}
	f := a.Frontier()
	f.Hashes[0][0] ^= 1
	r1, _ := a.Root()
	if !bytes.Equal(r1, reference(hs).Hash()) {
		t.Fatal("changing the copy changed the accumulator")
	}
}

// ---- consistency proofs

// The RFC 6962 consistency proofs of transparency-dev/merkle's own test vectors, over the tree of its eight leaf inputs.
func TestConsistencyKnownAnswers(t *testing.T) {
	roots := testonly.RootHashes()
	dh := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	for _, c := range []struct {
		n, m  int64
		proof [][]byte
	}{
		{1, 8, [][]byte{dh("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"),
			dh("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"),
			dh("6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4")}},
		{6, 8, [][]byte{dh("0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a"),
			dh("ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0"),
			dh("d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7")}},
		{2, 5, [][]byte{dh("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"),
			dh("bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b")}},
		{6, 7, [][]byte{dh("0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a"),
			dh("b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f"),
			dh("d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7")}},
		{1, 1, nil},
	} {
		if err := sv.VerifyConsistency(c.n, c.m, roots[c.n], roots[c.m], c.proof); err != nil {
			t.Errorf("%d to %d: %v", c.n, c.m, err)
		}
		// The same proof for other sizes, other roots or with a hash flipped is no proof.
		if c.n != c.m {
			if err := sv.VerifyConsistency(c.n+1, c.m, roots[c.n+1], roots[c.m], c.proof); !errors.Is(err, sv.ErrBadProof) {
				t.Errorf("%d to %d with the proof of %d: %v", c.n+1, c.m, c.n, err)
			}
			if err := sv.VerifyConsistency(c.n, c.m, roots[c.m], roots[c.n], c.proof); err == nil {
				t.Errorf("%d to %d with the roots swapped verified", c.n, c.m)
			}
			flipped := slices.Clone(c.proof)
			flipped[0] = bytes.Clone(flipped[0])
			flipped[0][5] ^= 0x80
			if err := sv.VerifyConsistency(c.n, c.m, roots[c.n], roots[c.m], flipped); !errors.Is(err, sv.ErrBadProof) {
				t.Errorf("%d to %d with a flipped hash: %v", c.n, c.m, err)
			}
		}
	}
}

func TestConsistencyAgainstTheReferenceForEverySize(t *testing.T) {
	hs := hashes(chain(t, 33, "a"))
	ref := reference(hs)
	for m := 1; m <= len(hs); m++ {
		for n := 1; n <= m; n++ {
			proof, err := ref.ConsistencyProof(uint64(n), uint64(m))
			if err != nil {
				t.Fatal(err)
			}
			rn, rm := ref.HashAt(uint64(n)), ref.HashAt(uint64(m))
			if err := sv.VerifyConsistency(int64(n), int64(m), rn, rm, proof); err != nil {
				t.Fatalf("%d to %d: %v", n, m, err)
			}
			if len(proof) == 0 {
				continue
			}
			// Corrupted: truncated, extended, a byte flipped in each hash.
			if err := sv.VerifyConsistency(int64(n), int64(m), rn, rm, proof[:len(proof)-1]); !errors.Is(err, sv.ErrBadProof) {
				t.Fatalf("%d to %d truncated: %v", n, m, err)
			}
			if err := sv.VerifyConsistency(int64(n), int64(m), rn, rm, append(slices.Clone(proof), proof[0])); !errors.Is(err, sv.ErrBadProof) {
				t.Fatalf("%d to %d extended: %v", n, m, err)
			}
			for i := range proof {
				c := slices.Clone(proof)
				c[i] = bytes.Clone(c[i])
				c[i][0] ^= 1
				if err := sv.VerifyConsistency(int64(n), int64(m), rn, rm, c); !errors.Is(err, sv.ErrBadProof) {
					t.Fatalf("%d to %d with hash %d flipped: %v", n, m, i, err)
				}
			}
		}
	}
}

func TestConsistencyRefusesSizesThatCannotHaveAProof(t *testing.T) {
	hs := hashes(chain(t, 8, "a"))
	ref := reference(hs)
	r4, r8 := ref.HashAt(4), ref.HashAt(8)
	proof, _ := ref.ConsistencyProof(4, 8)
	for _, c := range []struct{ n, m int64 }{{0, 8}, {-1, 8}, {9, 8}, {8, 4}} {
		if err := sv.VerifyConsistency(c.n, c.m, r4, r8, proof); !errors.Is(err, sv.ErrBadSizes) {
			t.Errorf("%d to %d: %v, want ErrBadSizes", c.n, c.m, err)
		}
	}
	// Equal sizes take an empty proof and equal roots.
	if err := sv.VerifyConsistency(4, 4, r4, r4, nil); err != nil {
		t.Fatal(err)
	}
	if err := sv.VerifyConsistency(4, 4, r4, r4, proof); !errors.Is(err, sv.ErrBadProof) {
		t.Fatalf("equal sizes with a proof: %v", err)
	}
	if err := sv.VerifyConsistency(4, 4, r4, r8, nil); !errors.Is(err, sv.ErrBadProof) {
		t.Fatalf("equal sizes with different roots: %v", err)
	}
	// A proof for the right sizes with a root of the wrong length.
	if err := sv.VerifyConsistency(4, 8, r4[:31], r8, proof); !errors.Is(err, sv.ErrBadProof) {
		t.Fatalf("a short root: %v", err)
	}
	// A proof of sizes 4 to 8 offered as 4 to 7 (a size that does not match).
	if err := sv.VerifyConsistency(4, 7, r4, ref.HashAt(7), proof); !errors.Is(err, sv.ErrBadProof) {
		t.Fatalf("the proof of 4 to 8 as 4 to 7: %v", err)
	}
}

// ---- checkpoints

type logKey struct {
	signer note.Signer
	vkey   string
}

func newKey(t testing.TB, name string) logKey {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return logKey{signer: s, vkey: vkey}
}

func signedNote(t testing.TB, origin string, size uint64, root []byte, signers ...note.Signer) []byte {
	t.Helper()
	text := f_log.Checkpoint{Origin: origin, Size: size, Hash: root}.Marshal()
	raw, err := note.Sign(&note.Note{Text: string(text)}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestACheckpointVerifiesUnderARegisteredKey(t *testing.T) {
	k := newKey(t, "sender-log")
	root := reference(hashes(chain(t, 6, "a"))).Hash()
	raw := signedNote(t, "sender-log", 6, root, k.signer)
	cp, f := sv.VerifyCheckpointNote(raw, "sender-log", []string{k.vkey}, sv.Limits{})
	if f != nil || cp.Size != 6 || !bytes.Equal(cp.Root, root) || cp.Origin != "sender-log" {
		t.Fatalf("%+v %v", cp, f)
	}
	// A rotation: the stream registers the new key and the old one under the one name; either signs.
	k2 := newKey(t, "sender-log")
	for _, signer := range []note.Signer{k.signer, k2.signer} {
		raw := signedNote(t, "sender-log", 6, root, signer)
		if _, f := sv.VerifyCheckpointNote(raw, "sender-log", []string{k2.vkey, k.vkey}, sv.Limits{}); f != nil {
			t.Fatalf("a registered key of the rotation: %v", f)
		}
	}
}

func TestACheckpointWithTheWrongKeyIsRefused(t *testing.T) {
	k := newKey(t, "sender-log")
	other := newKey(t, "sender-log") // the same name, another key
	root := reference(hashes(chain(t, 6, "a"))).Hash()
	_, f := sv.VerifyCheckpointNote(signedNote(t, "sender-log", 6, root, other.signer), "sender-log", []string{k.vkey}, sv.Limits{})
	wantFail(t, f, sv.CodeBadCheckpoint, 0)
	// Signed by a key of another name, which the stream does not register.
	foreign := newKey(t, "someone-else")
	_, f = sv.VerifyCheckpointNote(signedNote(t, "sender-log", 6, root, foreign.signer), "sender-log", []string{k.vkey}, sv.Limits{})
	wantFail(t, f, sv.CodeBadCheckpoint, 0)
	// A signature that was valid, on text that was then changed (a larger size).
	raw := signedNote(t, "sender-log", 6, root, k.signer)
	tampered := bytes.Replace(raw, []byte("\n6\n"), []byte("\n9\n"), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("the test did not tamper")
	}
	_, f = sv.VerifyCheckpointNote(tampered, "sender-log", []string{k.vkey}, sv.Limits{})
	wantFail(t, f, sv.CodeBadCheckpoint, 0)
}

func TestACheckpointOfAnotherOriginIsRefused(t *testing.T) {
	k := newKey(t, "sender-log")
	root := reference(hashes(chain(t, 6, "a"))).Hash()
	// Correctly signed by the stream's key, but the checkpoint says it is another log's.
	_, f := sv.VerifyCheckpointNote(signedNote(t, "another-log", 6, root, k.signer), "sender-log", []string{k.vkey}, sv.Limits{})
	wantFail(t, f, sv.CodeBadCheckpoint, 0)
	if !strings.Contains(f.Message, "origin") {
		t.Fatalf("the refusal says it is the origin: %s", f.Message)
	}
	// Signed by another log's key under its own name, offered to this stream.
	b := newKey(t, "another-log")
	_, f = sv.VerifyCheckpointNote(signedNote(t, "another-log", 6, root, b.signer), "sender-log", []string{k.vkey}, sv.Limits{})
	wantFail(t, f, sv.CodeBadCheckpoint, 0)
	// A key registered under a name that is not the stream's origin is a registration error, not skipped.
	_, f = sv.VerifyCheckpointNote(signedNote(t, "sender-log", 6, root, k.signer), "sender-log", []string{b.vkey, k.vkey}, sv.Limits{})
	wantFail(t, f, sv.CodeBadCheckpoint, 0)
}

func TestACheckpointThatIsNotACheckpointIsRefused(t *testing.T) {
	k := newKey(t, "sender-log")
	for name, raw := range map[string][]byte{
		"empty": nil, "garbage": []byte("not a note"),
		"a signed note that is not a checkpoint": func() []byte {
			r, _ := note.Sign(&note.Note{Text: "hello\n"}, k.signer)
			return r
		}(),
		"a checkpoint with a short root": func() []byte {
			r, _ := note.Sign(&note.Note{Text: "sender-log\n3\nAAAA\n"}, k.signer)
			return r
		}(),
	} {
		if _, f := sv.VerifyCheckpointNote(raw, "sender-log", []string{k.vkey}, sv.Limits{}); f == nil || f.Code != sv.CodeBadCheckpoint {
			t.Errorf("%s: %v", name, f)
		}
	}
	big := bytes.Repeat([]byte("a"), 9<<10)
	if _, f := sv.VerifyCheckpointNote(big, "sender-log", []string{k.vkey}, sv.Limits{}); f == nil || f.Code != sv.CodeTooLarge {
		t.Fatalf("a 9 KiB note is over the 8 KiB default: %v", f)
	}
	if _, f := sv.VerifyCheckpointNote(big[:10], "sender-log", nil, sv.Limits{}); f == nil || f.Code != sv.CodeBadCheckpoint {
		t.Fatalf("a stream with no key verifies nothing: %v", f)
	}
}

func TestACheckpointIsHeldToWhatIsHeld(t *testing.T) {
	hs := hashes(chain(t, 20, "a"))
	ref := reference(hs)
	cp := sv.Checkpoint{Size: 12, Root: ref.HashAt(12)}
	root12, _ := sv.Root(sv.Frontier{}, hs[:12])
	if f := sv.CheckAgainstHeld(cp, 0, 20, root12); f != nil {
		t.Fatal(f)
	}
	wantFail(t, sv.CheckAgainstHeld(cp, 0, 10, root12), sv.CodeAheadOfRecords, 0)
	wantFail(t, sv.CheckAgainstHeld(cp, 15, 20, root12), sv.CodeBeforeAnchor, 0)
	other, _ := sv.Root(sv.Frontier{}, hashes(chain(t, 12, "b")))
	wantFail(t, sv.CheckAgainstHeld(cp, 0, 20, other), sv.CodeRootMismatch, 0)
	// An anchored stream: a wrong frontier makes attestation fail, never pass.
	good, _ := sv.FrontierOf(hs[:8])
	rootGood, _ := sv.Root(good, hs[8:12])
	if f := sv.CheckAgainstHeld(cp, 8, 20, rootGood); f != nil {
		t.Fatal(f)
	}
	badFrontier, _ := sv.FrontierOf(hashes(chain(t, 8, "b")))
	rootBad, _ := sv.Root(badFrontier, hs[8:12])
	wantFail(t, sv.CheckAgainstHeld(cp, 8, 20, rootBad), sv.CodeRootMismatch, 0)

	last := sv.Checkpoint{Size: 12, Root: ref.HashAt(12)}
	if f := sv.CheckMonotonic(sv.Checkpoint{Size: 15, Root: ref.HashAt(15)}, last); f != nil {
		t.Fatal(f)
	}
	if f := sv.CheckMonotonic(last, last); f != nil {
		t.Fatal(f)
	}
	wantFail(t, sv.CheckMonotonic(sv.Checkpoint{Size: 12, Root: ref.HashAt(11)}, last), sv.CodeCheckpointStale, 0)
	wantFail(t, sv.CheckMonotonic(sv.Checkpoint{Size: 9, Root: ref.HashAt(9)}, last), sv.CodeCheckpointStale, 0)
}

// ---- the binding, end to end: records, signed checkpoint and consistency proof

func TestTheBindingLinksABatchToTheSignedRootAndRefusesAnotherChain(t *testing.T) {
	recs := chain(t, 30, "a")
	hs := hashes(recs)
	ref := reference(hs)
	k := newKey(t, "sender-log")
	cp, f := sv.VerifyCheckpointNote(signedNote(t, "sender-log", 30, ref.Hash(), k.signer), "sender-log", []string{k.vkey}, sv.Limits{})
	if f != nil {
		t.Fatal(f)
	}
	acc, _ := sv.NewAccumulator(sv.Frontier{})
	for _, h := range hs[:10] {
		_ = acc.Add(h)
	}
	before, _ := acc.Root()
	// A batch ending at 18, which is not the checkpoint's size.
	proof, _ := ref.ConsistencyProof(18, 30)
	n, f := sv.VerifyBinding(acc, hs[10:18], cp, proof)
	if f != nil || n != 18 {
		t.Fatalf("%d %v", n, f)
	}
	if after, _ := acc.Root(); !bytes.Equal(before, after) || acc.Count() != 10 {
		t.Fatal("VerifyBinding must not change the held tree")
	}
	// The batch that ends at the checkpoint: an empty proof.
	if n, f := sv.VerifyBinding(acc, hs[10:30], cp, nil); f != nil || n != 30 {
		t.Fatalf("%d %v", n, f)
	}
	// A continuation of another chain that shares the held records: its batch does not link to the signed root.
	other := chainFrom(t, evidence.Checkpoint{Count: 10, Head: recs[9]["hash"].(string)}, 8, "forked")
	_, f = sv.VerifyBinding(acc, hashes(other), cp, proof)
	wantFail(t, f, sv.CodeBadProof, 0)
	// The right batch with a corrupted proof, a proof of other sizes, and a batch past the checkpoint.
	bad := slices.Clone(proof)
	bad[1] = bytes.Clone(bad[1])
	bad[1][0] ^= 1
	_, f = sv.VerifyBinding(acc, hs[10:18], cp, bad)
	wantFail(t, f, sv.CodeBadProof, 0)
	wrong, _ := ref.ConsistencyProof(17, 30)
	_, f = sv.VerifyBinding(acc, hs[10:18], cp, wrong)
	wantFail(t, f, sv.CodeBadProof, 0)
	_, f = sv.VerifyBinding(acc, append(slices.Clone(hs[10:30]), hs[0]), cp, nil)
	wantFail(t, f, sv.CodeBadProof, 0)
	// An anchored stream binds the same way from its frontier.
	fr, _ := sv.FrontierOf(hs[:10])
	anchored, err := sv.NewAccumulator(fr)
	if err != nil {
		t.Fatal(err)
	}
	if n, f := sv.VerifyBinding(anchored, hs[10:18], cp, proof); f != nil || n != 18 {
		t.Fatalf("anchored: %d %v", n, f)
	}
}

// ---- entries

func good() sv.Entry {
	r, _ := canon.Parse([]byte(`{"action":"key.rotated","actor":{"type":"workload","id":"drain"},"target":{"type":"key","id":"k-1"},` +
		`"before_sha256":"` + strings.Repeat("a", 64) + `","result":"ok","detail":{"reason":"scheduled"},"occurred_at":"2026-11-29T09:59:58Z"}`))
	return sv.Entry{Key: "site-1/204", Kind: "audit.event", TS: "2026-11-29T10:00:00Z", Record: r.(map[string]any)}
}

func TestEntries(t *testing.T) {
	if f := sv.CheckEntry(0, good(), sv.Limits{}); f != nil {
		t.Fatal(f)
	}
	mut := func(f func(e *sv.Entry)) sv.Entry { e := good(); e.Record = clone(t, e.Record); f(&e); return e }
	for name, c := range map[string]struct {
		e    sv.Entry
		code string
	}{
		"a decision kind":      {mut(func(e *sv.Entry) { e.Kind = "deploy.clear" }), sv.CodeKindNotAllowed},
		"an observation kind":  {mut(func(e *sv.Entry) { e.Kind = "observation" }), sv.CodeKindNotAllowed},
		"no kind":              {mut(func(e *sv.Entry) { e.Kind = "" }), sv.CodeKindNotAllowed},
		"a key with a space":   {mut(func(e *sv.Entry) { e.Key = "a b" }), sv.CodeInvalidEntry},
		"an empty key":         {mut(func(e *sv.Entry) { e.Key = "" }), sv.CodeInvalidEntry},
		"a 201 character key":  {mut(func(e *sv.Entry) { e.Key = strings.Repeat("k", 201) }), sv.CodeInvalidEntry},
		"a non-UTC time":       {mut(func(e *sv.Entry) { e.TS = "2026-11-29T10:00:00+01:00" }), sv.CodeInvalidEntry},
		"no time":              {mut(func(e *sv.Entry) { e.TS = "" }), sv.CodeInvalidEntry},
		"no record":            {mut(func(e *sv.Entry) { e.Record = nil }), sv.CodeInvalidEntry},
		"a decision field":     {mut(func(e *sv.Entry) { e.Record["decision"] = "allow" }), sv.CodeInvalidEntry},
		"a rule field":         {mut(func(e *sv.Entry) { e.Record["rule"] = "r1" }), sv.CodeInvalidEntry},
		"no action":            {mut(func(e *sv.Entry) { delete(e.Record, "action") }), sv.CodeInvalidEntry},
		"an upper-case action": {mut(func(e *sv.Entry) { e.Record["action"] = "Key.Rotated" }), sv.CodeInvalidEntry},
		"no actor":             {mut(func(e *sv.Entry) { delete(e.Record, "actor") }), sv.CodeInvalidEntry},
		"an actor with an extra field": {mut(func(e *sv.Entry) {
			e.Record["actor"] = map[string]any{"type": "a", "id": "b", "name": "c"}
		}), sv.CodeInvalidEntry},
		"an explicit null target": {mut(func(e *sv.Entry) { e.Record["target"] = nil }), sv.CodeInvalidEntry},
		"a 129 rune actor id": {mut(func(e *sv.Entry) {
			e.Record["actor"] = map[string]any{"type": "a", "id": strings.Repeat("é", 129)}
		}), sv.CodeInvalidEntry},
		"a target that is a string": {mut(func(e *sv.Entry) { e.Record["target"] = "k-1" }), sv.CodeInvalidEntry},
		"a bad result":              {mut(func(e *sv.Entry) { e.Record["result"] = "allowed" }), sv.CodeInvalidEntry},
		"a short hash":              {mut(func(e *sv.Entry) { e.Record["after_sha256"] = "abc" }), sv.CodeInvalidEntry},
		"a nested detail":           {mut(func(e *sv.Entry) { e.Record["detail"] = map[string]any{"x": map[string]any{"y": "z"}} }), sv.CodeInvalidEntry},
		"a 17 key detail": {mut(func(e *sv.Entry) {
			d := map[string]any{}
			for i := 0; i < 17; i++ {
				d[fmt.Sprintf("k%d", i)] = "v"
			}
			e.Record["detail"] = d
		}), sv.CodeInvalidEntry},
		"an occurred_at that is not a time": {mut(func(e *sv.Entry) { e.Record["occurred_at"] = "yesterday" }), sv.CodeInvalidEntry},
		"a record over 16 KiB": {mut(func(e *sv.Entry) {
			d := map[string]any{}
			for i := 0; i < 16; i++ {
				d[fmt.Sprintf("k%d", i)] = strings.Repeat("v", 500)
			}
			e.Record["detail"] = d
			e.Record["actor"] = map[string]any{"type": "a", "id": "b"}
		}), sv.CodeInvalidEntry},
	} {
		lim := sv.Limits{}
		if name == "a record over 16 KiB" {
			lim.MaxEntryBytes = 1 << 10 // 8 KiB of detail is over a 1 KiB limit; the ceiling is checked by Limits.Validate
		}
		f := sv.CheckEntry(3, c.e, lim)
		if f == nil || f.Code != c.code || f.Index != 3 {
			t.Errorf("%s: %v, want %s at 3", name, f, c.code)
			continue
		}
		if f.Retryable {
			t.Errorf("%s: an invalid entry is not retryable", name)
		}
	}
}

func TestACodeIsOneOfTheVocabularyAndNoMessageCarriesContent(t *testing.T) {
	e := good()
	e.Record["note"] = "SECRET-VALUE-1234"
	f := sv.CheckEntry(0, e, sv.Limits{})
	if f == nil || strings.Contains(f.Message, "SECRET-VALUE-1234") || !slices.Contains(sv.Codes, f.Code) {
		t.Fatalf("%v", f)
	}
	e = good()
	e.Record["detail"] = map[string]any{"reason": strings.Repeat("SECRET", 200)}
	if f := sv.CheckEntry(0, e, sv.Limits{}); f == nil || strings.Contains(f.Message, "SECRET") {
		t.Fatalf("%v", f)
	}
}

// ---- the chain's hash is what the ledger commits to

func TestARecordHashIsTheLedgersEntry(t *testing.T) {
	recs := chain(t, 3, "a")
	h := recs[0]["hash"].(string)
	b, _ := canon.Canonical(func() map[string]any {
		m := clone(t, recs[0])
		delete(m, "hash")
		return m
	}())
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != h {
		t.Fatal("the hash is SHA-256 of the canonical record without it")
	}
	if !sv.IsHash(h) || sv.IsHash(strings.ToUpper(h)) || sv.IsHash(h[:63]) {
		t.Fatal("IsHash")
	}
}

// The lines to match are not made here: those of the packet a v0.74.0 core made, and two sealed records with a large
// integer, a non-ASCII string and a nested object (testdata/sealed-records.jsonl, copied from
// internal/evidence/testdata/go-extended.jsonl: a Python core sealed the first and the Go core the second).
func TestRecordBytesAreTheStoredLine(t *testing.T) {
	var lines []string
	for file, n := range map[string]int{"testdata/sealed-records.jsonl": 2, "../../testdata/packets/v0.74.0/packet/evidence/records.jsonl": 12} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") // not strings.Lines: a value may hold U+2028
		if len(got) != n {
			t.Fatalf("%s: %d records, want %d", file, len(got), n)
		}
		if n == 2 {
			for i, line := range got {
				if !strings.Contains(line, "123456789012345678901234567890") || !strings.Contains(line, `:{"`) ||
					!strings.ContainsFunc(line, func(r rune) bool { return r > 127 }) {
					t.Fatalf("%s: record %d lacks a large integer, a nested object or a non-ASCII string", file, i)
				}
			}
		}
		lines = append(lines, got...)
	}
	for i, line := range lines {
		rec, f := sv.ParseRecord(i, []byte(line), sv.Limits{})
		if f != nil {
			t.Fatal(f)
		}
		got, err := sv.RecordBytes(rec)
		if err != nil || string(got) != line {
			t.Fatalf("record %d: %v\n got %s\nwant %s", i, err, got, line)
		}
		if after, err := canon.Canonical(rec); err != nil || string(after) != line {
			t.Errorf("record %d: the map was changed: %v", i, err)
		}
		for name, change := range map[string]func(map[string]any){
			"a changed value":        func(m map[string]any) { m["ts"] = "2026-11-02T10:00:09Z" },
			"the route's assurance":  func(m map[string]any) { m["assurance"] = "verified" },
			"another hash":           func(m map[string]any) { m["hash"] = strings.Repeat("0", 64) },
			"no hash":                func(m map[string]any) { delete(m, "hash") },
			"a hash that is no text": func(m map[string]any) { m["hash"] = nil },
			"a value with no form":   func(m map[string]any) { m["ts"] = func() {} },
		} {
			m := clone(t, rec)
			change(m)
			if b, err := sv.RecordBytes(m); err == nil || b != nil {
				t.Errorf("record %d, %s: %s, %v", i, name, b, err)
			}
		}
	}
}
