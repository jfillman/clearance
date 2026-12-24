package packet_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/internal/verify"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// sender is a source chain as a receiver would hold it, and the sender's log key.
type sender struct {
	t     *testing.T
	recs  []store.SyncRecord
	tree  *ledger.Tree
	vkey  string
	sign  note.Signer
	front []syncverify.Frontier // front[n] is the frontier of the first n records
}

const senderOrigin = "sender-log"

func newSender(t *testing.T, src store.Reader) *sender {
	t.Helper()
	skey, vkey, _, err := ledger.GenerateKey(senderOrigin)
	if err != nil {
		t.Fatal(err)
	}
	sign, _, err := f_note.NewEd25519SignerVerifier(skey)
	if err != nil {
		t.Fatal(err)
	}
	s := &sender{t: t, vkey: vkey, sign: sign}
	s.take(src)
	return s
}

// take reads the source chain as the records a sender would push.
func (s *sender) take(src store.Reader) {
	s.t.Helper()
	s.recs = nil
	acc, err := syncverify.NewAccumulator(syncverify.Frontier{})
	if err != nil {
		s.t.Fatal(err)
	}
	s.front = []syncverify.Frontier{acc.Frontier()}
	var hashes [][]byte
	for i, r := range allRecords(s.t, src) {
		c, err := canon.Canonical(r)
		if err != nil {
			s.t.Fatal(err)
		}
		h := r["hash"].(string)
		s.recs = append(s.recs, store.SyncRecord{Seq: int64(i), Hash: h, Tool: fmt.Sprint(r["tool"]), Raw: c})
		if err := acc.Add(h); err != nil {
			s.t.Fatal(err)
		}
		s.front = append(s.front, acc.Frontier())
		b, _ := hex.DecodeString(h)
		hashes = append(hashes, b)
	}
	s.tree = ledger.NewTree(hashes)
}

func (s *sender) checkpoint(stream string, size int64) *store.SyncCheckpoint {
	s.t.Helper()
	root, err := s.tree.Root(size)
	if err != nil {
		s.t.Fatal(err)
	}
	n, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: senderOrigin, Size: uint64(size), Hash: root}.Marshal())}, s.sign)
	if err != nil {
		s.t.Fatal(err)
	}
	return &store.SyncCheckpoint{Stream: stream, Size: size, Root: hex.EncodeToString(root), Note: string(n)}
}

func register(t *testing.T, st *memory.Store, row store.SyncStream) {
	t.Helper()
	if row.AnchorHash == "" {
		row.AnchorHash, row.AnchorFrontier = syncverify.Genesis, []string{}
	}
	row.Principals, row.Binding = []string{"a"}, store.SyncBindingCheckpoint
	if err := st.Atomic(bg, func(tx store.Tx) error { return tx.(store.SyncWriter).RegisterSyncStream(bg, row) }); err != nil {
		t.Fatal(err)
	}
}

// push appends the sender's records [from, to) to the stream, with cp (which may be nil) as the batch's checkpoint.
func (s *sender) push(st *memory.Store, stream string, from, to, attested int64, cp *store.SyncCheckpoint) {
	s.t.Helper()
	was := syncverify.Genesis
	if from > 0 {
		was = s.recs[from-1].Hash
	}
	b := store.SyncBatch{Stream: stream, WasCount: from, WasHash: was, Records: s.recs[from:to], HeadCount: to, HeadHash: s.recs[to-1].Hash,
		Frontier: syncstream.Hex(s.front[to]), AttestedCount: attested, Checkpoint: cp}
	if err := st.Atomic(bg, func(tx store.Tx) error { return tx.(store.SyncWriter).AppendSyncBatch(bg, b) }); err != nil {
		s.t.Fatal(err)
	}
}

// receiver holds the first n records as stream "site-a", with a checkpoint of size records (0: none).
func (s *sender) receiver(n, size int64) *memory.Store {
	s.t.Helper()
	st := memory.New()
	s.t.Cleanup(st.Close)
	register(s.t, st, store.SyncStream{ID: "site-a", Origin: senderOrigin, VKeys: []string{s.vkey}})
	var cp *store.SyncCheckpoint
	if size > 0 {
		cp = s.checkpoint("site-a", size)
	}
	s.push(st, "site-a", 0, n, size, cp)
	return st
}

func buildStream(t *testing.T, r store.SyncReader, p packet.Params) *packet.Result {
	t.Helper()
	res, err := packet.BuildStream(bg, r, "site-a", p)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func written(t *testing.T, res *packet.Result) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(bg, dir, res, nil, nil); err != nil {
		t.Fatal(err)
	}
	return dir
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// flat is a PDF's text as one line, so a wrapped sentence still reads.
func flat(pdf []byte) string { return strings.ReplaceAll(pdfText(pdf), "\n", " ") }

// words are every string value of a packet (no key), and its PDF's text.
func words(t *testing.T, res *packet.Result) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(jsonOf(t, res.Packet)), &v); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			sb.WriteString(x + "\n")
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	return sb.String() + flat(packet.PDF(res.Packet))
}

// SC-11 Done 1: a chain synced whole gives the same records, counts, statements and proofs from the stream as from the
// source, and the verifier passes it with the sender's keys.
func TestStreamPacketOfAWholeSyncMatchesTheSources(t *testing.T) {
	src, _ := labChain(t)
	vkey, policy := witnessedLab(t, src)
	cp, err := src.LedgerCheckpoint(bg)
	if err != nil {
		t.Fatal(err)
	}
	snd := &sender{t: t}
	snd.take(src)
	st := memory.New()
	t.Cleanup(st.Close)
	register(t, st, store.SyncStream{ID: "site-a", Origin: cp.Origin, VKeys: []string{vkey}})
	n := int64(len(snd.recs))
	if cp.Size != n {
		t.Fatalf("checkpoint %d of %d", cp.Size, n)
	}
	snd.push(st, "site-a", 0, n, n, &store.SyncCheckpoint{Stream: "site-a", Size: cp.Size, Root: cp.Root, Note: string(cp.Note)})

	p := params(t)
	p.WitnessPolicy = policy
	sp := p
	sp.LogKeys = []string{vkey}
	want, err := packet.Build(bg, src, sp)
	if err != nil {
		t.Fatal(err)
	}
	got := buildStream(t, st, p) // the log keys are the stream's registered keys

	ref := got.Packet.Header.Chain.Stream
	if ref == nil || *ref != (packet.StreamRef{ID: "site-a", Origin: cp.Origin, Binding: "checkpoint", AttestedCount: n}) {
		t.Fatalf("stream block %+v", ref)
	}
	if jsonOf(t, got.Records) != jsonOf(t, want.Records) || jsonOf(t, got.Proofs) != jsonOf(t, want.Proofs) || len(got.Proofs) == 0 {
		t.Fatal("records or proofs differ")
	}
	if len(got.Bundles) != 0 || len(want.Bundles) == 0 {
		t.Fatalf("bundles: stream %d, source %d", len(got.Bundles), len(want.Bundles))
	}
	g, w := *got.Packet, *want.Packet
	g.Header.Chain.Stream = nil
	g.Verification, w.Verification = packet.Verification{}, packet.Verification{}
	w.Changes = slices.Clone(w.Changes)
	for i, c := range w.Changes {
		if c.Attestation != nil {
			a := *c.Attestation
			a.Bundle = ""
			w.Changes[i].Attestation = &a
		}
	}
	if a, b := jsonOf(t, g), jsonOf(t, w); a != b {
		t.Fatalf("packets differ:\n%s\n%s", a, b)
	}

	dir := written(t, got)
	rep := verify.Verify(dir, verify.Options{LogKeys: []byte(vkey + "\n"), LogKeysSrc: "k", WitnessPolicy: policy, WitnessPolicySrc: "p"})
	for _, name := range []string{"manifest", "records:", "figures", "signed by the sender's log", "witness countersignatures", "inclusion proofs"} {
		if c := check(rep, name); c == nil || c.Status != verify.Pass {
			t.Fatalf("%s: %s", name, render(rep))
		}
	}
	for _, s := range []string{`mirrored stream "site-a"`, fmt.Sprintf("sender's log as %q", cp.Origin)} {
		if !strings.Contains(render(rep), s) {
			t.Fatalf("the report does not say %q:\n%s", s, render(rep))
		}
	}
	pdf := flat(packet.PDF(got.Packet))
	if !strings.Contains(pdf, "Mirrored stream") || !strings.Contains(pdf, cp.Origin) {
		t.Fatal("the PDF does not name the stream and the sender's log")
	}
}

// SC-11 Done 4: with no checkpoint nothing is checkpointed and nothing claims a witness or a ledger that is off; partly
// covered, exactly the covered records have proofs.
func TestStreamPacketSaysOnlyWhatWasChecked(t *testing.T) {
	src, _ := labChain(t)
	snd := newSender(t, src)
	n := int64(len(snd.recs))

	res := buildStream(t, snd.receiver(n, 0), params(t))
	l := res.Packet.Verification.Ledger
	if l.State != "no-checkpoint" || l.Checkpointed != 0 || l.NotCheckpointed != len(res.Records) || len(res.Proofs) != 0 || len(res.Checkpoint) != 0 {
		t.Fatalf("ledger %+v", l)
	}
	all := words(t, res) + render(verify.Verify(written(t, res), verify.Options{}))
	for _, bad := range []string{"witnessed ledger", "witnessed checkpoint", "is witnessed", "ledger is off"} {
		if strings.Contains(strings.ToLower(all), bad) {
			t.Fatalf("says %q", bad)
		}
	}
	// The one other use of the word is the verifier's own refusal to claim it.
	if strings.Contains(strings.ReplaceAll(words(t, res), "countersignature", ""), "witnessed") {
		t.Fatal("says witnessed")
	}
	if !strings.Contains(all, "No checkpoint of the sender's log") {
		t.Fatal("does not say there is no checkpoint")
	}

	// A checkpoint over part of the records, and a partial attestation past it that the packet does not carry.
	size := n / 2
	st := snd.receiver(size, size)
	snd.push(st, "site-a", size, n, size, nil)
	res = buildStream(t, st, params(t))
	var proved, covered []int64
	for _, e := range res.Proofs {
		proved = append(proved, e.Seq)
	}
	for _, r := range res.Records {
		if i, _ := r["seq"].(json.Number).Int64(); i < size {
			covered = append(covered, i)
		}
	}
	if len(covered) == 0 || len(covered) == len(res.Records) || !slices.Equal(proved, covered) {
		t.Fatalf("proofs %v, covered %v", proved, covered)
	}
	s := res.Packet.Verification.Statement
	if !strings.Contains(s, "signed by the sender's log") || !strings.Contains(s, "No witness policy was given") || strings.Contains(words(t, res), "witnessed") {
		t.Fatalf("words: %s", s)
	}
	if strings.Contains(s, "partial attestation") {
		t.Fatalf("no record is attested past the checkpoint: %s", s)
	}
}

// SC-11 Done 4: records attested past the newest checkpoint are said to rest on what the packet does not carry.
func TestStreamPacketNamesAPartialAttestationItDoesNotCarry(t *testing.T) {
	src, _ := labChain(t)
	snd := newSender(t, src)
	n := int64(len(snd.recs))
	size, at := n/2, n-2
	st := snd.receiver(size, size)
	whole := snd.checkpoint("site-a", n)
	mt := testonly.New(rfc6962.DefaultHasher)
	for _, r := range snd.recs {
		h, _ := hex.DecodeString(r.Hash)
		mt.AppendData(h)
	}
	nodes, err := mt.ConsistencyProof(uint64(at), uint64(n))
	if err != nil {
		t.Fatal(err)
	}
	var proof []string
	for _, h := range nodes {
		proof = append(proof, hex.EncodeToString(h))
	}
	b := store.SyncBatch{Stream: "site-a", WasCount: size, WasHash: snd.recs[size-1].Hash, Records: snd.recs[size:at], HeadCount: at,
		HeadHash: snd.recs[at-1].Hash, Frontier: syncstream.Hex(snd.front[at]), AttestedCount: at,
		Attestation: &store.SyncAttestation{Stream: "site-a", N: at, Note: whole.Note, Proof: proof}}
	if err := st.Atomic(bg, func(tx store.Tx) error { return tx.(store.SyncWriter).AppendSyncBatch(bg, b) }); err != nil {
		t.Fatal(err)
	}
	res := buildStream(t, st, params(t))
	want := fmt.Sprintf("Records %d to %d rest on a partial attestation", size, at-1)
	if got := res.Packet.Header.Chain.Stream.AttestedCount; got != at || !strings.Contains(res.Packet.Verification.Statement, want) {
		t.Fatalf("attested %d: %s", got, res.Packet.Verification.Statement)
	}
}

// SC-11 Done 5: a change id that is also in this install's attestations is not carried.
func TestStreamPacketCarriesNoBundleOfThisInstalls(t *testing.T) {
	src, seq := labChain(t)
	snd := newSender(t, src)
	n := int64(len(snd.recs))
	st := snd.receiver(n, n)
	bundle, digest := labAttestation(t, chA)
	if err := st.Atomic(bg, func(tx store.Tx) error {
		return tx.PutAttestation(bg, store.Attestation{ChangeID: chA, Digest: digest, Backend: "keyless", KeyID: "k1", RecordSeq: seq["attestA"], Bundle: bundle})
	}); err != nil {
		t.Fatal(err)
	}
	res := buildStream(t, st, params(t))
	v := res.Packet.Verification
	if len(res.Bundles) != 0 || v.Attestations != 0 || !slices.Contains(v.AttestationsMissing, chA) {
		t.Fatalf("%d bundles, %+v", len(res.Bundles), v)
	}
	if !strings.Contains(v.Statement, "another install's") {
		t.Fatalf("no reason: %s", v.Statement)
	}
}

// meddled changes what a stream's reads return: a store that was written around.
type meddled struct {
	store.SyncReader
	row  func(*store.SyncStream)
	recs func([]store.SyncRecord) []store.SyncRecord
	cps  func([]store.SyncCheckpoint) []store.SyncCheckpoint
	// after runs once, after the first call of the named read.
	after map[string]func()
}

func (m *meddled) ran(name string) {
	if f := m.after[name]; f != nil {
		delete(m.after, name)
		f()
	}
}

func (m *meddled) SyncStream(ctx context.Context, id string) (store.SyncStream, error) {
	s, err := m.SyncReader.SyncStream(ctx, id)
	if err == nil && m.row != nil {
		m.row(&s)
	}
	return s, err
}

func (m *meddled) SyncRecords(ctx context.Context, id string, from int64, limit int) ([]store.SyncRecord, error) {
	rs, err := m.SyncReader.SyncRecords(ctx, id, from, limit)
	if err == nil && m.recs != nil {
		rs = m.recs(rs)
	}
	if limit == 1 {
		m.ran("peek") // the last read of the verification
	}
	return rs, err
}

func (m *meddled) SyncCheckpoints(ctx context.Context, id string, after int64, limit int) ([]store.SyncCheckpoint, error) {
	m.ran("checkpoints")
	cs, err := m.SyncReader.SyncCheckpoints(ctx, id, after, limit)
	if err == nil && m.cps != nil {
		cs = m.cps(cs)
	}
	return cs, err
}

// SC-11 Done 3: every one of these makes no packet.
func TestStreamPacketIsRefused(t *testing.T) {
	src, _ := labChain(t)
	snd := newSender(t, src)
	n := int64(len(snd.recs))
	st := snd.receiver(n, n)
	edit := func(f func([]store.SyncRecord) []store.SyncRecord) *meddled {
		return &meddled{SyncReader: st, recs: f}
	}
	for name, c := range map[string]struct {
		r    store.SyncReader
		id   string
		want string
	}{
		"an altered record": {edit(func(rs []store.SyncRecord) []store.SyncRecord {
			for i := range rs {
				if rs[i].Seq == 4 {
					rs[i].Raw = []byte(strings.Replace(string(rs[i].Raw), `"allow"`, `"deny"`, 1))
				}
			}
			return rs
		}), "site-a", "record 4"},
		"a removed record": {edit(func(rs []store.SyncRecord) []store.SyncRecord {
			return slices.DeleteFunc(rs, func(r store.SyncRecord) bool { return r.Seq == 4 })
		}), "site-a", "stored at position"},
		"the last record removed": {edit(func(rs []store.SyncRecord) []store.SyncRecord {
			return slices.DeleteFunc(rs, func(r store.SyncRecord) bool { return r.Seq == n-1 })
		}), "site-a", "the stream row says"},
		"a record past the head": {&meddled{SyncReader: st, row: func(s *store.SyncStream) {
			s.HeadCount, s.HeadHash, s.Frontier = n-1, snd.recs[n-2].Hash, syncstream.Hex(snd.front[n-1])
		}}, "site-a", "past them"},
		"a changed checkpoint root": {&meddled{SyncReader: st, cps: func(cs []store.SyncCheckpoint) []store.SyncCheckpoint {
			for i := range cs {
				cs[i].Root = strings.Repeat("0", 64)
			}
			return cs
		}}, "site-a", "checkpoint"},
		"diverged":   {&meddled{SyncReader: st, row: func(s *store.SyncStream) { s.Diverged = true }}, "site-a", "diverged"},
		"anchored":   {&meddled{SyncReader: st, row: func(s *store.SyncStream) { s.AnchorCount, s.AnchorHash = 3, snd.recs[2].Hash }}, "site-a", "starts at an anchor (3 records, head " + snd.recs[2].Hash},
		"unknown id": {st, "nope", "not registered"},
	} {
		res, err := packet.BuildStream(bg, c.r, c.id, params(t))
		if err == nil || res != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Marked diverged while the packet was being made.
	m := &meddled{SyncReader: st}
	m.after = map[string]func(){"peek": func() { m.row = func(s *store.SyncStream) { s.Diverged = true } }}
	if _, err := packet.BuildStream(bg, m, "site-a", params(t)); err == nil || !strings.Contains(err.Error(), "diverged") {
		t.Errorf("diverged meanwhile: %v", err)
	}
}

// SC-11 Done 6: a batch committed while the packet is made, during the verification or between it and the read, changes
// nothing.
func TestStreamPacketIgnoresABatchThatArrivesMeanwhile(t *testing.T) {
	src, _ := labChain(t)
	snd := newSender(t, src)
	n := int64(len(snd.recs))
	held := n - 5
	want := buildStream(t, snd.receiver(held, held), params(t))
	for _, at := range []string{"checkpoints", "peek"} {
		st := snd.receiver(held, held)
		m := &meddled{SyncReader: st}
		m.after = map[string]func(){at: func() { snd.push(st, "site-a", held, n, n, snd.checkpoint("site-a", n)) }}
		got := buildStream(t, m, params(t))
		if len(m.after) != 0 {
			t.Fatalf("%s: the batch never arrived", at)
		}
		if a, b := jsonOf(t, got.Packet), jsonOf(t, want.Packet); a != b {
			t.Fatalf("%s: the packet changed:\n%s\n%s", at, a, b)
		}
	}
}

// SC-11 Done 2: the streams the core's own sync.accepted records name, and no one else's; with none, no field.
func TestPacketNamesTheStreamsItDoesNotInclude(t *testing.T) {
	st := memory.New()
	t.Cleanup(st.Close)
	l := &labber{t: t, st: st}
	accepted := func(stream string, count int, head byte) store.Event {
		return store.Event{"ts": "2026-10-12T00:00:00Z", "tool": "sync.accepted", "boundary": "deployment", "principal": "sender",
			"sync": map[string]any{"stream": stream, "count": json.Number(fmt.Sprint(count)), "head_hash": hexOf(head)}}
	}
	l.add(obsW, accepted("forged", 9, 'f'))
	res, err := packet.Build(bg, st, params(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Packet.Header.MirroredNotRead != nil || strings.Contains(jsonOf(t, res.Packet), "mirrored") {
		t.Fatalf("a provider's record was counted: %s", jsonOf(t, res.Packet.Header))
	}
	l.add(coreW, accepted("site-b", 2, 'b'))
	l.add(coreW, accepted("site-a", 3, '1'))
	l.add(coreW, accepted("site-a", 4, 'a'))
	if res, err = packet.Build(bg, st, params(t)); err != nil {
		t.Fatal(err)
	}
	want := []packet.MirroredStream{{Stream: "site-a", Records: 7, HeadHash: hexOf('a')}, {Stream: "site-b", Records: 2, HeadHash: hexOf('b')}}
	if !slices.Equal(res.Packet.Header.MirroredNotRead, want) {
		t.Fatalf("%+v", res.Packet.Header.MirroredNotRead)
	}
	notice := packet.MirroredNotice(want)
	if !strings.Contains(notice, "site-a 7, site-b 2") || !strings.HasSuffix(res.Packet.Coverage.Text, notice) {
		t.Fatalf("coverage words: %s", res.Packet.Coverage.Text)
	}
	if pdf := flat(packet.PDF(res.Packet)); !strings.Contains(pdf, "NOT IN THIS PACKET") || !strings.Contains(pdf, "site-b 2") {
		t.Fatal("the PDF does not say the records are not included")
	}
}
