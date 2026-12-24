package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math/rand"
	"sort"
	"strings"
	"testing"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// CF-3: the bounded read of witnessState gives the answer of the full read it replaced. oldWitnessState below is that full read,
// kept for the test only (the code is the one this change removed); the tests run both over the same stream and the same
// sequence of reads, with notes arriving between reads, and require the same bytes and the same failure counter every time.

type oldWitnessState struct {
	checked map[witnessKey]bool
	fail    int64
}

func (o *oldWitnessState) read(ctx context.Context, w *syncrecv.Witnesses, rd store.SyncReader, id string) (*syncstream.WitnessState, error) {
	cps, err := rd.SyncCheckpoints(ctx, id, -1, 1000)
	if err != nil {
		return nil, err
	}
	atts, err := rd.SyncAttestations(ctx, id, -1, 1000)
	if err != nil {
		return nil, err
	}
	type item struct {
		k    witnessKey
		note []byte
	}
	items := make([]item, 0, len(cps)+len(atts))
	for _, c := range cps {
		items = append(items, item{witnessKey{"checkpoint", c.Size}, []byte(c.Note)})
	}
	for _, a := range atts {
		items = append(items, item{witnessKey{"attestation", a.N}, []byte(a.Note)})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].k.size > items[j].k.size })
	budget := witnessRecheckBudget
	for _, it := range items {
		if _, done := o.checked[it.k]; done {
			continue
		}
		if budget == 0 {
			break
		}
		budget--
		_, err := w.Check(it.note)
		o.checked[it.k] = err == nil
		if err != nil {
			o.fail++
		}
	}
	out := &syncstream.WitnessState{Required: w.Min(), Total: len(items), Failing: []syncstream.WitnessFailure{}}
	for _, it := range items {
		ok, done := o.checked[it.k]
		switch {
		case !done:
		case ok:
			out.Checked++
		default:
			out.Checked++
			out.FailingCount++
			if len(out.Failing) < syncstream.MaxWitnessFailing {
				out.Failing = append(out.Failing, syncstream.WitnessFailure{Kind: it.k.kind, Size: it.k.size})
			}
		}
	}
	switch {
	case out.FailingCount > 0:
		out.Status = syncstream.WitnessFailing
	case out.Total == 0:
		out.Status = syncstream.WitnessNone
	case out.Checked < out.Total:
		out.Status = syncstream.WitnessPartial
	default:
		out.Status = syncstream.WitnessVerified
	}
	return out, nil
}

type notePool struct {
	good, one, bad []string // satisfy the keys; one witness of two; a spoiled cosignature
	w              *syncrecv.Witnesses
}

func cosigner(t testing.TB, name string) (note.Signer, string) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, name)
	if err != nil {
		t.Fatal(err)
	}
	cos, err := f_note.VKeyToCosignatureV1(vkey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f_note.NewSignerForCosignatureV1(skey)
	if err != nil {
		t.Fatal(err)
	}
	return s, cos
}

// newNotePool makes a few notes of each sort: the keys are two witnesses and min of them are required.
func newNotePool(t testing.TB, min int) *notePool {
	t.Helper()
	s1, v1 := cosigner(t, "w1")
	s2, v2 := cosigner(t, "w2")
	w, err := syncrecv.ParseWitnessKeys([]byte(v1+"\n"+v2), min)
	if err != nil {
		t.Fatal(err)
	}
	p := &notePool{w: w}
	sign := func(i int, ss ...note.Signer) string {
		raw, err := note.Sign(&note.Note{Text: "lab\n" + string(rune('a'+i)) + "\nhash\n"}, ss...)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for i := 0; i < 5; i++ {
		p.good = append(p.good, sign(i, s1, s2))
		p.one = append(p.one, sign(i, s1))
		bad := sign(i, s1, s2)
		lines := strings.Split(bad, "\n")
		last := lines[len(lines)-2] // a signature line: damage the base64 tail so the signature does not verify
		lines[len(lines)-2] = last[:len(last)-3] + "AAA"
		p.bad = append(p.bad, strings.Join(lines, "\n"))
	}
	return p
}

type streamFill struct {
	t   testing.TB
	st  *memory.Store
	id  string
	rng *rand.Rand
	p   *notePool
	// badPct and onePct are the share of notes (percent) that carry a spoiled and a single cosignature.
	badPct, onePct int
}

func newFill(t testing.TB, p *notePool, seed int64, badPct, onePct int) *streamFill {
	t.Helper()
	f := &streamFill{t: t, st: memory.New(), id: "s", rng: rand.New(rand.NewSource(seed)), p: p, badPct: badPct, onePct: onePct}
	err := f.st.Atomic(context.Background(), func(tx store.Tx) error {
		return tx.(store.SyncWriter).RegisterSyncStream(context.Background(), store.SyncStream{ID: "s", Origin: "lab", Binding: store.SyncBindingCheckpoint,
			AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}})
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *streamFill) note() string {
	r := f.rng.Intn(100)
	pick := func(xs []string) string { return xs[f.rng.Intn(len(xs))] }
	switch {
	case r < f.badPct:
		return pick(f.p.bad)
	case r < f.badPct+f.onePct:
		return pick(f.p.one)
	}
	return pick(f.p.good)
}

func (f *streamFill) checkpoint(size int64) {
	f.t.Helper()
	err := f.st.Atomic(context.Background(), func(tx store.Tx) error {
		_, err := tx.(store.SyncWriter).AddSyncCheckpoint(context.Background(), store.SyncCheckpoint{Stream: f.id, Size: size, Root: strings.Repeat("0", 64), Note: f.note()}, 0)
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *streamFill) attestation(n int64) {
	f.t.Helper()
	err := f.st.Atomic(context.Background(), func(tx store.Tx) error {
		cur, err := tx.(store.SyncReader).SyncStream(context.Background(), f.id)
		if err != nil {
			return err
		}
		return tx.(store.SyncWriter).AppendSyncBatch(context.Background(), store.SyncBatch{Stream: f.id, WasCount: cur.HeadCount, WasHash: cur.HeadHash,
			HeadCount: cur.HeadCount, HeadHash: cur.HeadHash, Frontier: cur.Frontier, AttestedCount: cur.AttestedCount,
			Attestation: &store.SyncAttestation{Stream: f.id, N: n, Note: f.note(), Proof: []string{}}})
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func witnessServer(w *syncrecv.Witnesses) *Server {
	return &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		sync: &syncReceiver{cfg: syncrecv.Config{Witnesses: w}, stats: syncrecv.NewStats(0), witness: newWitnessCache()}}
}

// compare reads once the old way and once the new way and requires the same bytes and the same failure counter.
func compare(t *testing.T, s *Server, old *oldWitnessState, f *streamFill, label string) *syncstream.WitnessState {
	t.Helper()
	ctx := context.Background()
	want, err := old.read(ctx, s.sync.cfg.Witnesses, f.st, f.id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.witnessState(ctx, f.st, f.id)
	if err != nil {
		t.Fatal(err)
	}
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if string(wb) != string(gb) {
		t.Fatalf("%s: the bounded read differs from the full read\n full:    %s\n bounded: %s", label, wb, gb)
	}
	if old.fail != s.sync.witness.fail {
		t.Fatalf("%s: failing counter %d, full read %d", label, s.sync.witness.fail, old.fail)
	}
	return got
}

func TestWitnessStateBoundedReadEqualsTheFullRead(t *testing.T) {
	shapes := []struct {
		name           string
		min            int
		budget         int
		badPct, onePct int
		cps, atts      int
		step           int64 // spacing of the sizes: more than 1 leaves gaps
		reads          int
	}{
		{"one witness enough, nothing fails, over budget", 1, 50, 0, 0, 120, 90, 1, 6},
		{"two required, single cosignatures fail", 2, 40, 0, 10, 100, 100, 3, 8},
		{"spoiled notes beyond the failing cap", 1, 25, 30, 0, 150, 120, 7, 12},
		{"budget one", 1, 1, 5, 5, 20, 20, 2, 45},
		{"budget covers all", 2, 512, 5, 5, 60, 60, 3, 3},
		{"empty", 1, 10, 0, 0, 0, 0, 1, 2},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			defer SetWitnessRecheckBudget(sh.budget)()
			p := newNotePool(t, sh.min)
			f := newFill(t, p, 7, sh.badPct, sh.onePct)
			s := witnessServer(p.w)
			old := &oldWitnessState{checked: map[witnessKey]bool{}}
			for i := 0; i < sh.cps; i++ {
				f.checkpoint(int64(i+1) * sh.step)
			}
			for i := 0; i < sh.atts; i++ {
				// attestation n collides with checkpoint sizes on purpose (the tie order matters)
				f.attestation(int64(i+1) * sh.step * 1)
			}
			top := int64(max(sh.cps, sh.atts)+1) * sh.step
			for r := 0; r < sh.reads; r++ {
				compare(t, s, old, f, sh.name)
				// notes arrive between reads: newer ones, and an older one in an already checked range
				if r%2 == 0 {
					top += sh.step
					f.checkpoint(top)
					f.attestation(top + 1)
					f.attestation(top)
				}
				if r == 2 && sh.cps > 5 {
					f.checkpoint(sh.step*3 - 1) // out of order: new sizes inside a range already covered (reaches the fallback only with a step above 1 and a budget that covered it)
					f.attestation(sh.step*4 - 1)
				}
			}
			final := compare(t, s, old, f, sh.name+" (last)")
			t.Logf("%s: %+v", sh.name, *final)
		})
	}
}

// A stream of 1,200 notes (600 checkpoints and 600 attestations, a budget of 100 so it takes about 12 reads): no read returns more than the budget plus one rows of each kind,
// where the full read returned all 1,200, the answer is the full read's, and a converged stream costs no row at all.
func TestWitnessStateReadsBoundedRowsOfALongStream(t *testing.T) {
	const n = 600
	defer SetWitnessRecheckBudget(100)()
	p := newNotePool(t, 1)
	f := newFill(t, p, 11, 1, 2)
	s := witnessServer(p.w)
	old := &oldWitnessState{checked: map[witnessKey]bool{}}
	for i := 1; i <= n; i++ {
		f.checkpoint(int64(i) * 2)
	}
	for i := 1; i <= n; i++ {
		f.attestation(int64(i)*2 - 1)
	}
	bound := int64(2 * (witnessRecheckBudget + 1))
	var last int64
	for r := 0; ; r++ {
		got := compare(t, s, old, f, "long stream")
		rows := f.st.SyncNoteRowsRead() - last
		last += rows
		if rows > bound {
			t.Fatalf("read %d returned %d note rows, over the bound %d", r, rows, bound)
		}
		if got.Checked == got.Total {
			if r < 2*n/witnessRecheckBudget-1 {
				t.Fatalf("converged too early at read %d: %+v", r, got)
			}
			break
		}
		if r > 100 {
			t.Fatal("never converged")
		}
	}
	// A converged stream: the next read returns no note row; a new note costs one row.
	before := f.st.SyncNoteRowsRead()
	compare(t, s, old, f, "converged")
	if d := f.st.SyncNoteRowsRead() - before; d != 0 {
		t.Fatalf("a converged stream read %d note rows", d)
	}
	f.checkpoint(2*n + 2)
	compare(t, s, old, f, "one new note")
	if d := f.st.SyncNoteRowsRead() - before; d != 1 {
		t.Fatalf("one new note cost %d note rows", d)
	}
}

// hookReader runs hook once, before the first note page it serves: a commit that lands between the counts and the note reads.
type hookReader struct {
	store.SyncReader
	hook func()
}

func (h *hookReader) SyncNotes(ctx context.Context, id, kind string, lo, hi int64, limit int) ([]store.SyncNote, error) {
	if h.hook != nil {
		fn := h.hook
		h.hook = nil
		fn()
	}
	return h.SyncReader.SyncNotes(ctx, id, kind, lo, hi, limit)
}

// A note committed while a read runs does not make that read scan the stream: the counts are taken first, so the new note is
// left to the next read, and the read stays within the row bound.
func TestWitnessStateConcurrentCommitDoesNotRescan(t *testing.T) {
	defer SetWitnessRecheckBudget(20)()
	p := newNotePool(t, 1)
	f := newFill(t, p, 5, 0, 0)
	s := witnessServer(p.w)
	for i := 1; i <= 200; i++ {
		f.checkpoint(int64(i) * 2)
	}
	ctx := context.Background()
	// Converge on the stream as it is, then commit one note mid-read, newer than everything.
	for r := 0; r < 15; r++ {
		if _, err := s.witnessState(ctx, f.st, f.id); err != nil {
			t.Fatal(err)
		}
	}
	before := f.st.SyncNoteRowsRead()
	rd := &hookReader{SyncReader: f.st, hook: func() { f.checkpoint(1000) }}
	got, err := s.witnessState(ctx, rd, f.id)
	if err != nil {
		t.Fatal(err)
	}
	if rows := f.st.SyncNoteRowsRead() - before; rows > int64(2*(witnessRecheckBudget+1)) {
		t.Fatalf("the read with a concurrent commit returned %d note rows", rows)
	}
	if got.Total != 201 || got.Checked != 201 || got.Status != syncstream.WitnessVerified {
		t.Fatalf("answer %+v", *got)
	}
	// The next read sees the same stream.
	again, err := s.witnessState(ctx, f.st, f.id)
	if err != nil {
		t.Fatal(err)
	}
	if again.Total != 201 || again.Checked != 201 {
		t.Fatalf("next read %+v", *again)
	}
}

// After a note arrives out of order inside the checked ranges and one read has found it, the reads that follow cost what a
// converged stream costs: the rescan records the ranges it walked, for both kinds, not only up to the note it found.
func TestWitnessStateRescanRecordsWhatItWalked(t *testing.T) {
	defer SetWitnessRecheckBudget(100)()
	p := newNotePool(t, 1)
	f := newFill(t, p, 9, 0, 0)
	s := witnessServer(p.w)
	for i := 1; i <= 40; i++ {
		f.checkpoint(int64(i) * 3)
		f.attestation(int64(i) * 3)
	}
	ctx := context.Background()
	for r := 0; r < 2; r++ {
		if _, err := s.witnessState(ctx, f.st, f.id); err != nil {
			t.Fatal(err)
		}
	}
	// New notes below the newest, one of each kind, in a range already recorded as checked; one is low and one is high.
	f.checkpoint(61)
	f.attestation(100)
	var last int64
	for r := 0; r < 5; r++ {
		got, err := s.witnessState(ctx, f.st, f.id)
		if err != nil {
			t.Fatal(err)
		}
		rows := f.st.SyncNoteRowsRead() - last
		last += rows
		if got.Total != 82 {
			t.Fatalf("read %d: %+v", r, *got)
		}
		if r >= 1 && rows != 0 {
			t.Fatalf("read %d after the rescan returned %d note rows, want 0", r, rows)
		}
	}
}

// A note committed after the first count, on a backlog the size of the budget, takes the budget slot of the oldest note: the
// answer must say partial (Total counted after the reads), not verified with the oldest note never checked.
func TestWitnessStateConcurrentCommitAtTheBudgetIsPartial(t *testing.T) {
	defer SetWitnessRecheckBudget(20)()
	p := newNotePool(t, 1)
	f := newFill(t, p, 5, 0, 0)
	s := witnessServer(p.w)
	for i := 1; i <= 20; i++ {
		f.checkpoint(int64(i))
	}
	ctx := context.Background()
	rd := &hookReader{SyncReader: f.st, hook: func() { f.checkpoint(21) }}
	got, err := s.witnessState(ctx, rd, f.id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 21 || got.Checked != 20 || got.Status != syncstream.WitnessPartial {
		t.Fatalf("answer %+v, want Total 21, Checked 20, partial", *got)
	}
	again, err := s.witnessState(ctx, f.st, f.id)
	if err != nil {
		t.Fatal(err)
	}
	if again.Total != 21 || again.Checked != 21 || again.Status != syncstream.WitnessVerified {
		t.Fatalf("next read %+v", *again)
	}
}
