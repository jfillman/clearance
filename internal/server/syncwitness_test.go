package server_test

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
)

// witness is a witness: its cosigning key and the verifier key a receiver lists it under.
type witness struct {
	signer note.Signer
	vkey   string
}

func newWitness(t testing.TB, name string) witness {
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
	return witness{s, cos}
}

func witnessKeys(t testing.TB, min int, ws ...witness) *syncrecv.Witnesses {
	t.Helper()
	var keys []string
	for _, w := range ws {
		keys = append(keys, w.vkey)
	}
	w, err := syncrecv.ParseWitnessKeys([]byte(strings.Join(keys, "\n")), min)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// cosigned is the sender's checkpoint of size, signed by the sender's log key and cosigned by ws.
func (s *sender) cosigned(size int, ws ...witness) string {
	s.t.Helper()
	text := f_log.Checkpoint{Origin: s.origin, Size: uint64(size), Hash: s.tree(size).Hash()}.Marshal()
	signers := []note.Signer{}
	for _, w := range ws {
		signers = append(signers, w.signer)
	}
	raw, err := note.Sign(&note.Note{Text: string(text)}, append([]note.Signer{s.signer}, signers...)...)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(raw)
}

// spoil flips a bit in a witness's signature: the line still names the witness's key and its hash.
func spoil(t testing.TB, raw, name string) string {
	t.Helper()
	lines := strings.Split(raw, "\n")
	for i, l := range lines {
		if rest, ok := strings.CutPrefix(l, "— "+name+" "); ok {
			b, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)-1] ^= 1
			lines[i] = "— " + name + " " + base64.StdEncoding.EncodeToString(b)
			return strings.Join(lines, "\n")
		}
	}
	t.Fatal("no signature by " + name)
	return ""
}

func (s *sender) batchWith(stream string, from, to int, cp string, proofTo int) map[string]any {
	req := s.batch(stream, from, to, 0)
	req["checkpoint"] = map[string]any{"note": cp, "consistency_proof": s.proof(to, proofTo)}
	return req
}

func witnessOf(t testing.TB, a syncAnswer) map[string]any {
	t.Helper()
	w, _ := a.json(t)["witness"].(map[string]any)
	return w
}

// With witness keys configured, a checkpoint whose cosignatures do not satisfy them is refused and reported, on both routes,
// and nothing of it is stored; a valid cosignature passes; a cosignature by a witness the receiver does not list is ignored.
func TestSyncWitnessCosignaturesAreVerifiedOnTheWritePath(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		w1, w2, stranger := newWitness(t, "w1"), newWitness(t, "w2"), newWitness(t, "w3")
		l := newStreamLab(t, dsn, &syncrecv.Config{MaxRecords: 100, Witnesses: witnessKeys(t, 1, w1, w2)})
		src := newSender(t, "lab-log").grow(40, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		l.register("alone", src, store.SyncBindingNone, nil).is(t, 201, "")

		// A checkpoint stream's batch: no cosignature, a stranger's, a spoiled one.
		for _, cp := range []string{src.checkpoint(20), src.cosigned(20, stranger), spoil(t, src.cosigned(20, w1), "w1"), spoil(t, src.cosigned(20, w1, w2), "w2")} {
			a := l.push("lab", src.batchWith("lab", 0, 10, cp, 20)).is(t, 409, "witness-unverified")
			if a.json(t)["head"].(map[string]any)["count"] != float64(0) || strings.Contains(string(a.raw), "AAAA") {
				t.Fatalf("%s", a.raw)
			}
			conforms(t, "error", a.raw)
		}
		if st := l.stream("lab"); st.HeadCount != 0 || st.AttestedCount != 0 {
			t.Fatalf("a refused batch stored something: %+v", st)
		}
		// Refusals are recorded once per (stream, code) per interval: one record for the four.
		if n := l.refusals(); n != 1 {
			t.Fatalf("%d sync.refused records", n)
		}
		l.push("lab", src.batchWith("lab", 0, 10, src.cosigned(20, w1), 20)).is(t, 200, "")
		l.push("lab", src.batchWith("lab", 10, 20, src.cosigned(20, w2, stranger), 20)).is(t, 200, "")

		// A stream with no binding: the same on POST /v1/sync/checkpoints.
		l.push("alone", src.batch("alone", 0, 20, 0)).is(t, 200, "")
		post := func(note string) syncAnswer {
			return l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "alone", "note": note})
		}
		post(src.checkpoint(20)).is(t, 409, "witness-unverified")
		post(spoil(t, src.cosigned(20, w1), "w1")).is(t, 409, "witness-unverified")
		if _, err := l.rd().LatestSyncCheckpoint(context.Background(), "alone"); err == nil {
			t.Fatal("a refused checkpoint was stored")
		}
		post(src.cosigned(20, w1)).is(t, 200, "")

		rd := l.readyz().SyncReceive
		if rd.Witness == nil || rd.Witness.Verified < 3 || rd.Witness.Refused != 6 || rd.Witness.Required != 1 || len(rd.Witness.Witnesses) != 2 || rd.Witness.StoredFailing != 0 {
			t.Fatalf("%+v", rd.Witness)
		}
		g := l.call("GET", "/v1/sync/streams/alone", writerA, nil).is(t, 200, "")
		conforms(t, "streamState", g.raw)
		if w := witnessOf(t, g); w["status"] != "verified" || w["checked"] != float64(1) || w["failing_count"] != float64(0) {
			t.Fatalf("%s", g.raw)
		}
	})
}

// A minimum of two witnesses: one cosignature is not enough.
func TestSyncWitnessMinimum(t *testing.T) {
	w1, w2 := newWitness(t, "w1"), newWitness(t, "w2")
	l := newStreamLab(t, "", &syncrecv.Config{MaxRecords: 100, Witnesses: witnessKeys(t, 2, w1, w2)})
	src := newSender(t, "lab-log").grow(10, "lab")
	l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
	l.push("lab", src.batchWith("lab", 0, 10, src.cosigned(10, w1), 10)).is(t, 409, "witness-unverified")
	l.push("lab", src.batchWith("lab", 0, 10, src.cosigned(10, w1, w2), 10)).is(t, 200, "")
}

// What was stored before the keys were configured is re-verified when the stream is read: the same store under a receiver with
// keys reports the notes that fail, counts them in /readyz, never deletes them and never stops the stream's reads; the receiver
// with no keys is unchanged.
func TestSyncStoredCosignaturesAreReverified(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		w1 := newWitness(t, "w1")
		l := newStreamLab(t, dsn, nil) // no keys: everything is stored as sent
		src := newSender(t, "lab-log").grow(60, "lab")
		l.register("lab", src, store.SyncBindingNone, nil).is(t, 201, "")
		l.push("lab", src.batch("lab", 0, 60, 0)).is(t, 200, "")
		post := func(note string) {
			l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": note}).is(t, 200, "")
		}
		post(src.cosigned(10, w1))                 // good
		post(src.checkpoint(20))                   // never cosigned
		post(spoil(t, src.cosigned(30, w1), "w1")) // a cosignature that does not verify
		post(src.cosigned(40, w1))                 // good
		if g := l.call("GET", "/v1/sync/streams/lab", writerA, nil).is(t, 200, ""); witnessOf(t, g) != nil {
			t.Fatalf("no keys configured, and the state names a witness check: %s", g.raw)
		}
		if l.readyz().SyncReceive.Witness != nil {
			t.Fatal("no keys configured, and readyz names a witness check")
		}

		// The same database under a receiver that has the keys.
		srv, err := server.New(context.Background(), server.Options{Store: l.core.Store, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
			Providers: l.core.Config.Providers, Version: "test", Log: quiet, SyncAdmins: []string{adminTok},
			SyncReceive: &syncrecv.Config{MaxRecords: 100, Witnesses: witnessKeys(t, 1, w1)}})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		l2 := &syncLab{fixture: &fixture{t: t, core: l.core, srv: ts}, clock: l.clock}
		g := l2.call("GET", "/v1/sync/streams/lab", writerA, nil).is(t, 200, "")
		conforms(t, "streamState", g.raw)
		w := witnessOf(t, g)
		if w["status"] != "failing" || w["checked"] != float64(4) || w["total"] != float64(4) || w["failing_count"] != float64(2) {
			t.Fatalf("%s", g.raw)
		}
		fails, _ := w["failing"].([]any)
		if len(fails) != 2 || fails[0].(map[string]any)["size"] != float64(30) || fails[1].(map[string]any)["size"] != float64(20) ||
			fails[0].(map[string]any)["kind"] != "checkpoint" {
			t.Fatalf("%s", g.raw)
		}
		if st := l2.readyz().SyncReceive.Witness; st == nil || st.StoredFailing != 2 {
			t.Fatalf("%+v", st)
		}
		// Reported, not deleted; the rows are as they were, and the first receiver still serves the stream as it did.
		if cps, _ := l.rd().SyncCheckpoints(context.Background(), "lab", -1, 1000); len(cps) != 4 {
			t.Fatalf("%d checkpoints", len(cps))
		}
		// A later good checkpoint is accepted and the repeat read does not verify the old ones again.
		l2.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": src.cosigned(50, w1)}).is(t, 200, "")
		g = l2.call("GET", "/v1/sync/streams/lab", writerA, nil).is(t, 200, "")
		if w := witnessOf(t, g); w["total"] != float64(5) || w["failing_count"] != float64(2) || w["status"] != "failing" {
			t.Fatalf("%s", g.raw)
		}
		// Unknown stream and a stranger keep their answers.
		l2.call("GET", "/v1/sync/streams/lab", "someone/else", nil).is(t, 403, "")
	})
}

// A stream that holds no checkpoint reports none; all-good reports verified.
func TestSyncWitnessStateOfAnEmptyStream(t *testing.T) {
	w1 := newWitness(t, "w1")
	l := newStreamLab(t, "", &syncrecv.Config{MaxRecords: 100, Witnesses: witnessKeys(t, 1, w1)})
	src := newSender(t, "lab-log").grow(5, "lab")
	l.register("lab", src, store.SyncBindingNone, nil).is(t, 201, "")
	g := l.call("GET", "/v1/sync/streams/lab", writerA, nil).is(t, 200, "")
	conforms(t, "streamState", g.raw)
	if w := witnessOf(t, g); w["status"] != "none" || w["total"] != float64(0) {
		t.Fatalf("%s", g.raw)
	}
}

// A stream with more unverified notes than the per-read budget is partial until enough reads have checked them all; a failing
// note found along the way turns it to failing at once, and nothing is checked twice.
func TestSyncWitnessRecheckBudgetAndPartial(t *testing.T) {
	defer server.SetWitnessRecheckBudget(2)()
	w1 := newWitness(t, "w1")
	l := newStreamLab(t, "", nil) // no keys: everything is stored as sent
	src := newSender(t, "lab-log").grow(60, "lab")
	l.register("lab", src, store.SyncBindingNone, nil).is(t, 201, "")
	l.push("lab", src.batch("lab", 0, 60, 0)).is(t, 200, "")
	for _, n := range []int{10, 20, 30, 40, 50} {
		l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": src.cosigned(n, w1)}).is(t, 200, "")
	}
	srv, err := server.New(context.Background(), server.Options{Store: l.core.Store, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
		Providers: l.core.Config.Providers, Version: "test", Log: quiet, SyncAdmins: []string{adminTok},
		SyncReceive: &syncrecv.Config{MaxRecords: 100, Witnesses: witnessKeys(t, 1, w1)}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	l2 := &syncLab{fixture: &fixture{t: t, core: l.core, srv: ts}, clock: l.clock}
	read := func() map[string]any {
		g := l2.call("GET", "/v1/sync/streams/lab", writerA, nil).is(t, 200, "")
		conforms(t, "streamState", g.raw)
		return witnessOf(t, g)
	}
	for i, want := range []float64{2, 4, 5} {
		w := read()
		wantStatus := "partial"
		if want == 5 {
			wantStatus = "verified"
		}
		if w["checked"] != want || w["total"] != float64(5) || w["status"] != wantStatus || w["failing_count"] != float64(0) {
			t.Fatalf("read %d: %v", i+1, w)
		}
	}
	if w := read(); w["checked"] != float64(5) || w["status"] != "verified" {
		t.Fatalf("a settled stream stays verified: %v", w)
	}
	// Three new unverified notes, a failing one among them and one left over by the budget: failing wins over partial.
	l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": src.cosigned(53, w1)}).is(t, 200, "")
	l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": src.checkpoint(55)}).is(t, 200, "")
	l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": src.cosigned(60, w1)}).is(t, 200, "")
	// Newest first: sizes 60 (good) and 55 (never cosigned) are the two the budget reaches; 53 and the five before it are not
	// all checked, and the five before were checked already.
	if w := read(); w["total"] != float64(8) || w["checked"] != float64(7) || w["status"] != "failing" || w["failing_count"] != float64(1) {
		t.Fatalf("%v", w)
	}
	if w := read(); w["checked"] != float64(8) || w["status"] != "failing" {
		t.Fatalf("%v", w)
	}
}

// A checkpoint of a stream with no binding that contradicts the held records marks the stream diverged whether or not it is
// cosigned: the witness refusal never hides a divergence. A checkpoint that matches the records and lacks cosignatures is
// still refused for it.
func TestSyncWitnessRefusalDoesNotHideDivergence(t *testing.T) {
	w1 := newWitness(t, "w1")
	l := newStreamLab(t, "", &syncrecv.Config{MaxRecords: 100, Witnesses: witnessKeys(t, 1, w1)})
	src := newSender(t, "lab-log").grow(20, "lab")
	l.register("lab", src, store.SyncBindingNone, nil).is(t, 201, "")
	l.push("lab", src.batch("lab", 0, 20, 0)).is(t, 200, "")
	post := func(note string) syncAnswer {
		return l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": note})
	}
	post(src.checkpoint(10)).is(t, 409, "witness-unverified")
	if l.stream("lab").Diverged {
		t.Fatal("a checkpoint that matches the records diverged the stream")
	}
	// The same key signs another chain's root, with no cosignature.
	other := newSender(t, "lab-log")
	other.signer, other.vkey = src.signer, src.vkey
	other.grow(20, "other")
	post(other.checkpoint(10)).is(t, 409, "diverged")
	if !l.stream("lab").Diverged {
		t.Fatal("the stream is not marked diverged")
	}
	if st, _ := l.rd().SyncCheckpoints(context.Background(), "lab", -1, 1000); len(st) != 0 {
		t.Fatal("something was stored")
	}
	post(src.cosigned(10, w1)).is(t, 409, "diverged")
}
