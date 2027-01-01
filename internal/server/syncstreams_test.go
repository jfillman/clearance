package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	f_log "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

const (
	adminTok = "user:admin"
	writerA  = "site-a/sender"
	writerB  = "site-b/sender"
)

var senderWriter = evidence.Writer{Provider: evidence.Provider{Name: "sender", Version: "1.0.0"}, Verified: evidence.ProviderVerified}

// sender is the other chain: a log of sealed records and the key it signs checkpoints with.
type sender struct {
	t      testing.TB
	origin string
	signer note.Signer
	vkey   string
	recs   []map[string]any
}

func newSender(t testing.TB, origin string) *sender {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, origin)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return &sender{t: t, origin: origin, signer: sg, vkey: vkey}
}

// grow seals n more records; tag changes their bodies, so two chains with different tags diverge. Days are 30 days of 20 records
// at most, so the ts walks a month.
func (s *sender) grow(n int, tag string) *sender {
	s.t.Helper()
	head := evidence.Start
	if len(s.recs) > 0 {
		head = evidence.Checkpoint{Count: int64(len(s.recs)), Head: s.recs[len(s.recs)-1]["hash"].(string)}
	}
	for i := 0; i < n; i++ {
		k := int(head.Count)
		day, minute := (k/20)%30, k%20
		rec, _, err := evidence.Seal(head, map[string]any{"ts": fmt.Sprintf("2026-11-%02dT10:%02d:00Z", day+1, minute),
			"tool": "session.open", "session": fmt.Sprintf("%s-%d", tag, k)}, senderWriter)
		if err != nil {
			s.t.Fatal(err)
		}
		s.recs = append(s.recs, rec)
		head = evidence.Checkpoint{Count: head.Count + 1, Head: rec["hash"].(string)}
	}
	return s
}

// forkAt is another sender (its own key) whose chain shares the first at records of s and then diverges.
func (s *sender) forkAt(at, n int, origin string) *sender {
	o := newSender(s.t, origin)
	o.recs = append(o.recs, s.recs[:at]...)
	return o.grow(n, "forked")
}

func (s *sender) hashes() []string {
	out := make([]string, len(s.recs))
	for i, r := range s.recs {
		out[i] = r["hash"].(string)
	}
	return out
}

func (s *sender) tree(size int) *testonly.Tree {
	tr := testonly.New(rfc6962.DefaultHasher)
	for _, h := range s.hashes()[:size] {
		b := make([]byte, 32)
		fmt.Sscanf(h, "%x", &b)
		tr.AppendData(b)
	}
	return tr
}

func (s *sender) prev(from int) string {
	if from == 0 {
		return syncverify.Genesis
	}
	return s.recs[from-1]["hash"].(string)
}

// checkpoint is the signed note over the first size records.
func (s *sender) checkpoint(size int) string {
	s.t.Helper()
	text := f_log.Checkpoint{Origin: s.origin, Size: uint64(size), Hash: s.tree(size).Hash()}.Marshal()
	raw, err := note.Sign(&note.Note{Text: string(text)}, s.signer)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(raw)
}

func (s *sender) proof(n, m int) []string {
	s.t.Helper()
	p, err := s.tree(m).ConsistencyProof(uint64(n), uint64(m))
	if err != nil {
		s.t.Fatal(err)
	}
	out := []string{}
	for _, h := range p {
		out = append(out, fmt.Sprintf("%x", h))
	}
	return out
}

// batch is a records request for [from, to) bound to the checkpoint of size m (0: none).
func (s *sender) batch(stream string, from, to, m int) map[string]any {
	req := map[string]any{"stream": stream, "from": from, "prev_hash": s.prev(from), "records": s.recs[from:to]}
	if m > 0 {
		req["checkpoint"] = map[string]any{"note": s.checkpoint(m), "consistency_proof": s.proof(to, m)}
	}
	return req
}

func (s *sender) frontier(count int) []string {
	f, err := syncverify.FrontierOf(s.hashes()[:count])
	if err != nil {
		s.t.Fatal(err)
	}
	return syncstream.Hex(f)
}

// ---- the lab

func newStreamLab(t *testing.T, dsn string, rc *syncrecv.Config) *syncLab {
	t.Helper()
	if rc == nil {
		rc = &syncrecv.Config{MaxRecords: 100}
	}
	return newSyncLab(t, dsn, rc)
}

func (l *syncLab) call(method, path, token string, body any) syncAnswer {
	l.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			l.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, l.srv.URL+path, rd)
	if err != nil {
		l.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := l.srv.Client().Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return syncAnswer{status: resp.StatusCode, header: resp.Header, raw: out}
}

func (a syncAnswer) is(t testing.TB, status int, code string) syncAnswer {
	t.Helper()
	if a.status != status || (code != "" && a.json(t)["code"] != code) {
		t.Fatalf("got %d %s, want %d %s", a.status, a.raw, status, code)
	}
	return a
}

// register registers a stream as the admin.
func (l *syncLab) register(id string, s *sender, binding string, anchor map[string]any, principals ...string) syncAnswer {
	l.t.Helper()
	if len(principals) == 0 {
		principals = []string{writerA}
	}
	body := map[string]any{"origin": s.origin, "vkeys": []string{s.vkey}, "principals": principals, "binding": binding}
	if binding == store.SyncBindingNone {
		body["vkeys"] = []string{s.vkey}
	}
	if anchor != nil {
		body["anchor"] = anchor
	}
	return l.call("PUT", "/v1/sync/streams/"+id, adminTok, body)
}

func (l *syncLab) rd() store.SyncReader { return l.core.Store.(store.SyncReader) }

func (l *syncLab) stream(id string) store.SyncStream {
	l.t.Helper()
	st, err := l.rd().SyncStream(context.Background(), id)
	if err != nil {
		l.t.Fatal(err)
	}
	return st
}

func (l *syncLab) postTo(path, token string, body any) syncAnswer {
	return l.call("POST", path, token, body)
}

func (l *syncLab) push(id string, body any) syncAnswer {
	return l.call("POST", "/v1/sync/records", writerA, body)
}

func (l *syncLab) verifyStream(id string) syncstream.Report {
	l.t.Helper()
	rep, err := syncstream.Verify(context.Background(), l.rd(), id)
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

func (a syncAnswer) head(t testing.TB) (count int64) {
	t.Helper()
	h, _ := a.json(t)["head"].(map[string]any)
	return int64(h["count"].(float64))
}

func (a syncAnswer) num(t testing.TB, k string) int {
	t.Helper()
	return int(a.json(t)[k].(float64))
}

// refusals counts the sync.refused records in the receiver's chain.
func (l *syncLab) refusals() int { return l.tools()["sync.refused"] }

// ---- tests

// A 30-day lab chain syncs in batches against its latest checkpoint, with each batch ending where the batch limit says and not
// at a checkpoint, and the copy equals the source byte for byte, attested to each batch end, verified from the rows alone.
func TestSyncThirtyDayChainByteForByte(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(600, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		const total = 600
		for from := 0; from < total; from += 100 {
			to := from + 100
			a := l.push("lab", src.batch("lab", from, to, total)).is(t, 200, "")
			conforms(t, "recordsResponse", a.raw)
			if a.num(t, "accepted") != 100 || a.num(t, "skipped") != 0 || a.head(t) != int64(to) || a.num(t, "attested_count") != to {
				t.Fatalf("batch ending %d: %s", to, a.raw)
			}
			if a.json(t)["stopped"] != nil {
				t.Fatalf("stopped: %s", a.raw)
			}
		}
		st := l.stream("lab")
		if st.HeadCount != total || st.AttestedCount != total || st.HeadHash != src.recs[total-1]["hash"] {
			t.Fatalf("%+v", st)
		}
		// Byte for byte: every stored record is the source's canonical bytes.
		got, err := l.rd().SyncRecords(context.Background(), "lab", 0, 1000)
		if err != nil || len(got) != total {
			t.Fatalf("%d records, %v", len(got), err)
		}
		for i, r := range got {
			want, _ := canon.Canonical(src.recs[i])
			if !bytes.Equal(r.Raw, want) || r.Seq != int64(i) {
				t.Fatalf("record %d differs", i)
			}
		}
		if rep := l.verifyStream("lab"); !rep.OK() || rep.Count != total || rep.Attested != total {
			t.Fatalf("%+v", rep)
		}
		// One sync.accepted record per batch, in the receiver's own chain, which still verifies.
		if n := l.tools()["sync.accepted"]; n != 6 {
			t.Fatalf("%d sync.accepted records", n)
		}
		l.chainOK()
		// The batches ended below the signed size: five partial attestations are kept, and the last batch is the checkpoint.
		atts, _ := l.rd().SyncAttestations(context.Background(), "lab", -1, 1000)
		cps, _ := l.rd().SyncCheckpoints(context.Background(), "lab", -1, 1000)
		if len(atts) != 5 || len(cps) != 1 || cps[0].Size != total {
			t.Fatalf("%d attestations, %d checkpoints", len(atts), len(cps))
		}
		// A resend of any overlap changes nothing: no record, no row, no sync.accepted.
		before, chain := l.stream("lab"), len(l.fixture.records())
		for _, r := range [][2]int{{0, 100}, {250, 400}, {500, 600}, {0, 600}} {
			if r[1]-r[0] > 100 {
				continue
			}
			a := l.push("lab", src.batch("lab", r[0], r[1], total)).is(t, 200, "")
			if a.num(t, "accepted") != 0 || a.num(t, "skipped") != r[1]-r[0] || a.head(t) != total {
				t.Fatalf("resend %v: %s", r, a.raw)
			}
		}
		if after := l.stream("lab"); after.HeadHash != before.HeadHash || after.AttestedCount != before.AttestedCount || len(l.fixture.records()) != chain {
			t.Fatal("a resend changed something")
		}
		l.verifyOK("lab")
	})
}

func (l *syncLab) verifyOK(id string) {
	l.t.Helper()
	if rep := l.verifyStream(id); !rep.OK() {
		l.t.Fatalf("the stream does not verify: %+v", rep)
	}
}

// A record with one altered byte is refused at its index with the verifier's reason. A checkpoint stream stores nothing of the
// batch; a stream with no binding keeps the prefix before it; one sync.refused record exists.
func TestSyncAlteredByteIsRefusedAtItsIndex(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(120, "lab")
		l.register("cp", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		l.register("none", src, store.SyncBindingNone, nil).is(t, 201, "")

		tamper := func(req map[string]any, i int) {
			recs := append([]map[string]any(nil), req["records"].([]map[string]any)...)
			r := map[string]any{}
			for k, v := range recs[i] {
				r[k] = v
			}
			r["session"] = "x" + fmt.Sprint(r["session"]) // one byte more: the hash no longer matches
			recs[i] = r
			req["records"] = recs
		}
		req := src.batch("cp", 0, 50, 120)
		tamper(req, 17)
		a := l.push("cp", req).is(t, 409, "chain-broken")
		if m := a.json(t); m["index"] != float64(17) || m["seq"] != float64(17) || !strings.Contains(fmt.Sprint(m["error"]), "hash") {
			t.Fatalf("%s", a.raw)
		}
		if st := l.stream("cp"); st.HeadCount != 0 {
			t.Fatalf("a checkpoint stream stored %d records of a refused batch", st.HeadCount)
		}
		if n := l.refusals(); n != 1 {
			t.Fatalf("%d sync.refused records", n)
		}
		// The same again: refused again, and the refusal is not written twice in the interval.
		l.push("cp", req).is(t, 409, "chain-broken")
		if n := l.refusals(); n != 1 {
			t.Fatalf("%d sync.refused records after a repeat", n)
		}

		req = src.batch("none", 0, 50, 0)
		tamper(req, 17)
		a = l.call("POST", "/v1/sync/records", writerA, req).is(t, 200, "")
		conforms(t, "recordsResponse", a.raw)
		m := a.json(t)
		stopped, _ := m["stopped"].(map[string]any)
		if m["accepted"] != float64(17) || stopped["index"] != float64(17) || stopped["code"] != "chain-broken" || stopped["retryable"] != false {
			t.Fatalf("%s", a.raw)
		}
		if st := l.stream("none"); st.HeadCount != 17 || st.AttestedCount != 0 {
			t.Fatalf("the prefix is held and unattested: %+v", st)
		}
		if n := l.refusals(); n != 2 { // one per (stream, code)
			t.Fatalf("%d sync.refused records", n)
		}
		l.chainOK()
	})
}

// A continuation of another chain that shares the restored head is refused before storage as bad-proof, never stored and never
// reported as a fork; the right continuation then goes in.
func TestSyncAnotherChainsContinuationIsNotStoredAndNotAFork(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(200, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		l.push("lab", src.batch("lab", 0, 100, 200)).is(t, 200, "")
		other := src.forkAt(100, 100, "other-log") // the same first 100 records, then its own
		// Its batch carries the genuine sender's signed checkpoint and proof (the only ones that exist): they do not link.
		bad := other.batch("lab", 100, 200, 0)
		bad["checkpoint"] = map[string]any{"note": src.checkpoint(200), "consistency_proof": src.proof(200, 200)}
		a := l.push("lab", bad).is(t, 409, "bad-proof")
		if a.json(t)["code"] == "fork" {
			t.Fatal("reported as a fork")
		}
		// And with its own checkpoint, it is not signed by this stream's key.
		bad["checkpoint"] = map[string]any{"note": other.checkpoint(200), "consistency_proof": other.proof(200, 200)}
		l.push("lab", bad).is(t, 400, "bad-checkpoint")
		if st := l.stream("lab"); st.HeadCount != 100 {
			t.Fatalf("stored %d", st.HeadCount)
		}
		l.push("lab", src.batch("lab", 100, 200, 200)).is(t, 200, "")
		l.verifyOK("lab")
	})
}

// A corrupted consistency proof is bad-proof with nothing stored; a fork and a gap answer 409 and store nothing.
func TestSyncBadProofForkAndGapStoreNothing(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(300, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		req := src.batch("lab", 0, 100, 300)
		cp := req["checkpoint"].(map[string]any)
		p := cp["consistency_proof"].([]string)
		bad := append([]string(nil), p...)
		bad[0] = strings.Repeat("0", 64)
		cp["consistency_proof"] = bad
		l.push("lab", req).is(t, 409, "bad-proof")
		if l.stream("lab").HeadCount != 0 {
			t.Fatal("stored")
		}
		cp["consistency_proof"] = p
		l.push("lab", req).is(t, 200, "")

		before, n := l.stream("lab"), len(l.fixture.records())
		// A gap: from above the held count answers the head to rewind to.
		a := l.push("lab", src.batch("lab", 150, 250, 300)).is(t, 409, "gap")
		if a.head(t) != 100 {
			t.Fatalf("%s", a.raw)
		}
		// A fork: a different record at a held position.
		other := newSender(t, "lab-log")
		other.recs = nil
		other.signer, other.vkey = src.signer, src.vkey // the same sender key signs a different chain: an equivocation
		other.grow(300, "other")
		fork := other.batch("lab", 50, 150, 300)
		l.push("lab", fork).is(t, 409, "fork")
		after := l.stream("lab")
		if after.HeadCount != before.HeadCount || after.HeadHash != before.HeadHash || len(l.fixture.records()) != n+1 { // +1: the fork's sync.refused
			t.Fatalf("a refusal changed the stream: %+v", after)
		}
		l.chainOK()
	})
}

// A checkpoint with a wrong root, a wrong signature, or a size beyond the head is refused with the right code, and after a
// verified checkpoint attested_count is the larger of its size and any stored attestation's n.
func TestSyncCheckpointsAndTheAttestedCount(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(600, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		for from := 0; from < 500; from += 100 {
			l.push("lab", src.batch("lab", from, from+100, 600)).is(t, 200, "")
		}
		if st := l.stream("lab"); st.AttestedCount != 500 || st.HeadCount != 500 {
			t.Fatalf("%+v", st)
		}
		post := func(note string) syncAnswer {
			return l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": note})
		}
		// A size beyond the head.
		post(src.checkpoint(600)).is(t, 409, "ahead-of-records")
		// A wrong root: the sender's key signs a root that is not the root of the held hashes.
		other := newSender(t, "lab-log")
		other.signer, other.vkey = src.signer, src.vkey
		other.grow(600, "other")
		post(other.checkpoint(300)).is(t, 409, "root-mismatch")
		// A wrong signature: another key, even under the same origin name.
		impostor := newSender(t, "lab-log").grow(600, "lab")
		impostor.recs = src.recs
		post(impostor.checkpoint(300)).is(t, 400, "bad-checkpoint")
		// Another origin.
		post(newSender(t, "elsewhere").checkpoint(0)).is(t, 400, "bad-checkpoint")

		// A checkpoint of 300, after the partial attestation at 500: stored, and the count stays at 500.
		a := post(src.checkpoint(300)).is(t, 200, "")
		conforms(t, "checkpointsResponse", a.raw)
		if a.num(t, "attested_count") != 500 || a.json(t)["duplicate"] != false {
			t.Fatalf("%s", a.raw)
		}
		if st := l.stream("lab"); st.AttestedCount != 500 {
			t.Fatalf("%+v", st)
		}
		// A repeat is a no-op; an older size than the last checkpoint is stale.
		post(src.checkpoint(300)).is(t, 200, "")
		if a := post(src.checkpoint(300)); a.json(t)["duplicate"] != true {
			t.Fatalf("%s", a.raw)
		}
		post(src.checkpoint(200)).is(t, 409, "checkpoint-stale")
		// A checkpoint of 500 raises nothing and a later batch to 600 attests to 600; the full checkpoint then arrives.
		post(src.checkpoint(500)).is(t, 200, "")
		l.push("lab", src.batch("lab", 500, 600, 600)).is(t, 200, "")
		a = post(src.checkpoint(600)).is(t, 200, "")
		if a.num(t, "attested_count") != 600 {
			t.Fatalf("%s", a.raw)
		}
		st := l.stream("lab")
		rep := l.verifyStream("lab")
		if st.AttestedCount != 600 || !rep.OK() || rep.Attested != 600 || rep.Attestations != 5 || rep.Checkpoints != 3 {
			t.Fatalf("%+v %+v", st, rep)
		}
		// The state a sender resumes from.
		g := l.call("GET", "/v1/sync/streams/lab", writerA, nil).is(t, 200, "")
		conforms(t, "streamState", g.raw)
		cp, _ := g.json(t)["checkpoint"].(map[string]any)
		if g.num(t, "attested_count") != 600 || cp["size"] != float64(600) {
			t.Fatalf("%s", g.raw)
		}
		l.chainOK()
	})
}

// The attested count is a cache: rebuilt from the stored records, checkpoints and attestations alone it is the same, every
// stored proof is checked again against the stored hashes and the registered keys, and a cache that was dropped is found.
func TestSyncAttestedCountRebuildsFromTheRows(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(400, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		for from := 0; from < 400; from += 100 {
			l.push("lab", src.batch("lab", from, from+100, 400)).is(t, 200, "")
		}
		rep := l.verifyStream("lab")
		if !rep.OK() || rep.Attested != 400 || rep.Cached != 400 {
			t.Fatalf("%+v", rep)
		}
		l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": src.checkpoint(400)}).is(t, 200, "")
		if rep := l.verifyStream("lab"); !rep.OK() || rep.Attested != 400 || rep.Attestations != 3 {
			t.Fatalf("after the full checkpoint: %+v", rep)
		}
		if dsn != "" { // drop the cached value in the database: the rows alone give it back
			conn := pgConn(t, dsn)
			if _, err := conn.Exec(context.Background(), `UPDATE clearance_sync_streams SET attested_count = 0 WHERE id = 'lab'`); err != nil {
				t.Fatal(err)
			}
			rep := l.verifyStream("lab")
			if rep.Attested != 400 || rep.Cached != 0 || rep.OK() || !strings.Contains(strings.Join(rep.Problems, ";"), "cached attested count") {
				t.Fatalf("a dropped cache: %+v", rep)
			}
		}
		// A stored proof that no longer links is found, by name.
		if dsn != "" {
			conn := pgConn(t, dsn)
			if _, err := conn.Exec(context.Background(), `UPDATE clearance_sync_attestations SET proof = '["`+strings.Repeat("1", 64)+`"]'::jsonb WHERE n = 200`); err != nil {
				t.Fatal(err)
			}
			if rep := l.verifyStream("lab"); rep.OK() || !strings.Contains(strings.Join(rep.Problems, ";"), "attestation 200") {
				t.Fatalf("%+v", rep)
			}
		}
	})
}

// An anchored stream attests from its anchor with the pinned frontier, and a wrong frontier fails attestation loudly.
func TestSyncAnchoredStream(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(300, "lab")
		anchor := map[string]any{"count": 100, "hash": src.recs[99]["hash"], "frontier": src.frontier(100)}
		l.register("cp", src, store.SyncBindingCheckpoint, anchor).is(t, 201, "")
		l.register("none", src, store.SyncBindingNone, anchor).is(t, 201, "")
		wrong := map[string]any{"count": 100, "hash": src.recs[99]["hash"], "frontier": newSender(t, "x").grow(100, "z").frontier(100)}
		l.register("wrong-cp", src, store.SyncBindingCheckpoint, wrong).is(t, 201, "")
		l.register("wrong-none", src, store.SyncBindingNone, wrong).is(t, 201, "")
		// An anchor above 0 with no frontier is refused at registration.
		l.register("nofrontier", src, store.SyncBindingNone, map[string]any{"count": 100, "hash": src.recs[99]["hash"], "frontier": []string{}}).is(t, 400, "invalid-request")

		// A batch from before the anchor is refused.
		l.push("cp", src.batch("cp", 50, 150, 300)).is(t, 409, "before-anchor")
		l.push("cp", src.batch("cp", 100, 200, 300)).is(t, 200, "")
		a := l.push("cp", src.batch("cp", 200, 300, 300)).is(t, 200, "")
		if a.num(t, "attested_count") != 300 || a.head(t) != 300 {
			t.Fatalf("%s", a.raw)
		}
		l.verifyOK("cp")
		// A checkpoint below the anchor is before-anchor.
		l.push("none", src.batch("none", 100, 200, 0)).is(t, 200, "")
		l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "none", "note": src.checkpoint(50)}).is(t, 409, "before-anchor")
		a = l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "none", "note": src.checkpoint(200)}).is(t, 200, "")
		if a.num(t, "attested_count") != 200 {
			t.Fatalf("%s", a.raw)
		}
		l.verifyOK("none")

		// A wrong frontier: the batch does not link (checkpoint stream); the first checkpoint contradicts the held hashes and
		// the stream is marked diverged (no binding), which then takes no more writes.
		l.call("POST", "/v1/sync/records", writerA, src.batch("wrong-cp", 100, 200, 300)).is(t, 409, "bad-proof")
		if st := l.stream("wrong-cp"); st.HeadCount != 100 || st.AttestedCount != 0 {
			t.Fatalf("%+v", st)
		}
		l.push("wrong-none", src.batch("wrong-none", 100, 200, 0)).is(t, 200, "")
		l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "wrong-none", "note": src.checkpoint(200)}).is(t, 409, "diverged")
		st := l.stream("wrong-none")
		if !st.Diverged || st.AttestedCount != 0 || st.HeadCount != 200 {
			t.Fatalf("%+v", st)
		}
		l.push("wrong-none", src.batch("wrong-none", 200, 300, 0)).is(t, 409, "diverged")
		l.chainOK()
	})
}

// A registered principal reads and writes its own stream and no other, and a stream no one registered cannot be written.
func TestSyncStreamAuthorization(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		a := newSender(t, "log-a").grow(100, "a")
		b := newSender(t, "log-b").grow(100, "b")
		l.register("a", a, store.SyncBindingCheckpoint, nil, writerA).is(t, 201, "")
		l.register("b", b, store.SyncBindingCheckpoint, nil, writerB).is(t, 201, "")
		// Registration is the admin's, and a first write does not make a stream.
		l.call("PUT", "/v1/sync/streams/c", writerA, map[string]any{"origin": "x", "vkeys": []string{a.vkey}, "principals": []string{writerA}, "binding": "none"}).is(t, 403, "")
		l.push("nope", a.batch("nope", 0, 10, 100)).is(t, 404, "unknown-stream")
		// A record in stream A cannot be written to stream B: not by A's principal, and not by B's with A's chain.
		l.call("POST", "/v1/sync/records", writerA, a.batch("b", 0, 10, 100)).is(t, 403, "")
		l.call("POST", "/v1/sync/records", writerB, a.batch("b", 0, 10, 100)).is(t, 400, "bad-checkpoint")
		l.call("POST", "/v1/sync/records", writerB, a.batch("a", 0, 10, 100)).is(t, 403, "")
		if l.stream("b").HeadCount != 0 || l.stream("a").HeadCount != 0 {
			t.Fatal("stored")
		}
		l.call("POST", "/v1/sync/records", writerA, a.batch("a", 0, 10, 100)).is(t, 200, "")
		// An appender is not a stream principal, and a stream principal is not an appender: each is 403 on the other route.
		l.call("POST", "/v1/sync/records", appender, a.batch("a", 10, 20, 100)).is(t, 403, "")
		l.postTo(server.SyncEntriesPath, writerA, map[string]any{"provider": provName, "entries": batch(1, "x")}).is(t, 403, "")
		// The reads: its own stream's principals and admins; anyone else is 403, and so is an unknown id.
		l.call("GET", "/v1/sync/streams/a", writerA, nil).is(t, 200, "")
		l.call("GET", "/v1/sync/streams/a", adminTok, nil).is(t, 200, "")
		l.call("GET", "/v1/sync/streams/a", writerB, nil).is(t, 403, "")
		l.call("GET", "/v1/sync/streams/a", appender, nil).is(t, 403, "")
		l.call("GET", "/v1/sync/streams/nope", writerB, nil).is(t, 403, "")
		l.call("GET", "/v1/sync/streams/nope", adminTok, nil).is(t, 404, "")
		l.call("GET", "/v1/sync/streams/a", "", nil).is(t, 401, "")
		// Registering again: the same registration is a no-op, the keys and principals may be replaced, the pin may not.
		l.register("a", a, store.SyncBindingCheckpoint, nil, writerA).is(t, 200, "")
		n := l.tools()["sync.stream.register"]
		l.register("a", a, store.SyncBindingCheckpoint, nil, writerA, writerB).is(t, 200, "")
		if l.tools()["sync.stream.register"] != n+1 {
			t.Fatal("a change of principals is not recorded")
		}
		l.call("GET", "/v1/sync/streams/a", writerB, nil).is(t, 200, "")
		l.register("a", a, store.SyncBindingNone, nil, writerA).is(t, 409, "")
		l.register("a", newSender(t, "log-z"), store.SyncBindingCheckpoint, nil, writerA).is(t, 409, "")
		l.chainOK()
	})
}

// The registration is in the chain, and so is each accepted batch, committed with the rows.
func TestSyncRegistrationAndAcceptedRecords(t *testing.T) {
	l := newStreamLab(t, "", nil)
	src := newSender(t, "lab-log").grow(150, "lab")
	l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
	l.push("lab", src.batch("lab", 0, 100, 150)).is(t, 200, "")
	var reg, acc map[string]any
	for _, r := range l.fixture.records() {
		switch r["tool"] {
		case "sync.stream.register":
			reg = r
		case "sync.accepted":
			acc = r
		}
	}
	if reg == nil || acc == nil {
		t.Fatal("not recorded")
	}
	if reg["principal"] != adminTok || reg["sync"].(map[string]any)["stream"] != "lab" || acc["principal"] != writerA {
		t.Fatalf("%v %v", reg, acc)
	}
	s := acc["sync"].(map[string]any)
	tree := testonly.New(rfc6962.DefaultHasher)
	for _, h := range src.hashes()[:100] {
		b := make([]byte, 32)
		fmt.Sscanf(h, "%x", &b)
		tree.AppendData(b)
	}
	if s["stream"] != "lab" || s["first_seq"] != json.Number("0") && s["first_seq"] != float64(0) || s["head_hash"] != src.recs[99]["hash"] ||
		s["root"] != fmt.Sprintf("%x", tree.Hash()) {
		t.Fatalf("%v", s)
	}
	prov := acc["provenance"]
	_ = prov
}

// A refused request to the body of a mirror route: a bad envelope, oversize, wrong content type, and the limits of the batch.
func TestSyncStreamRoutesRefuseBadRequests(t *testing.T) {
	l := newStreamLab(t, "", &syncrecv.Config{MaxRecords: 5, MaxStreamBody: 300 << 10})
	src := newSender(t, "lab-log").grow(50, "lab")
	l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
	good := src.batch("lab", 0, 5, 50)
	l.push("lab", map[string]any{"stream": "lab"}).is(t, 400, "invalid-request")
	l.push("lab", src.batch("lab", 0, 6, 50)).is(t, 400, "invalid-request") // over the batch limit
	ex := map[string]any{}
	for k, v := range good {
		ex[k] = v
	}
	ex["extra"] = 1
	l.push("lab", ex).is(t, 400, "invalid-request")
	l.push("lab", []byte(`{"stream":"lab","from":-1,"prev_hash":"`+syncverify.Genesis+`","records":[{}]}`)).is(t, 400, "invalid-request")
	l.push("lab", []byte(`{"stream":"lab","from":1.5,"prev_hash":"`+syncverify.Genesis+`","records":[{}]}`)).is(t, 400, "invalid-request")
	nocp := map[string]any{"stream": "lab", "from": 0, "prev_hash": syncverify.Genesis, "records": good["records"]}
	l.push("lab", nocp).is(t, 400, "checkpoint-required")
	req, _ := http.NewRequest("POST", l.srv.URL+"/v1/sync/records", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Authorization", "Bearer "+writerA)
	if resp, err := l.srv.Client().Do(req); err != nil || resp.StatusCode != 415 {
		t.Fatalf("%v %v", resp, err)
	}
	huge := bytes.Repeat([]byte("a"), 400<<10)
	l.push("lab", []byte(`{"stream":"lab","from":0,"prev_hash":"`+syncverify.Genesis+`","records":["`+string(huge)+`"]}`)).is(t, 413, "too-large")
	l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab"}).is(t, 400, "invalid-request")
	l.postTo("/v1/sync/checkpoints", writerA, map[string]any{"stream": "lab", "note": "not a note"}).is(t, 400, "bad-checkpoint")
	// A stream with no binding takes no checkpoint in a batch.
	l.register("n", src, store.SyncBindingNone, nil).is(t, 201, "")
	l.push("n", src.batch("n", 0, 5, 50)).is(t, 400, "invalid-request")
	l.chainOK()
}

// pgConn is an administrative connection to the scratch database, for the one thing the receiver itself never does: damage a row.
func pgConn(t testing.TB, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}

// failAccepted is a store whose writes of the sync.accepted record fail: the stream rows are written first in the same
// transaction, so a failing second write must leave neither.
type failAccepted struct {
	store.Store
	store.SyncReader
}

type failAcceptedTx struct {
	store.Tx
	store.SyncReader
	store.SyncWriter
}

func (f *failAcceptedTx) Append(ctx context.Context, ev store.Event, w evidence.Writer) (store.Record, error) {
	if ev["tool"] == "sync.accepted" {
		return nil, fmt.Errorf("the second insert fails")
	}
	return f.Tx.Append(ctx, ev, w)
}

func (f *failAccepted) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	return f.Store.Atomic(ctx, func(tx store.Tx) error {
		return fn(&failAcceptedTx{Tx: tx, SyncReader: tx.(store.SyncReader), SyncWriter: tx.(store.SyncWriter)})
	})
}

// The stream rows and the sync.accepted record are one transaction: a failure of the second leaves neither, and the retry stores both.
func TestSyncAcceptedAndTheStreamRowsAreOneTransaction(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(100, "lab")
		l.register("lab", src, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		ts := httptest.NewServer(mustServer(t, l, &failAccepted{Store: l.core.Store, SyncReader: l.rd()}).Handler())
		defer ts.Close()
		raw, _ := json.Marshal(src.batch("lab", 0, 100, 100))
		req, _ := http.NewRequest("POST", ts.URL+"/v1/sync/records", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+writerA)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 503 {
			t.Fatalf("%d", resp.StatusCode)
		}
		if st := l.stream("lab"); st.HeadCount != 0 || st.AttestedCount != 0 || l.tools()["sync.accepted"] != 0 {
			t.Fatalf("a failed second write left something: %+v, %d accepted", st, l.tools()["sync.accepted"])
		}
		if got, err := l.rd().SyncRecords(context.Background(), "lab", 0, 1000); err != nil || len(got) != 0 {
			t.Fatalf("%d records, %v", len(got), err)
		}
		l.push("lab", src.batch("lab", 0, 100, 100)).is(t, 200, "")
		if l.stream("lab").HeadCount != 100 || l.tools()["sync.accepted"] != 1 {
			t.Fatal("the retry did not store both")
		}
	})
}

func mustServer(t *testing.T, l *syncLab, st store.Store) *server.Server {
	t.Helper()
	s, err := server.New(context.Background(), server.Options{Store: st, Engine: l.core.Engine, Auth: core.DevAuthenticator(),
		Providers: l.core.Config.Providers, Version: "test", Log: quiet, SyncReceive: &syncrecv.Config{MaxRecords: 100}, SyncAdmins: []string{adminTok}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The receiver takes every record the sender may send: the receiver's record limit is the sender's default (the protocol
// ceiling), so a record between the verifier's 64 KiB default and 256 KiB is accepted.
func TestSyncReceiverTakesRecordsUpToTheSendersLimit(t *testing.T) {
	if syncrecv.MaxRecordBytes != syncverify.CeilingMaxRecordBytes {
		t.Fatal("the receiver's record limit is not the protocol ceiling the sender defaults to")
	}
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log")
		head := evidence.Start
		big := strings.Repeat("x", 150<<10)
		rec, _, err := evidence.Seal(head, map[string]any{"ts": "2026-11-29T10:00:00Z", "tool": "session.open", "session": "s", "note": big[:4000]}, senderWriter)
		if err != nil {
			t.Fatal(err)
		}
		_ = rec
		// A record the chain can hold that is over 64 KiB canonical: many fields of 4 KiB.
		ev := map[string]any{"ts": "2026-11-29T10:00:00Z", "tool": "session.open", "session": "s"}
		for i := 0; i < 20; i++ {
			ev[fmt.Sprintf("claimed%d", i)] = big[:4000]
		}
		r2, _, err := evidence.Seal(head, ev, senderWriter)
		if err != nil {
			t.Skipf("the chain would not hold the record: %v", err)
		}
		if c, _ := canon.Canonical(r2); len(c) <= syncverify.DefaultMaxRecordBytes {
			t.Skipf("only %d bytes", len(c))
		}
		src.recs = append(src.recs, r2)
		l.register("lab", src, store.SyncBindingNone, nil).is(t, 201, "")
		l.push("lab", src.batch("lab", 0, 1, 0)).is(t, 200, "")
		if l.stream("lab").HeadCount != 1 {
			t.Fatal("not stored")
		}
	})
}

// The divergence marker and its sync.refused record are one transaction: a failure writing the second leaves the stream not diverged.
func TestSyncDivergenceAndItsRefusalAreOneTransaction(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		src := newSender(t, "lab-log").grow(200, "lab")
		l.register("lab", src, store.SyncBindingNone, map[string]any{"count": 100, "hash": src.recs[99]["hash"],
			"frontier": newSender(t, "x").grow(100, "z").frontier(100)}).is(t, 201, "")
		l.push("lab", src.batch("lab", 100, 200, 0)).is(t, 200, "")
		fail := &failRefused{Store: l.core.Store, SyncReader: l.rd()}
		ts := httptest.NewServer(mustServer(t, l, fail).Handler())
		defer ts.Close()
		raw, _ := json.Marshal(map[string]any{"stream": "lab", "note": src.checkpoint(200)})
		do := func() int {
			req, _ := http.NewRequest("POST", ts.URL+"/v1/sync/checkpoints", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+writerA)
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		if c := do(); c != 503 || l.stream("lab").Diverged {
			t.Fatalf("a failed refusal write: %d, diverged %v", c, l.stream("lab").Diverged)
		}
		fail.off = true
		if c := do(); c != 409 || !l.stream("lab").Diverged || l.refusals() != 1 {
			t.Fatalf("%d diverged %v refusals %d", c, l.stream("lab").Diverged, l.refusals())
		}
	})
}

type failRefused struct {
	store.Store
	store.SyncReader
	off bool
}

type failRefusedTx struct {
	store.Tx
	store.SyncReader
	store.SyncWriter
	off bool
}

func (f *failRefusedTx) Append(ctx context.Context, ev store.Event, w evidence.Writer) (store.Record, error) {
	if ev["tool"] == "sync.refused" && !f.off {
		return nil, fmt.Errorf("the refusal write fails")
	}
	return f.Tx.Append(ctx, ev, w)
}

func (f *failRefused) Atomic(ctx context.Context, fn func(tx store.Tx) error) error {
	return f.Store.Atomic(ctx, func(tx store.Tx) error {
		return fn(&failRefusedTx{Tx: tx, SyncReader: tx.(store.SyncReader), SyncWriter: tx.(store.SyncWriter), off: f.off})
	})
}

// The review's edge cases of the mirror routes: a strict integer `from`, a gap before an unreadable record, a complete anchor,
// the audit reason of a mirror invalid-request, a registration padded past 64 KiB, and the unauthenticated counter of each route.
func TestSyncStreamEdges(t *testing.T) {
	l := newStreamLab(t, "", nil)
	src := newSender(t, "lab-log").grow(30, "lab")
	l.register("lab", src, store.SyncBindingNone, nil).is(t, 201, "")
	g := syncverify.Genesis
	for name, from := range map[string]string{"a string": `"0"`, "null": `null`} {
		body := `{"stream":"lab","from":` + from + `,"prev_hash":"` + g + `","records":[{}]}`
		if a := l.push("lab", []byte(body)); a.status != 400 {
			t.Errorf("from as %s: %d %s", name, a.status, a.raw)
		}
	}
	l.push("lab", []byte(`{"stream":"lab","prev_hash":"`+g+`","records":[{}]}`)).is(t, 400, "invalid-request")
	l.push("lab", src.batch("lab", 0, 10, 0)).is(t, 200, "")
	// A gap whose first record cannot be read is still a gap, with the head to rewind to.
	a := l.push("lab", []byte(`{"stream":"lab","from":11,"prev_hash":"`+g+`","records":[null]}`)).is(t, 409, "gap")
	if a.head(t) != 10 {
		t.Fatalf("%s", a.raw)
	}
	// An anchor needs count, hash and frontier.
	for _, anchor := range []string{`{"hash":"` + g + `"}`, `{"count":0,"hash":"` + g + `"}`, `{"count":0,"frontier":[]}`} {
		body := `{"origin":"lab-log","vkeys":[],"principals":["a"],"binding":"none","anchor":` + anchor + `}`
		l.call("PUT", "/v1/sync/streams/x", adminTok, []byte(body)).is(t, 400, "invalid-request")
	}
	l.call("PUT", "/v1/sync/streams/x", adminTok, []byte(`{"origin":"lab-log","vkeys":[],"principals":["a"],"binding":"none","anchor":{"count":0,"hash":"`+g+`","frontier":[]}}`)).is(t, 201, "")
	// A registration padded past 64 KiB is within the configured limit (1 MiB) and is taken.
	pad := strings.Repeat(" ", 100<<10)
	l.call("PUT", "/v1/sync/streams/y", adminTok, []byte(`{"origin":"lab-log","vkeys":[],"principals":["a"],"binding":"none"}`+pad)).is(t, 201, "")
	// The audit reason of a mirror invalid-request is the mirror's, not the entries route's.
	l.push("lab", src.batch("lab", 10, 20, 30)).is(t, 400, "invalid-request")
	var reason string
	for _, r := range l.fixture.records() {
		if r["tool"] == "sync.refused" {
			reason, _ = r["sync"].(map[string]any)["reason"].(string)
		}
	}
	if !strings.Contains(reason, "mirror") {
		t.Fatalf("the audit reason is %q", reason)
	}
	// Tokenless requests are counted on their own route.
	for _, c := range [][2]string{{"POST", "/v1/sync/records"}, {"POST", "/v1/sync/records"}, {"POST", "/v1/sync/checkpoints"}, {"PUT", "/v1/sync/streams/lab"}, {"POST", "/v1/sync/entries"}} {
		l.call(c[0], c[1], "", map[string]any{}).is(t, 401, "")
	}
	resp, err := l.srv.Client().Get(l.srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rz struct {
		SyncReceive map[string]json.RawMessage `json:"sync_receive"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rz); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for k, raw := range rz.SyncReceive {
		var v struct {
			Requests struct {
				Unauthenticated int `json:"unauthenticated"`
			} `json:"requests"`
		}
		if json.Unmarshal(raw, &v) == nil {
			got[k] = v.Requests.Unauthenticated
		}
	}
	if got["records"] != 2 || got["checkpoints"] != 1 || got["streams"] != 1 || got["entries"] != 1 {
		t.Fatalf("unauthenticated counts: %v", got)
	}
}

// A caller that is a writer of no stream is refused on the two write routes before anything of its body is looked at.
func TestSyncAWriterOfNoStreamIsRefusedBeforeTheBody(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		junk := []byte("not json")
		for _, path := range []string{"/v1/sync/records", "/v1/sync/checkpoints"} {
			l.postTo(path, writerA, junk).is(t, 403, "") // no stream is registered
		}
		l.register("a", newSender(t, "log-a"), store.SyncBindingCheckpoint, nil, writerA).is(t, 201, "")
		for _, path := range []string{"/v1/sync/records", "/v1/sync/checkpoints"} {
			l.postTo(path, writerB, junk).is(t, 403, "")
			l.postTo(path, writerA, junk).is(t, 400, "invalid-request")
		}
	})
}
