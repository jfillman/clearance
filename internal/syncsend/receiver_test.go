package syncsend_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/pkg/syncverify"
)

var bg = context.Background()

const (
	origin = "sender-test-ledger"
	stream = "site-a"
	secret = "test-token-value"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ---- a chain and a ledger over it ----

// chain is a memory chain with a real ledger (a Tessera log checkpointed by an in-process witness) beside it.
type chain struct {
	t     testing.TB
	st    *memory.Store
	led   *ledger.Service
	vkey  string // the log's verifier key, as the receiver registers it
	count int
}

func newChain(t testing.TB, withLedger bool) *chain {
	t.Helper()
	c := &chain{t: t, st: memory.New()}
	t.Cleanup(c.st.Close)
	if !withLedger {
		return c
	}
	skey, vkey, _, err := ledger.GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	signer, verifier, err := f_note.NewEd25519SignerVerifier(skey)
	if err != nil {
		t.Fatal(err)
	}
	c.vkey = vkey
	wskey, _, wcosig, err := ledger.GenerateKey("lab-witness")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := f_note.NewSignerForCosignatureV1(wskey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ledger.NewWitness(ws, []note.Verifier{verifier}, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(w)
	t.Cleanup(srv.Close)
	cfg := ledger.Config{
		Log: ledger.LogConfig{Dir: logDir(t), Key: ledger.LogKey{Signer: signer, Verifiers: []note.Verifier{verifier}},
			Policy:             []byte(fmt.Sprintf("witness lab %s %s\nquorum lab\n", wcosig, srv.URL)),
			CheckpointInterval: 100 * time.Millisecond, WitnessTimeout: 2 * time.Second, BatchAge: 10 * time.Millisecond},
		PollEvery: 20 * time.Millisecond,
	}
	c.led, err = ledger.Open(bg, cfg, c.st, c.st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(bg, 10*time.Second)
		defer cancel()
		_ = c.led.Close(ctx)
	})
	return c
}

// add appends n records, each with a pad of the given size.
func (c *chain) add(n, pad int) {
	c.t.Helper()
	for i := 0; i < n; i++ {
		err := c.st.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "t", "i": c.count, "pad": strings.Repeat("x", pad)}, evidence.Core("test"))
			return err
		})
		if err != nil {
			c.t.Fatal(err)
		}
		c.count++
	}
}

// witnessed steps the ledger until every record is under a witnessed checkpoint.
func (c *chain) witnessed() {
	c.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for c.led.Status(bg).Witnessed != int64(c.count) {
		if time.Now().After(deadline) {
			c.t.Fatalf("timed out waiting for the ledger: %+v", c.led.Status(bg))
		}
		c.led.Step(bg)
		time.Sleep(30 * time.Millisecond)
	}
}

// logDir is the ledger volume of a test. Not t.TempDir: Close cancels Tessera's publisher and batch goroutines but cannot wait
// for them (Tessera offers no join), so a write already under way can land while the volume is being removed, and TempDir fails
// the test on that. The removal is tried again instead; the cancelled goroutines end by themselves.
func logDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "syncsend-log-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // registered before the log's Close, so it runs after it
		deadline := time.Now().Add(10 * time.Second)
		for {
			err := os.RemoveAll(dir)
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("the ledger volume could not be removed: %v", err)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	return dir
}

func (c *chain) log() syncLedger {
	if c.led == nil {
		return nil
	}
	return c.led.Log()
}

type syncLedger = interface {
	Latest(ctx context.Context) (ledger.Checkpoint, bool, error)
	ConsistencyTo(ctx context.Context, n int64) (ledger.Consistency, error)
}

// ---- a fake receiver built on the shared verifier ----

type postLog struct {
	From, N    int64
	CPSize     int64
	ProofLen   int
	Status     int
	BodyBytes  int
	HadCP      bool
	NoteString string
}

type receiver struct {
	t       testing.TB
	srv     *httptest.Server
	mu      sync.Mutex
	binding string
	vkeys   []string
	maxBody int64
	lim     syncverify.Limits

	hashes   []string
	acc      *syncverify.Accumulator
	head     syncverify.Head
	attested int64
	cpSizes  []int64

	posts         []postLog
	arrivals      int
	dropNext      bool // the next records POST is committed and its connection closed before the answer
	gets          int
	getRetryAfter string
	cpPosts       int
	getStatus     int                                                 // non-zero: GET answers this
	script        []func(w http.ResponseWriter, r *http.Request) bool // consulted in order for each records POST; true: handled
	always        func(w http.ResponseWriter, r *http.Request) bool   // consulted for every records POST first
}

func newReceiver(t testing.TB, binding string, vkeys ...string) *receiver {
	rc := &receiver{t: t, binding: binding, vkeys: vkeys, maxBody: 4 << 20, head: syncverify.Start()}
	rc.acc, _ = syncverify.NewAccumulator(syncverify.Frontier{})
	rc.srv = httptest.NewServer(http.HandlerFunc(rc.serve))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *receiver) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (rc *receiver) refuse(w http.ResponseWriter, status int, code, msg string, more map[string]any) {
	body := map[string]any{"error": msg, "code": code}
	for k, v := range more {
		body[k] = v
	}
	rc.reply(w, status, body)
}

func (rc *receiver) serve(w http.ResponseWriter, r *http.Request) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.arrivals++ // every request, before it is authenticated
	if r.Header.Get("Authorization") != "Bearer "+secret {
		rc.refuse(w, http.StatusUnauthorized, "", "a bearer token is required", nil)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sync/streams/"+stream:
		rc.gets++
		if rc.getStatus != 0 {
			if rc.getRetryAfter != "" {
				w.Header().Set("Retry-After", rc.getRetryAfter)
			}
			rc.refuse(w, rc.getStatus, "", "no", nil)
			return
		}
		rc.reply(w, 200, map[string]any{"stream": stream, "head": rc.head, "attested_count": rc.attested, "checkpoint": nil})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sync/records":
		rc.records(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sync/checkpoints":
		rc.checkpoint(w, r)
	default:
		rc.refuse(w, 404, "unknown-stream", "no such route", nil)
	}
}

func (rc *receiver) checkpoint(w http.ResponseWriter, r *http.Request) {
	rc.cpPosts++
	var req struct {
		Stream string `json:"stream"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Stream != stream {
		rc.refuse(w, 400, "invalid-request", "bad", nil)
		return
	}
	cp, f := syncverify.VerifyCheckpointNote([]byte(req.Note), origin, rc.vkeys, rc.lim)
	if f != nil {
		rc.refuse(w, 400, f.Code, f.Message, nil)
		return
	}
	root, err := syncverify.Root(syncverify.Frontier{}, rc.hashes[:min(int(cp.Size), len(rc.hashes))])
	if cp.Size > rc.head.Count {
		rc.refuse(w, 409, "ahead-of-records", "send the records first", map[string]any{"head": rc.head})
		return
	}
	if f := syncverify.CheckAgainstHeld(cp, 0, rc.head.Count, root); err != nil || f != nil {
		rc.refuse(w, 409, "root-mismatch", "no", nil)
		return
	}
	rc.attested = max(rc.attested, cp.Size)
	rc.cpSizes = append(rc.cpSizes, cp.Size)
	rc.reply(w, 200, map[string]any{"stream": stream, "size": cp.Size, "root": fmt.Sprintf("%x", cp.Root), "attested_count": rc.attested, "duplicate": false})
}

func (rc *receiver) records(w http.ResponseWriter, r *http.Request) {
	if rc.always != nil && rc.always(w, r) {
		return
	}
	for len(rc.script) > 0 {
		f := rc.script[0]
		rc.script = rc.script[1:]
		if f(w, r) {
			return
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, rc.maxBody+1))
	if err != nil || int64(len(body)) > rc.maxBody {
		rc.posts = append(rc.posts, postLog{Status: 413, BodyBytes: len(body)})
		rc.refuse(w, 413, "too-large", "the body is over the limit", map[string]any{"max_body": rc.maxBody})
		return
	}
	var req struct {
		Stream     string            `json:"stream"`
		From       int64             `json:"from"`
		PrevHash   string            `json:"prev_hash"`
		Records    []json.RawMessage `json:"records"`
		Checkpoint *struct {
			Note             string   `json:"note"`
			ConsistencyProof []string `json:"consistency_proof"`
		} `json:"checkpoint"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Stream != stream || len(req.Records) == 0 {
		rc.posts = append(rc.posts, postLog{Status: 400, BodyBytes: len(body)})
		rc.refuse(w, 400, "invalid-request", "the envelope is not what the route takes", nil)
		return
	}
	lg := postLog{From: req.From, N: req.From + int64(len(req.Records)), BodyBytes: len(body), HadCP: req.Checkpoint != nil}
	fail := func(status int, f *syncverify.Failure, more map[string]any) {
		lg.Status = status
		rc.posts = append(rc.posts, lg)
		rc.refuse(w, status, f.Code, f.Message, more)
	}
	parsed := make([]map[string]any, len(req.Records))
	for i, raw := range req.Records {
		m, f := syncverify.ParseRecord(i, raw, rc.lim)
		if f != nil {
			fail(400, f, nil)
			return
		}
		parsed[i] = m
	}
	held := func(seq int64) (string, bool) {
		if seq < 0 || seq >= int64(len(rc.hashes)) {
			return "", false
		}
		return rc.hashes[seq], true
	}
	res, f := syncverify.VerifyBatch(rc.head, syncverify.Batch{From: req.From, PrevHash: req.PrevHash, Records: parsed}, held, rc.lim)
	if f != nil {
		status := 409
		if f.Code == syncverify.CodeInvalidRecord || f.Code == syncverify.CodeInvalidRequest {
			status = 400
		}
		more := map[string]any{}
		if f.Code == syncverify.CodeGap || f.Code == syncverify.CodeFork {
			more["head"] = rc.head
		}
		fail(status, f, more)
		return
	}
	newHashes := make([]string, 0, len(parsed))
	for i, m := range parsed {
		if req.From+int64(i) >= rc.head.Count {
			newHashes = append(newHashes, m["hash"].(string))
		}
	}
	attested := rc.attested
	if rc.binding == "checkpoint" {
		if req.Checkpoint == nil {
			fail(400, &syncverify.Failure{Code: syncverify.CodeCheckpointNeeded, Message: "a checkpoint stream's batch carries a checkpoint"}, nil)
			return
		}
		cp, f := syncverify.VerifyCheckpointNote([]byte(req.Checkpoint.Note), origin, rc.vkeys, rc.lim)
		if f != nil {
			fail(400, f, nil)
			return
		}
		proof, err := syncverify.DecodeHashes(req.Checkpoint.ConsistencyProof)
		if err != nil {
			fail(400, &syncverify.Failure{Code: syncverify.CodeBadProof, Message: err.Error()}, nil)
			return
		}
		lg.CPSize, lg.ProofLen = cp.Size, len(proof)
		// root(N) is the root of the stream's first N records once the batch is applied: the held prefix before the batch
		// (never the full held tree, for a replay that ends before the head) and then the batch's own hashes.
		prefix, err := syncverify.NewAccumulator(syncverify.Frontier{})
		if err == nil {
			for _, h := range rc.hashes[:min(req.From, int64(len(rc.hashes)))] {
				_ = prefix.Add(h)
			}
		}
		all := make([]string, len(parsed))
		for i, m := range parsed {
			all[i] = m["hash"].(string)
		}
		n, f := syncverify.VerifyBinding(prefix, all, cp, proof)
		if f != nil {
			fail(409, f, nil)
			return
		}
		attested = max(rc.attested, n)
	}
	for _, h := range newHashes {
		_ = rc.acc.Add(h)
	}
	rc.hashes = append(rc.hashes, newHashes...)
	rc.head = res.Head
	rc.attested = attested
	lg.Status = 200
	rc.posts = append(rc.posts, lg)
	if rc.dropNext { // committed, and the answer is lost
		rc.dropNext = false
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = conn.Close()
		}
		return
	}
	rc.reply(w, 200, map[string]any{"stream": stream, "accepted": res.Accepted, "skipped": res.Skipped, "head": rc.head,
		"attested_count": rc.attested, "stopped": nil})
}

func (rc *receiver) snapshot() (posts []postLog, head syncverify.Head, attested int64) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]postLog(nil), rc.posts...), rc.head, rc.attested
}

// tokenFile writes the token the receiver wants and returns its path.
func tokenFile(t testing.TB, token string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// localHead is the head the chain has, for comparing with the receiver's.
func localHead(t testing.TB, st store.Reader) syncverify.Head {
	t.Helper()
	seq, h, err := st.Head(bg)
	if err != nil {
		t.Fatal(err)
	}
	return syncverify.Head{Count: seq + 1, Hash: h}
}
