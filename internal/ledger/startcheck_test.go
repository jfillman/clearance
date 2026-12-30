package ledger_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// keptWitness is a witness whose state is a file, so it can be started again trusting other log keys. drop makes it take a
// checkpoint in, cosign it, and lose the answer on the way back.
type keptWitness struct {
	t     *testing.T
	key   keyPair
	state string
	srv   *httptest.Server

	mu   sync.Mutex
	w    *ledger.Witness
	drop bool
	// answer, when set, replaces the witness.
	answer http.HandlerFunc
	gone   uint64   // the size of the last checkpoint whose answer it lost
	sizes  []string // the sizes it answered a checkpoint of this process with (409), while neither drop nor answer is set
}

func newKeptWitness(t *testing.T, trusts ...keyPair) *keptWitness {
	k := &keptWitness{t: t, key: newKey(t, "kept-witness"), state: filepath.Join(t.TempDir(), "state.json")}
	k.trust(trusts...)
	k.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		k.mu.Lock()
		w, drop, answer := k.w, k.drop, k.answer
		k.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		if answer != nil {
			answer(rw, r)
			return
		}
		if drop {
			rec := httptest.NewRecorder()
			w.ServeHTTP(rec, r)
			if rec.Code == 200 {
				k.mu.Lock()
				k.gone = w.Size(origin)
				k.mu.Unlock()
				panic(http.ErrAbortHandler)
			}
			for h, v := range rec.Header() {
				rw.Header()[h] = v
			}
			rw.WriteHeader(rec.Code)
			_, _ = rw.Write(rec.Body.Bytes())
			return
		}
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, r)
		if old, _, _ := strings.Cut(string(body), "\n"); rec.Code == http.StatusConflict && old != "old 3" {
			k.mu.Lock()
			k.sizes = append(k.sizes, strings.TrimSpace(rec.Body.String()))
			k.mu.Unlock()
		}
		for h, v := range rec.Header() {
			rw.Header()[h] = v
		}
		rw.WriteHeader(rec.Code)
		_, _ = rw.Write(rec.Body.Bytes())
	}))
	t.Cleanup(k.srv.Close)
	return k
}

func (k *keptWitness) trust(logs ...keyPair) {
	k.t.Helper()
	ws, err := f_note.NewSignerForCosignatureV1(k.key.skey)
	if err != nil {
		k.t.Fatal(err)
	}
	var vs []note.Verifier
	for _, l := range logs {
		vs = append(vs, l.vkey)
	}
	w, err := ledger.NewWitness(ws, vs, k.state)
	if err != nil {
		k.t.Fatal(err)
	}
	k.mu.Lock()
	k.w = w
	k.mu.Unlock()
}

func (k *keptWitness) set(drop bool, answer http.HandlerFunc) {
	k.mu.Lock()
	k.drop, k.answer = drop, answer
	k.mu.Unlock()
}

func (k *keptWitness) size() uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.w.Size(origin)
}

func (k *keptWitness) conflicts() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.sizes)
}

func (k *keptWitness) lost() uint64 { k.mu.Lock(); defer k.mu.Unlock(); return k.gone }

func (k *keptWitness) config(dir string, key ledger.LogKey) ledger.Config {
	l := &lab{policy: []byte(fmt.Sprintf("witness kept %s %s\nquorum kept\n", k.key.cosig, k.srv.URL))}
	return l.config(dir, key)
}

// started is a core's start on st: the comparison, then the ledger with it.
func started(t *testing.T, cfg ledger.Config, st *memory.Store) (*ledger.Service, *ledger.StartCheck, func() []ledger.StartFinding) {
	t.Helper()
	seq, _, err := st.Head(bg)
	if err != nil {
		t.Fatal(err)
	}
	var held *store.LedgerCheckpoint
	if cp, err := st.LedgerCheckpoint(bg); err == nil {
		held = &cp
	}
	var mu sync.Mutex
	var found []ledger.StartFinding
	c, err := ledger.NewStartCheck(cfg.Log, seq+1, held, quiet(), func(f ledger.StartFinding) { mu.Lock(); found = append(found, f); mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	c.Ask(bg)
	cfg.Check = c
	s, err := ledger.Open(bg, cfg, st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSvc(t, s) })
	return s, c, func() []ledger.StartFinding {
		mu.Lock()
		defer mu.Unlock()
		return append([]ledger.StartFinding{}, found...)
	}
}

// witnessedChain is a chain of n records under a checkpoint k signed and w cosigned.
func witnessedChain(t *testing.T, w *keptWitness, k keyPair, n int) *memory.Store {
	t.Helper()
	st := newChain(t)
	appendN(t, st, "a", n)
	s, err := ledger.Open(bg, w.config(logDir(t), logKey(k)), st, st, nil, quiet())
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, "the first checkpoint", witnessedAll(s, st))
	closeSvc(t, s)
	return st
}

// A witness that no longer trusts the retired key the stored checkpoint is signed with refuses the question. It still takes the
// checkpoints of the new key, as before, and its cosignature on one settles the comparison.
func TestAWitnessThatForgotTheRetiredKeyConfirmsWithTheNextCheckpoint(t *testing.T) {
	old, cur := newKey(t, origin), newKey(t, origin)
	w := newKeptWitness(t, old, cur)
	st := witnessedChain(t, w, old, 3)
	w.trust(cur)
	s, c, found := started(t, w.config(logDir(t), logKey(cur, old)), st)
	if cmp := c.Comparison(); cmp.State != ledger.ComparisonUnconfirmed || len(cmp.Unconfirmed) != 1 || cmp.Unconfirmed[0] != "kept" {
		t.Fatalf("%+v", cmp)
	}
	appendN(t, st, "b", 2)
	run(t, s, "the next checkpoint", witnessedAll(s, st))
	if cmp := s.Status(bg).Comparison; cmp == nil || cmp.State != ledger.ComparisonConfirmed || len(found()) != 0 {
		t.Fatalf("%+v %v", cmp, found())
	}
}

// The same, and the witness's answer to the new checkpoint is lost: the witness then holds more than the chain held at the
// start, because of this process. That is no finding, and the next checkpoint settles it.
func TestAnOwnCheckpointWhoseAnswerWasLostIsNoFinding(t *testing.T) {
	old, cur := newKey(t, origin), newKey(t, origin)
	w := newKeptWitness(t, old, cur)
	st := witnessedChain(t, w, old, 3)
	w.trust(cur)
	s, c, found := started(t, w.config(logDir(t), logKey(cur, old)), st)
	w.set(true, nil)
	appendN(t, st, "b", 2)
	run(t, s, "a cosignature that gets lost", func() bool { return w.lost() == 5 })
	w.trust(old, cur) // now the question is answered, with the size of this process's own checkpoint
	c.Ask(bg)
	if len(found()) != 0 || w.size() != 5 || c.Comparison().State != ledger.ComparisonUnconfirmed {
		t.Fatalf("%v, the witness holds %d, %+v", found(), w.size(), c.Comparison())
	}
	w.set(false, nil)
	appendN(t, st, "c", 2)
	run(t, s, "the next checkpoint", witnessedAll(s, st))
	if len(found()) != 0 || c.Comparison().State != ledger.ComparisonConfirmed || w.size() != 7 {
		t.Fatalf("%v %+v, the witness holds %d", found(), c.Comparison(), w.size())
	}
	// It named the size whose answer was lost, and took the proof from there.
	if got := w.conflicts(); !slices.Contains(got, "5") {
		t.Fatalf("the witness answered with the sizes %q", got)
	}
}

// A lost answer excuses a size only until the witness says that its tree is not this log's (a 422 to a checkpoint with a proof):
// what it holds at that size is then not what this process sent.
func TestARefusedProofEndsTheExcuseOfALostAnswer(t *testing.T) {
	old, cur := newKey(t, origin), newKey(t, origin)
	w := newKeptWitness(t, old, cur)
	st := witnessedChain(t, w, old, 3)
	w.trust(cur)
	s, c, found := started(t, w.config(logDir(t), logKey(cur, old)), st)
	w.set(true, nil)
	appendN(t, st, "b", 2)
	run(t, s, "a cosignature that gets lost", func() bool { return w.lost() == 5 })
	var refused atomic.Bool
	w.set(false, func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(string(body), "old 3\n\n") {
			rw.Header().Set("Content-Type", "text/x.tlog.size")
			rw.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(rw, "5\n")
			return
		}
		refused.Store(true)
		http.Error(rw, "the consistency proof does not verify", http.StatusUnprocessableEntity)
	})
	c.Ask(bg)
	if len(found()) != 0 {
		t.Fatalf("a finding at a size this process sent: %+v", found())
	}
	appendN(t, st, "c", 2)
	run(t, s, "the refused proof", refused.Load)
	c.Ask(bg)
	if f := found(); len(f) != 1 || f[0].Seq != 3 || !strings.Contains(f[0].Reason, "cosigned 5 records and the chain held 3") {
		t.Fatalf("%+v", f)
	}
}

// After a finding nothing is signed, and nothing is sent to any witness: a witness that was silent at the start answers with
// more than the chain, and the running log stops.
func TestAfterAFindingTheLogSignsAndSendsNothing(t *testing.T) {
	k := newKey(t, origin)
	w := newKeptWitness(t, k)
	st := witnessedChain(t, w, k, 3)
	w.set(false, func(rw http.ResponseWriter, _ *http.Request) { http.Error(rw, "down", http.StatusBadGateway) })
	s, c, found := started(t, w.config(logDir(t), logKey(k)), st)
	appendN(t, st, "b", 9)
	if _, err := s.CheckpointSigner().Sign([]byte("before")); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked, others int
	w.set(false, func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		if strings.HasPrefix(string(body), "old 3\n\n") {
			asked++
		} else {
			others++
		}
		mu.Unlock()
		rw.Header().Set("Content-Type", "text/x.tlog.size")
		rw.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(rw, "7\n")
	})
	run(t, s, "the finding", func() bool { return c.Finding() != nil })
	if _, err := s.CheckpointSigner().Sign([]byte("after")); err == nil {
		t.Fatal("the log's key still signs after a finding")
	}
	for range 10 {
		s.Step(bg)
		time.Sleep(60 * time.Millisecond)
	}
	c.Run(bg) // settled: returns at once
	mu.Lock()
	defer mu.Unlock()
	// The chain holds 12 by now, more than the witness's 7: only its length at the start counts.
	if f := found(); len(f) != 1 || f[0].Seq != 3 || !strings.Contains(f[0].Reason, "witness kept cosigned 7 records and the chain held 3") {
		t.Fatalf("%+v", f)
	}
	if asked != 1 || others != 0 {
		t.Fatalf("asked %d times, and sent %d checkpoints", asked, others)
	}
}

// A size past int64 is past any chain; a stored checkpoint that does not fit its row cannot be sent, so nobody confirms it.
func TestStartCheckOddCases(t *testing.T) {
	k := newKey(t, origin)
	w := newKeptWitness(t, k)
	st := witnessedChain(t, w, k, 3)
	w.set(false, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/x.tlog.size")
		rw.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(rw, "18446744073709551615\n")
	})
	cfg := w.config(logDir(t), logKey(k))
	held, err := st.LedgerCheckpoint(bg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ledger.NewStartCheck(cfg.Log, 3, &held, quiet(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Ask(bg); c.Finding() == nil || c.Finding().Seq != 3 {
		t.Fatalf("%+v", c.Finding())
	}
	held.Size = 2
	if c, err = ledger.NewStartCheck(cfg.Log, 3, &held, quiet(), nil); err != nil {
		t.Fatal(err)
	}
	if c.Ask(bg); c.Finding() != nil || c.Comparison().State != ledger.ComparisonUnconfirmed {
		t.Fatalf("%+v %+v", c.Finding(), c.Comparison())
	}
	cfg.Log.Policy = []byte("quorum none\n")
	if _, err = ledger.NewStartCheck(cfg.Log, 3, nil, quiet(), nil); !errors.Is(err, ledger.ErrNoWitness) {
		t.Fatalf("a policy without a witness: %v", err)
	}
}
