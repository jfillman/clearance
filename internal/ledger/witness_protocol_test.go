package ledger_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
)

type wrig struct {
	t   *testing.T
	log keyPair
	w   *ledger.Witness
	ws  note.Signer
}

func newWRig(t *testing.T, state string) *wrig {
	t.Helper()
	k := newKey(t, origin)
	wk := newKey(t, "w")
	ws, err := f_note.NewSignerForCosignatureV1(wk.skey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ledger.NewWitness(ws, []note.Verifier{k.vkey}, state)
	if err != nil {
		t.Fatal(err)
	}
	return &wrig{t: t, log: k, w: w, ws: ws}
}

func (r *wrig) cp(size uint64, root []byte) string {
	raw, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: origin, Size: size, Hash: root}.Marshal())}, r.log.signer)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(raw)
}

func (r *wrig) do(method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.w.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

func treeOf(n int) ([]byte, *ledger.Tree) {
	var es [][]byte
	for i := 0; i < n; i++ {
		h := sha256.Sum256([]byte{byte(i)})
		es = append(es, h[:])
	}
	t := ledger.NewTree(es)
	root, _ := t.Root(int64(n))
	return root, t
}

func TestWitnessConstructorRefusals(t *testing.T) {
	k := newKey(t, origin)
	wk := newKey(t, "w")
	ws, _ := f_note.NewSignerForCosignatureV1(wk.skey)
	if _, err := ledger.NewWitness(nil, []note.Verifier{k.vkey}, ""); err == nil {
		t.Error("no signer")
	}
	if _, err := ledger.NewWitness(ws, nil, ""); err == nil {
		t.Error("no logs")
	}
	bad := filepath.Join(t.TempDir(), "state.json")
	_ = os.WriteFile(bad, []byte("{not json"), 0o600)
	if _, err := ledger.NewWitness(ws, []note.Verifier{k.vkey}, bad); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Errorf("damaged state must refuse to start, not start empty: %v", err)
	}
	// A state path that cannot be read for a reason other than absence is an error too.
	if _, err := ledger.NewWitness(ws, []note.Verifier{k.vkey}, t.TempDir()); err == nil {
		t.Error("a directory as the state file")
	}
	w, err := ledger.NewWitness(ws, []note.Verifier{k.vkey}, "")
	if err != nil || w.Name() != "w" || w.Size(origin) != 0 {
		t.Fatalf("%v %v", w, err)
	}
}

func TestWitnessProtocolRefusals(t *testing.T) {
	r := newWRig(t, "")
	rootA, _ := treeOf(3)
	rootB, _ := treeOf(4)

	if rec := r.do("GET", "/healthz", ""); rec.Code != 200 || rec.Body.String() != "ok\n" {
		t.Errorf("healthz: %d %q", rec.Code, rec.Body)
	}
	if rec := r.do("GET", "/readyz", ""); rec.Code != 200 {
		t.Errorf("readyz: %d", rec.Code)
	}
	if rec := r.do("GET", "/add-checkpoint", ""); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d %v", rec.Code, rec.Header())
	}
	if rec := r.do("POST", "/", strings.Repeat("x", ledger.MaxWitnessBody+1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize: %d", rec.Code)
	}
	good := r.cp(3, rootA)
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"no blank line":        {"old 0\n" + good, 400},
		"no old line":          {"new 0\n\n" + good, 400},
		"old not a number":     {"old x\n\n" + good, 400},
		"too many proof lines": {"old 0\n" + strings.Repeat(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n", 65) + "\n" + good, 400},
		"proof not base64":     {"old 0\n!!!\n\n" + good, 400},
		"proof wrong length":   {"old 0\n" + base64.StdEncoding.EncodeToString([]byte("short")) + "\n\n" + good, 400},
		"malformed checkpoint": {"old 0\n\nnot a checkpoint", 400},
		"old above new":        {"old 9\n\n" + good, 400},
		"unknown log": {"old 0\n\n" + func() string {
			raw, _ := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: "other-log", Size: 1, Hash: rootA}.Marshal())}, r.log.signer)
			return string(raw)
		}(), 404},
		"signed by a key it does not trust": {"old 0\n\n" + func() string {
			raw, _ := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: origin, Size: 3, Hash: rootA}.Marshal())}, newKey(t, origin).signer)
			return string(raw)
		}(), 403},
		"short root": {"old 0\n\n" + r.cp(3, []byte{1, 2, 3}), 400},
	} {
		if rec := r.do("POST", "/add-checkpoint", tc.body); rec.Code != tc.want {
			t.Errorf("%s: %d %q, want %d", name, rec.Code, rec.Body, tc.want)
		}
	}
	if got := r.w.Size(origin); got != 0 {
		t.Fatalf("a refused request moved the witness to %d", got)
	}

	// First cosign records the size; the cosignature verifies as the witness's.
	rec := r.do("POST", "/add-checkpoint", "old 0\n\n"+good)
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "— w ") || r.w.Size(origin) != 3 {
		t.Fatalf("first: %d %q size %d", rec.Code, rec.Body, r.w.Size(origin))
	}
	// A client that thinks the witness is behind is told the real size.
	rec = r.do("POST", "/add-checkpoint", "old 0\n\n"+r.cp(4, rootB))
	if rec.Code != http.StatusConflict || rec.Header().Get("Content-Type") != "text/x.tlog.size" || strings.TrimSpace(rec.Body.String()) != "3" {
		t.Errorf("stale old size: %d %q %v", rec.Code, rec.Body, rec.Header())
	}
	// Another tree of the size already cosigned is a fork: refused.
	rec = r.do("POST", "/add-checkpoint", "old 3\n\n"+r.cp(3, rootB))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "different tree") {
		t.Errorf("fork at the same size: %d %q", rec.Code, rec.Body)
	}
	// The same checkpoint again is idempotent.
	if rec = r.do("POST", "/add-checkpoint", "old 3\n\n"+good); rec.Code != 200 {
		t.Errorf("repeat: %d %q", rec.Code, rec.Body)
	}
	// Growth needs a consistency proof that verifies.
	if rec = r.do("POST", "/add-checkpoint", "old 3\n\n"+r.cp(4, rootB)); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("growth without a proof: %d %q", rec.Code, rec.Body)
	}
	if got := r.w.Size(origin); got != 3 {
		t.Fatalf("an unproven checkpoint moved the witness to %d", got)
	}
	cons, err := proof.Consistency(3, 4)
	if err != nil {
		t.Fatal(err)
	}
	_, t4 := treeOf(4)
	var hs [][]byte
	for _, id := range cons.IDs {
		hs = append(hs, ledgerNode(t4, id.Level, id.Index))
	}
	hs, err = cons.Rehash(hs, rfc6962.DefaultHasher.HashChildren)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("old 3\n")
	for _, h := range hs {
		b.WriteString(base64.StdEncoding.EncodeToString(h) + "\n")
	}
	b.WriteString("\n" + r.cp(4, rootB))
	if rec = r.do("POST", "/add-checkpoint", b.String()); rec.Code != 200 || r.w.Size(origin) != 4 {
		t.Fatalf("proven growth: %d %q size %d", rec.Code, rec.Body, r.w.Size(origin))
	}
	// And the witness never goes back.
	if rec = r.do("POST", "/add-checkpoint", "old 3\n\n"+good); rec.Code != http.StatusConflict {
		t.Errorf("rollback: %d %q", rec.Code, rec.Body)
	}
	if got := r.w.Size(origin); got != 4 {
		t.Fatalf("rolled back to %d", got)
	}
}

// ledgerNode is the interior node at (level, index), derived from the tree's leaf hashes.
func ledgerNode(t *ledger.Tree, level uint, index uint64) []byte {
	if level == 0 {
		return t.LeafHash(int64(index))
	}
	l := ledgerNode(t, level-1, 2*index)
	r := ledgerNode(t, level-1, 2*index+1)
	return rfc6962.DefaultHasher.HashChildren(l, r)
}

// A witness that cannot record its state must not cosign, and must not remember the checkpoint either: one that
// forgets after cosigning can be rolled back.
func TestWitnessDoesNotCosignWhatItCannotRemember(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "gone", "state.json")
	r := newWRig(t, state)
	root, _ := treeOf(3)
	rec := r.do("POST", "/add-checkpoint", "old 0\n\n"+r.cp(3, root))
	if rec.Code != http.StatusInternalServerError || bytes.Contains(rec.Body.Bytes(), []byte("— w")) {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
	if r.w.Size(origin) != 0 {
		t.Fatalf("the witness kept a checkpoint it failed to record: %d", r.w.Size(origin))
	}
	// Once the directory exists, the same request succeeds and survives a restart.
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	if rec = r.do("POST", "/add-checkpoint", "old 0\n\n"+r.cp(3, root)); rec.Code != 200 {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
	w2, err := ledger.NewWitness(r.ws, []note.Verifier{r.log.vkey}, state)
	if err != nil || w2.Size(origin) != 3 {
		t.Fatalf("restart: %v %v", w2, err)
	}
	// After a restart a fork at the remembered size is still refused.
	rec = httptest.NewRecorder()
	other, _ := treeOf(4)
	w2.ServeHTTP(rec, httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf("old 3\n\n%s", r.cp(3, other)))))
	if rec.Code != http.StatusConflict {
		t.Errorf("fork after restart: %d %q", rec.Code, rec.Body)
	}
}

// A witness with no state for a log accepts the first checkpoint it sees, an empty log's included: its own empty
// state is not a cosigned tree of size 0, so an empty log is not a fork of it. Once a checkpoint is stored, another
// root of that size is still a fork.
func TestWitnessAcceptsAnEmptyLogFirst(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	r := newWRig(t, state)
	empty := r.cp(0, rfc6962.DefaultHasher.EmptyRoot())
	rec := r.do("POST", "/add-checkpoint", "old 0\n\n"+empty)
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "— w ") {
		t.Fatalf("fresh witness, empty log: %d %q", rec.Code, rec.Body)
	}
	// Idempotent, and remembered across a restart.
	if rec = r.do("POST", "/add-checkpoint", "old 0\n\n"+empty); rec.Code != 200 {
		t.Fatalf("empty log again: %d %q", rec.Code, rec.Body)
	}
	// The empty log is stored, not only accepted: a fresh witness would accept it too.
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("the empty log was not recorded: %v", err)
	}
	var saved map[string]struct {
		Size uint64 `json:"size"`
		Root string `json:"root"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if got, ok := saved[origin]; !ok || got.Size != 0 || got.Root != base64.StdEncoding.EncodeToString(rfc6962.DefaultHasher.EmptyRoot()) {
		t.Fatalf("recorded state for the empty log: %+v (present %v)", got, ok)
	}
	w2, err := ledger.NewWitness(r.ws, []note.Verifier{r.log.vkey}, state)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	w2.ServeHTTP(rec, httptest.NewRequest("POST", "/", strings.NewReader("old 0\n\n"+empty)))
	if rec.Code != 200 {
		t.Fatalf("empty log after a restart: %d %q", rec.Code, rec.Body)
	}
	// A size-0 checkpoint whose root is not the empty tree's describes no tree: refused, never stored.
	bogus, _ := treeOf(3)
	if rec = r.do("POST", "/add-checkpoint", "old 0\n\n"+r.cp(0, bogus)); rec.Code != http.StatusBadRequest {
		t.Errorf("size 0 with a non-empty root: %d %q", rec.Code, rec.Body)
	}
	fresh := newWRig(t, "")
	if rec = fresh.do("POST", "/add-checkpoint", "old 0\n\n"+fresh.cp(0, bogus)); rec.Code != http.StatusBadRequest {
		t.Errorf("fresh witness, size 0 with a non-empty root: %d %q", rec.Code, rec.Body)
	}
	if rec = fresh.do("POST", "/add-checkpoint", "old 0\n\n"+fresh.cp(0, rfc6962.DefaultHasher.EmptyRoot())); rec.Code != 200 {
		t.Errorf("a refused size-0 checkpoint was remembered: %d %q", rec.Code, rec.Body)
	}
	// Growth from the empty log needs no proof: the empty tree is a prefix of every tree.
	rootA, _ := treeOf(3)
	if rec = r.do("POST", "/add-checkpoint", "old 0\n\n"+r.cp(3, rootA)); rec.Code != 200 || r.w.Size(origin) != 3 {
		t.Fatalf("growth from empty: %d %q size %d", rec.Code, rec.Body, r.w.Size(origin))
	}
	// A stored size-N root A, then size-N root B: still a fork.
	rootB, _ := treeOf(4)
	rec = r.do("POST", "/add-checkpoint", "old 3\n\n"+r.cp(3, rootB))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "different tree") {
		t.Errorf("fork at a stored size: %d %q", rec.Code, rec.Body)
	}
	// And the empty log can no longer be cosigned: that would be a truncation.
	if rec = r.do("POST", "/add-checkpoint", "old 0\n\n"+empty); rec.Code != http.StatusConflict {
		t.Errorf("truncation to empty: %d %q", rec.Code, rec.Body)
	}
}
