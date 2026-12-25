package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/store/pg/chaingen"
)

const restoreOrigin = "clearance-restore-test"

// restoreRig is a database with a chain, a log key, and a real witness (behind httptest) that knows the log.
type restoreRig struct {
	t       *testing.T
	dsn     string
	st      *pg.Store
	logSign note.Signer
	logVKey string
	witness *ledger.Witness
	srv     *httptest.Server
	policy  string
}

func newRestoreRig(t *testing.T, records int64) *restoreRig {
	t.Helper()
	dsn := scratchDSN(t)
	st, err := pg.Open(context.Background(), dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := chaingen.Append(context.Background(), st, records); err != nil {
		t.Fatal(err)
	}
	lskey, lvkey, _, err := ledger.GenerateKey(restoreOrigin)
	if err != nil {
		t.Fatal(err)
	}
	ls, lv, err := f_note.NewEd25519SignerVerifier(lskey)
	if err != nil {
		t.Fatal(err)
	}
	wskey, _, wcosig, err := ledger.GenerateKey("restore-witness")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := f_note.NewSignerForCosignatureV1(wskey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ledger.NewWitness(ws, []note.Verifier{lv}, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(w)
	t.Cleanup(srv.Close)
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte(fmt.Sprintf("witness restore-witness %s %s\nquorum restore-witness\n", wcosig, srv.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	return &restoreRig{t: t, dsn: dsn, st: st, logSign: ls, logVKey: lvkey, witness: w, srv: srv, policy: policy}
}

// hashes are the chain's first n record hashes, then extra made-up ones (records the witness saw that the chain lacks).
func (r *restoreRig) hashes(n, extra int) [][]byte {
	recs, err := r.st.Records(context.Background(), 0, n)
	if err != nil || len(recs) != n {
		r.t.Fatalf("records: %d %v", len(recs), err)
	}
	var out [][]byte
	for _, rec := range recs {
		b, err := hex.DecodeString(rec["hash"].(string))
		if err != nil {
			r.t.Fatal(err)
		}
		out = append(out, b)
	}
	for i := 0; i < extra; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("lost-%d", i)))
		out = append(out, h[:])
	}
	return out
}

// signed is a log-signed checkpoint of the tree over es.
func (r *restoreRig) signed(es [][]byte) ([]byte, []byte) {
	root, err := ledger.NewTree(es).Root(int64(len(es)))
	if err != nil {
		r.t.Fatal(err)
	}
	raw, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: restoreOrigin, Size: uint64(len(es)), Hash: root}.Marshal())}, r.logSign)
	if err != nil {
		r.t.Fatal(err)
	}
	return raw, root
}

// witness sends cp to the witness as its first checkpoint and returns cp with the cosignature.
func (r *restoreRig) witnessFirst(cp []byte) []byte {
	resp, err := http.Post(r.srv.URL+"/add-checkpoint", "text/plain", strings.NewReader("old 0\n\n"+string(cp)))
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	sig, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		r.t.Fatalf("witness: HTTP %d %s", resp.StatusCode, sig)
	}
	return append(bytes.Clone(cp), sig...)
}

// hold stores cp as the database's last witnessed checkpoint.
func (r *restoreRig) hold(cp, root []byte, size int64) {
	if err := r.st.PutLedgerCheckpoint(context.Background(), store.LedgerCheckpoint{Origin: restoreOrigin, Size: size, Root: hex.EncodeToString(root), Note: cp}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *restoreRig) verify(extra ...string) (int, string, string) {
	return runCLI(append([]string{"restore", "verify", "--dsn", r.dsn, "--witness-policy", r.policy}, extra...)...)
}

// N-11 done when: a restore at the witnessed head passes, and so does one whose chain has grown past it.
func TestRestoreVerifyAtHeadPasses(t *testing.T) {
	r := newRestoreRig(t, 10)
	cp, root := r.signed(r.hashes(10, 0))
	r.hold(r.witnessFirst(cp), root, 10)
	code, out, errb := r.verify()
	if code != 0 || !strings.Contains(out, "PASS:") || !strings.Contains(out, "holds the same checkpoint (10 records)") || !strings.Contains(out, "chain: ok 10 head ") {
		t.Fatalf("at head: %d\n%s%s", code, out, errb)
	}
	if u, a := unclearedMarkers(t, r.dsn); u != 0 || a != 0 {
		t.Fatalf("a pass wrote a marker: %d of %d", u, a)
	}
	if r.witness.Size(restoreOrigin) != 10 {
		t.Fatalf("the check moved the witness to %d", r.witness.Size(restoreOrigin))
	}
	if _, err := chaingen.Append(context.Background(), r.st, 12); err != nil {
		t.Fatal(err)
	}
	code, out, errb = r.verify()
	if code != 0 || !strings.Contains(out, "2 record(s) after the witnessed head are not yet witnessed") {
		t.Fatalf("grown past the head: %d\n%s%s", code, out, errb)
	}
}

// N-11 done when (negative): a restore to an older point is detected against the witness and reported, and the gap is
// recorded as a chain-suspect marker (once, however often the check runs).
func TestRestoreVerifyOlderPointIsDetected(t *testing.T) {
	r := newRestoreRig(t, 10)
	// The witness has cosigned 15 records: the database was restored from a copy taken at 10.
	ahead, _ := r.signed(r.hashes(10, 5))
	r.witnessFirst(ahead)
	cp, root := r.signed(r.hashes(10, 0))
	r.hold(cp, root, 10)
	for i := 0; i < 2; i++ {
		code, out, errb := r.verify()
		if code != 1 || !strings.Contains(out, "cosigned 15 records, the database's checkpoint 10") ||
			!strings.Contains(out, "records from 10 on are missing") || !strings.Contains(out, "FAIL: the restored chain does not continue from the witnessed head") {
			t.Fatalf("run %d: %d\n%s%s", i, code, out, errb)
		}
		want := "finding recorded as chain-suspect marker"
		if i == 1 {
			want = "finding already recorded as chain-suspect marker"
		}
		if !strings.Contains(out, want) {
			t.Fatalf("run %d: no %q:\n%s", i, want, out)
		}
		if u, a := unclearedMarkers(t, r.dsn); u != 1 || a != 1 {
			t.Fatalf("run %d: markers %d of %d", i, u, a)
		}
	}
	if r.witness.Size(restoreOrigin) != 15 {
		t.Fatalf("the check moved the witness to %d", r.witness.Size(restoreOrigin))
	}
	// A core started on this database starts in chain-suspect.
	r.st.Close()
	s, err := pg.Open(context.Background(), r.dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if sp := s.ChainSuspect(); sp == nil || sp.Seq != 10 {
		t.Fatalf("the core did not start in chain-suspect: %+v", sp)
	}
}

func TestRestoreVerifyForkIsDetected(t *testing.T) {
	r := newRestoreRig(t, 10)
	es := r.hashes(10, 0)
	other := append([][]byte{}, es...)
	h := sha256.Sum256([]byte("another history"))
	other[9] = h[:]
	forked, _ := r.signed(other)
	r.witnessFirst(forked)
	cp, root := r.signed(es)
	r.hold(cp, root, 10)
	code, out, errb := r.verify()
	if code != 1 || !strings.Contains(out, "cosigned a different tree of 10 records") || !strings.Contains(out, "finding recorded as chain-suspect marker") {
		t.Fatalf("%d\n%s%s", code, out, errb)
	}
}

// Fail closed: a witness that cannot be asked, or that holds more than can be checked here, is a failure and not a pass; it
// is not a finding about the chain, so no marker is written.
func TestRestoreVerifyFailsClosed(t *testing.T) {
	t.Run("unreachable witness", func(t *testing.T) {
		r := newRestoreRig(t, 10)
		cp, root := r.signed(r.hashes(10, 0))
		r.hold(r.witnessFirst(cp), root, 10)
		r.srv.Close()
		code, out, errb := r.verify("--timeout", "2s")
		if code != 1 || !strings.Contains(out, "unreachable") || !strings.Contains(out, "FAIL: the restore could not be confirmed against every witness") {
			t.Fatalf("%d\n%s%s", code, out, errb)
		}
		if _, a := unclearedMarkers(t, r.dsn); a != 0 {
			t.Fatalf("a marker for an unreachable witness: %d", a)
		}
	})
	t.Run("witness ahead within the chain", func(t *testing.T) {
		r := newRestoreRig(t, 12)
		ahead, _ := r.signed(r.hashes(12, 0))
		r.witnessFirst(ahead)
		cp, root := r.signed(r.hashes(10, 0))
		r.hold(cp, root, 10)
		code, out, errb := r.verify()
		if code != 1 || !strings.Contains(out, "cannot be checked from here") {
			t.Fatalf("%d\n%s%s", code, out, errb)
		}
		if _, a := unclearedMarkers(t, r.dsn); a != 0 {
			t.Fatalf("a marker for a failure that is not a finding: %d", a)
		}
	})
	t.Run("witness behind", func(t *testing.T) {
		r := newRestoreRig(t, 10)
		behind, _ := r.signed(r.hashes(5, 0))
		r.witnessFirst(behind)
		cp, root := r.signed(r.hashes(10, 0))
		r.hold(cp, root, 10)
		code, out, errb := r.verify()
		if code != 1 || !strings.Contains(out, "restore the witness's state") {
			t.Fatalf("%d\n%s%s", code, out, errb)
		}
		if _, a := unclearedMarkers(t, r.dsn); a != 0 {
			t.Fatalf("a marker for a failure that is not a finding: %d", a)
		}
	})
	t.Run("no witnessed checkpoint", func(t *testing.T) {
		r := newRestoreRig(t, 3)
		if code, out, errb := r.verify(); code != 1 || !strings.Contains(out, "holds no witnessed checkpoint") {
			t.Fatalf("%d\n%s%s", code, out, errb)
		}
		code, out, errb := runCLI("restore", "verify", "--dsn", r.dsn, "--no-witness")
		if code != 0 || !strings.Contains(out, "witness: not checked") || !strings.Contains(out, "PASS:") {
			t.Fatalf("--no-witness: %d\n%s%s", code, out, errb)
		}
		cp, root := r.signed(r.hashes(3, 0))
		r.hold(cp, root, 3)
		if code, out, errb := runCLI("restore", "verify", "--dsn", r.dsn, "--no-witness"); code != 1 || !strings.Contains(out, "pass --witness-policy") {
			t.Fatalf("--no-witness with a witnessed checkpoint: %d\n%s%s", code, out, errb)
		}
	})
}

func TestRestoreVerifyUsage(t *testing.T) {
	t.Setenv("CLEARANCE_DSN", "")
	t.Setenv("CLEARANCE_LEDGER_WITNESS_POLICY_FILE", "")
	for _, args := range [][]string{
		{"restore", "verify", "--no-witness"},
		{"restore", "verify", "--dsn", "x"},
		{"restore", "verify", "--dsn", "x", "--no-witness", "--witness-policy", "p"},
		{"restore", "verify", "--dsn", "x", "--no-witness", "extra"},
		{"restore", "verify", "--dsn", "x", "--no-witness", "--timeout", "0s"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
}
