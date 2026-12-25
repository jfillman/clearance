package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

// file writes b to a new file and returns its name.
func (r *restoreRig) file(name string, b []byte) string {
	r.t.Helper()
	p := filepath.Join(r.t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		r.t.Fatal(err)
	}
	return p
}

// withFile runs the check with cp as the checkpoint file and the log's key in a --log-keys file.
func (r *restoreRig) withFile(cp []byte, extra ...string) (int, string, string) {
	r.t.Helper()
	return r.verify(append([]string{"--checkpoint", r.file("checkpoint.txt", cp), "--log-keys", r.file("log-vkeys.txt", []byte(r.logVKey+"\n"))}, extra...)...)
}

// exec runs one statement on the rig's database.
func (r *restoreRig) exec(sql string, args ...any) {
	r.t.Helper()
	conn, err := pgx.Connect(context.Background(), r.dsn)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), sql, args...); err != nil {
		r.t.Fatal(err)
	}
}

// mintedKey puts the log's public key in the database's key table, as a core that minted its key has it.
func (r *restoreRig) mintedKey() {
	r.t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.SplitN(r.logVKey, "+", 3)[2]) // <name>+<hash>+<1 and the key>
	if err != nil || len(raw) != 33 {
		r.t.Fatalf("the log's vkey: %d bytes, %v", len(raw), err)
	}
	pub := raw[1:]
	if err := r.st.Atomic(context.Background(), func(tx store.Tx) error {
		return tx.(store.LedgerKeyWriter).AddLedgerKey(context.Background(), store.LedgerKey{KeyID: ledger.KeyID(pub), Origin: restoreOrigin, Generation: 1,
			PublicKey: pub, NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	}); err != nil {
		r.t.Fatal(err)
	}
}

// rewriteFrom changes record at and recomputes its hash and every hash after it: a chain that verifies and is another
// one.
func (r *restoreRig) rewriteFrom(at int) {
	r.t.Helper()
	recs, err := r.st.Records(context.Background(), 0, 1000)
	if err != nil {
		r.t.Fatal(err)
	}
	prev := recs[at]["prev_hash"].(string)
	for i := at; i < len(recs); i++ {
		m := map[string]any(recs[i])
		delete(m, "hash")
		m["prev_hash"] = prev
		if i == at {
			m["target"] = "a changed target"
		}
		c, err := canon.Canonical(m)
		if err != nil {
			r.t.Fatal(err)
		}
		h := canon.SHA256Hex(c)
		m["hash"] = h
		text, err := json.Marshal(m)
		if err != nil {
			r.t.Fatal(err)
		}
		r.exec(`UPDATE clearance_evidence SET hash = $2, prev_hash = $3, record = $4::text::jsonb WHERE seq = $1`, int64(i), h, prev, string(text))
		prev = h
	}
}

func (r *restoreRig) wantMarkers(n int) {
	r.t.Helper()
	if u, a := unclearedMarkers(r.t, r.dsn); u != n || a != n {
		r.t.Errorf("markers: %d of %d, want %d", u, a, n)
	}
}

func wantAll(t *testing.T, code, want int, out, errb string, parts ...string) {
	t.Helper()
	if code != want {
		t.Fatalf("exit %d, want %d\n%s%s", code, want, out, errb)
	}
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Fatalf("no %q in\n%s%s", p, out, errb)
		}
	}
}

// A database restored to a point after the last records and before their checkpoint was stored: the check fails
// without the newer checkpoint and passes with it.
func TestRestoreVerifyNewerCheckpointPasses(t *testing.T) {
	t.Run("an older stored checkpoint", func(t *testing.T) {
		r := newRestoreRig(t, 14)
		cp, root := r.signed(r.hashes(10, 0))
		r.hold(cp, root, 10)
		newer, _ := r.signed(r.hashes(12, 0))
		newer = r.witnessFirst(newer)
		code, out, errb := r.verify()
		wantAll(t, code, 1, out, errb, "cosigned 12 records, more than the database's checkpoint (10); the chain holds 14, but the root the witness signed at 12 cannot be checked from here (it needs the log's checkpoint of that size); ",
			"--checkpoint <file>", "ledger/checkpoint.txt", "FAIL: the restore could not be confirmed against every witness")
		code, out, errb = r.withFile(newer)
		wantAll(t, code, 0, out, errb, "chain root at 10: matches the witnessed checkpoint", "chain root at 12: matches the checkpoint file",
			"holds the same checkpoint (12 records)", "2 record(s) after the witnessed head are not yet witnessed", "PASS: ", "every witness cosigned (12 records)")
		r.wantMarkers(0)
		if n := r.witness.Size(restoreOrigin); n != 12 {
			t.Fatalf("the check moved the witness to %d", n)
		}
	})
	t.Run("no stored checkpoint", func(t *testing.T) {
		r := newRestoreRig(t, 12)
		newer, _ := r.signed(r.hashes(12, 0))
		newer = r.witnessFirst(newer)
		code, out, errb := r.verify()
		wantAll(t, code, 1, out, errb, "FAIL: the database holds no witnessed checkpoint", "--checkpoint <file>", "ledger/checkpoint.txt")
		code, out, errb = r.withFile(newer)
		wantAll(t, code, 0, out, errb, "witnessed checkpoint: the database holds none", "PASS: ", "every witness cosigned (12 records)")
		r.wantMarkers(0)
	})
	t.Run("the log key is in the database", func(t *testing.T) {
		r := newRestoreRig(t, 12)
		r.mintedKey()
		newer, _ := r.signed(r.hashes(12, 0))
		newer = r.witnessFirst(newer)
		code, out, errb := r.verify("--checkpoint", r.file("cp", newer))
		wantAll(t, code, 0, out, errb, "PASS: ")
	})
	// The file an operator has: the one in an evidence packet made while the database still held the checkpoint.
	t.Run("the checkpoint of an evidence packet", func(t *testing.T) {
		r := newRestoreRig(t, 12)
		newer, root := r.signed(r.hashes(12, 0))
		r.hold(r.witnessFirst(newer), root, 12)
		dir := filepath.Join(t.TempDir(), "packet")
		if code, out, errb := runCLI("packet", "--dsn", r.dsn, "--out", dir, "--from", "2026-01-01", "--to", "2026-01-02", "--format", "json"); code != 0 {
			t.Fatalf("packet: %d\n%s%s", code, out, errb)
		}
		r.exec(`DELETE FROM clearance_ledger_checkpoints`)
		code, out, errb := r.verify("--checkpoint", filepath.Join(dir, "ledger", "checkpoint.txt"), "--log-keys", r.file("k", []byte("# the log\n\n"+r.logVKey+"\n")))
		wantAll(t, code, 0, out, errb, "PASS: ")
	})
}

// A file that cannot be used is refused by name (exit 2, REFUSED) and is never a finding (exit 1, FAIL, a marker).
// Each file but the one of the right tree says something the chain does not hold, so a missing check would record a
// finding.
func TestRestoreVerifyRefusesTheCheckpointFile(t *testing.T) {
	r := newRestoreRig(t, 12)
	cp, root := r.signed(r.hashes(10, 0))
	r.hold(cp, root, 10)
	good, _ := r.signed(r.hashes(12, 0))
	good = r.witnessFirst(good)

	signer := func(name string) (note.Signer, string) {
		s, v, _, err := ledger.GenerateKey(name)
		if err != nil {
			t.Fatal(err)
		}
		k, _, err := f_note.NewEd25519SignerVerifier(s)
		if err != nil {
			t.Fatal(err)
		}
		return k, v
	}
	wskey, _, wcosig, err := ledger.GenerateKey("refusal-witness")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := f_note.NewSignerForCosignatureV1(wskey)
	if err != nil {
		t.Fatal(err)
	}
	sskey, _, _, err := ledger.GenerateKey("a-stranger")
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := f_note.NewSignerForCosignatureV1(sskey)
	if err != nil {
		t.Fatal(err)
	}
	// This policy's witness signs here in the test, so a file can be well cosigned and still wrong in one other way.
	policy := r.file("policy", []byte(fmt.Sprintf("witness w %s %s\nquorum w\n", wcosig, r.srv.URL)))
	made := func(origin string, size uint64, hash []byte, signers ...note.Signer) []byte {
		b, err := note.Sign(&note.Note{Text: string(f_log.Checkpoint{Origin: origin, Size: size, Hash: hash}.Marshal())}, signers...)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	other := sha256.Sum256([]byte("another tree"))
	otherLog, otherLogKey := signer("another-log")
	impostor, _ := signer(restoreOrigin)
	keys := r.file("keys", []byte(r.logVKey+"\n"))
	wrong := made(restoreOrigin, 12, other[:], r.logSign, ws)

	refused := func(name, keys string, file []byte, want string) {
		t.Run(name, func(t *testing.T) {
			code, out, errb := runCLI("restore", "verify", "--dsn", r.dsn, "--witness-policy", policy, "--checkpoint", r.file("cp", file), "--log-keys", keys)
			wantAll(t, code, 2, out, errb, "REFUSED: ", want, "nothing was recorded")
			if strings.Contains(out, "FAIL") || strings.Contains(out, "PASS") || strings.Contains(out, "finding") {
				t.Fatalf("a refusal reads as a verdict on the chain:\n%s", out)
			}
			r.wantMarkers(0)
		})
	}
	refused("another log", keys, made("another-log", 12, other[:], otherLog, ws), `is of another log: it names "another-log", this database's log is "`+restoreOrigin+`"`)
	refused("another log with its own keys", r.file("k", []byte(otherLogKey+"\n")), made("another-log", 12, other[:], otherLog, ws), "is of another log")
	refused("this log's name under another key", keys, made(restoreOrigin, 12, other[:], impostor, ws), "not signed by the log")
	refused("log keys of another log", r.file("k", []byte(otherLogKey+"\n")), wrong, "are of different logs")
	refused("a changed size", keys, bytes.Replace(wrong, []byte("\n12\n"), []byte("\n11\n"), 1), "does not verify")
	flipped := bytes.Clone(wrong)
	at := bytes.Index(flipped, []byte("\n12\n")) + 4
	if flipped[at]++; flipped[at] > 'z' || flipped[at] > '9' && flipped[at] < 'A' || flipped[at] > 'Z' && flipped[at] < 'a' {
		flipped[at] = 'A'
	}
	refused("a changed root", keys, flipped, "does not verify")
	refused("no cosignature", keys, made(restoreOrigin, 12, other[:], r.logSign), "is not cosigned as the witness policy asks")
	refused("a stranger's cosignature", keys, made(restoreOrigin, 12, other[:], r.logSign, stranger), "is not cosigned as the witness policy asks")
	refused("no signature of the log", keys, made(restoreOrigin, 12, other[:], ws), "not signed by the log")
	refused("smaller than the stored checkpoint", keys, made(restoreOrigin, 9, other[:], r.logSign, ws), "it covers 9 records, the stored one 10")
	refused("a short root", keys, made(restoreOrigin, 12, other[:8], r.logSign, ws), "root is 8 bytes")
	refused("not a checkpoint", keys, []byte("hello\n"), "is not a checkpoint")
	refused("empty", keys, nil, "is not a checkpoint")
	refused("too large", keys, append(bytes.Clone(wrong), bytes.Repeat([]byte("x"), maxCheckpointFile)...), "is over 16384 bytes")
	refused("no key in the keys file", r.file("k", []byte("# none\n")), wrong, "holds no key")
	refused("a keys file that is not one", r.file("k", []byte("nonsense\n")), wrong, "line 1 is not a signed-note verifier key")
	refused("no keys file", filepath.Join(t.TempDir(), "nope"), wrong, "--log-keys file cannot be read")

	t.Run("no checkpoint file", func(t *testing.T) {
		code, out, errb := r.verify("--checkpoint", filepath.Join(t.TempDir(), "nope"), "--log-keys", keys)
		wantAll(t, code, 2, out, errb, "REFUSED: the checkpoint file cannot be read")
	})
	t.Run("one of two witnesses the policy asks for", func(t *testing.T) {
		raw, err := os.ReadFile(r.policy)
		if err != nil {
			t.Fatal(err)
		}
		both := strings.Split(string(raw), "\n")[0] + fmt.Sprintf("\nwitness w %s %s/second\ngroup g all restore-witness w\nquorum g\n", wcosig, r.srv.URL)
		code, out, errb := runCLI("restore", "verify", "--dsn", r.dsn, "--witness-policy", r.file("both", []byte(both)), "--checkpoint", r.file("cp", good), "--log-keys", keys)
		wantAll(t, code, 2, out, errb, "REFUSED: ", "is not cosigned as the witness policy asks")
	})
	r.exec(`DELETE FROM clearance_ledger_checkpoints`)
	empty := sha256.Sum256(nil)
	refused("of no record", keys, made(restoreOrigin, 0, empty[:], r.logSign, ws), "covers no record")
	// The rig is sound: an accepted file of the wrong tree is a finding, against the chain and from the witness that
	// holds the right one.
	t.Run("control", func(t *testing.T) {
		code, out, errb := runCLI("restore", "verify", "--dsn", r.dsn, "--witness-policy", policy, "--checkpoint", r.file("cp", wrong), "--log-keys", keys)
		wantAll(t, code, 1, out, errb, "the restored chain's first 12 records hash to ", "cosigned a different tree", "FAIL: ")
		r.wantMarkers(2)
	})
}

// Key source file: the database holds no key of the log, so the command cannot verify the file and says what is
// missing.
func TestRestoreVerifyCheckpointNeedsLogKeys(t *testing.T) {
	r := newRestoreRig(t, 12)
	newer, _ := r.signed(r.hashes(12, 0))
	file := r.file("cp", r.witnessFirst(newer))
	want := []string{"REFUSED: the database holds no public key of the log", "key source file", "--log-keys <file>"}
	code, out, errb := r.verify("--checkpoint", file)
	wantAll(t, code, 2, out, errb, want...)
	r.wantMarkers(0)
	// A backup from before the core had a table of log keys is the same case, not an error.
	r.exec(`DROP TABLE clearance_ledger_keys`)
	code, out, errb = r.verify("--checkpoint", file)
	wantAll(t, code, 2, out, errb, want...)
}

// A verified checkpoint the chain does not hold is a finding about the chain: exit 1, and a chain-suspect marker.
func TestRestoreVerifyNewerCheckpointFindings(t *testing.T) {
	for _, stored := range []bool{true, false} {
		t.Run(fmt.Sprintf("larger than the chain, stored checkpoint %v", stored), func(t *testing.T) {
			r := newRestoreRig(t, 10)
			if stored {
				cp, root := r.signed(r.hashes(10, 0))
				r.hold(cp, root, 10)
			}
			newer, _ := r.signed(r.hashes(10, 5))
			newer = r.witnessFirst(newer)
			for i := 0; i < 2; i++ {
				code, out, errb := r.withFile(newer)
				wantAll(t, code, 1, out, errb, "holds 10 records and a newer witnessed checkpoint of its log covers 15: records 10 to 14 are missing",
					"as chain-suspect marker", "FAIL: the restored chain does not continue from the witnessed head")
				if strings.Contains(out, "REFUSED") {
					t.Fatalf("a finding reads as a refusal:\n%s", out)
				}
				r.wantMarkers(1)
			}
		})
		t.Run(fmt.Sprintf("a changed record and every hash after it, stored checkpoint %v", stored), func(t *testing.T) {
			r := newRestoreRig(t, 14)
			newer, _ := r.signed(r.hashes(12, 0))
			newer = r.witnessFirst(newer)
			at := 3
			if stored { // past what the stored checkpoint covers: only the newer one shows it
				cp, root := r.signed(r.hashes(10, 0))
				r.hold(cp, root, 10)
				at = 11
			}
			r.rewriteFrom(at)
			code, out, errb := r.withFile(newer)
			wantAll(t, code, 1, out, errb, "chain: ok 14 head ", "the restored chain's first 12 records hash to ", "a record below 12 was changed",
				"finding recorded as chain-suspect marker", "FAIL: the restored chain does not continue from the witnessed head")
			r.wantMarkers(1)
		})
	}
	t.Run("a size past any chain", func(t *testing.T) {
		n := newerCheckpoint{size: math.MaxUint64}
		f, err := n.against(10)
		if err != nil || f == nil || f.seq != 10 || n.asked(10).seq != 10 {
			t.Fatalf("%+v %v", f, err)
		}
	})
	// The root stands on the records: a record changed under hashes left as they were does not verify at all.
	t.Run("a changed record under the old hashes", func(t *testing.T) {
		r := newRestoreRig(t, 12)
		newer, _ := r.signed(r.hashes(12, 0))
		newer = r.witnessFirst(newer)
		r.exec(`UPDATE clearance_evidence SET record = jsonb_set(record, '{target}', '"a changed target"') WHERE seq = 5`)
		code, out, errb := r.withFile(newer)
		wantAll(t, code, 1, out, errb, "chain: bad seq 5", "FAIL: the restored chain does not verify")
	})
	t.Run("a witness that cosigned another tree of the file's size", func(t *testing.T) {
		r := newRestoreRig(t, 12)
		es := r.hashes(12, 0)
		h := sha256.Sum256([]byte("another history"))
		forked, _ := r.signed(append(append([][]byte{}, es[:11]...), h[:]))
		r.witnessFirst(forked)
		newer, _ := r.signed(es)
		// quorum none: the policy asks for no cosignature, and still names a witness to ask
		raw, err := os.ReadFile(r.policy)
		if err != nil {
			t.Fatal(err)
		}
		r.policy = r.file("policy", []byte(strings.Replace(string(raw), "quorum restore-witness", "quorum none", 1)))
		code, out, errb := r.withFile(newer)
		wantAll(t, code, 1, out, errb, "cosigned a different tree of 12 records than the checkpoint file", "finding recorded as chain-suspect marker")
		r.wantMarkers(1)
	})
}

// The file proves what it covers and nothing after it.
func TestRestoreVerifyWitnessBeyondTheFile(t *testing.T) {
	r := newRestoreRig(t, 14)
	cp, root := r.signed(r.hashes(8, 0))
	r.hold(cp, root, 8)
	older, _ := r.signed(r.hashes(10, 0))
	latest, _ := r.signed(r.hashes(13, 0))
	r.witnessFirst(latest)
	// The policy's second witness cosigned the file, so the file is good; the first has gone on to 13.
	skey, _, cosig, err := ledger.GenerateKey("second")
	if err != nil {
		t.Fatal(err)
	}
	s, err := f_note.NewSignerForCosignatureV1(skey)
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(older, note.VerifierList(mustVerifier(t, r.logVKey)))
	if err != nil {
		t.Fatal(err)
	}
	older, err = note.Sign(n, s)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(r.policy)
	if err != nil {
		t.Fatal(err)
	}
	r.policy = r.file("policy", []byte(strings.Split(string(raw), "\n")[0]+fmt.Sprintf("\nwitness second %s %s/second\ngroup g any restore-witness second\nquorum g\n", cosig, r.srv.URL)))
	code, out, errb := r.withFile(older)
	wantAll(t, code, 1, out, errb, "chain root at 10: matches the checkpoint file",
		"witness restore-witness cosigned 13 records, more than the checkpoint file (10); the chain holds 14, but the root the witness signed at 13 cannot be checked from here (it needs the log's checkpoint of that size)",
		"FAIL: the restore could not be confirmed against every witness")
	r.wantMarkers(0)
}

func mustVerifier(t *testing.T, vkey string) note.Verifier {
	t.Helper()
	v, err := f_note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRestoreVerifyCheckpointUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--witness-policy", "p", "--log-keys", "k"},
		{"--witness-policy", "p", "--checkpoint", ""},
		{"--witness-policy", "p", "--checkpoint", "c", "--log-keys", ""},
		{"--no-witness", "--checkpoint", "c"},
	} {
		code, out, errb := runCLI(append([]string{"restore", "verify", "--dsn", "x"}, args...)...)
		if code != 2 || out != "" || !strings.Contains(errb, "restore verify: --") {
			t.Errorf("%q: exit %d %q %q", args, code, out, errb)
		}
	}
}
