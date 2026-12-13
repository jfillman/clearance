package ledger_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
)

func signedCheckpoint(t *testing.T, o string, size uint64, signers ...note.Signer) []byte {
	t.Helper()
	cp := f_log.Checkpoint{Origin: o, Size: size, Hash: bytes.Repeat([]byte{7}, 32)}.Marshal()
	raw, err := note.Sign(&note.Note{Text: string(cp)}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ParseCheckpointNote accepts only a note the log signed under one of the keys given, under the log's own name, and
// reports Witnessed only when a policy is given and the witnesses' countersignatures satisfy it.
func TestParseCheckpointNoteRefusalsAndWitnessing(t *testing.T) {
	k := newKey(t, origin)
	other := newKey(t, origin) // same name, different key
	wk := newKey(t, "w1")
	ws, err := f_note.NewSignerForCosignatureV1(wk.skey)
	if err != nil {
		t.Fatal(err)
	}
	policy := []byte(fmt.Sprintf("witness w1 %s http://127.0.0.1:1\nquorum w1\n", wk.cosig))
	keys := []note.Verifier{k.vkey}

	if _, err := ledger.ParseCheckpointNote(signedCheckpoint(t, origin, 3, k.signer), nil, nil); err == nil {
		t.Error("no log key: parsed")
	}
	cp, err := ledger.ParseCheckpointNote(signedCheckpoint(t, origin, 3, k.signer), keys, nil)
	if err != nil || cp.Size != 3 || cp.Origin != origin || cp.Witnessed || len(cp.Root) != 32 {
		t.Fatalf("log-signed, no policy: %+v %v", cp, err)
	}
	// A key the caller does not hold, though it signs under the log's name, is not the log.
	if _, err := ledger.ParseCheckpointNote(signedCheckpoint(t, origin, 3, other.signer), keys, nil); err == nil {
		t.Error("a note signed by an unknown key under the log's name was accepted")
	}
	// A note for another log, even correctly signed by a held key, is refused.
	if _, err := ledger.ParseCheckpointNote(signedCheckpoint(t, "someone-else", 3, k.signer), keys, nil); err == nil {
		t.Error("a checkpoint of another origin was accepted")
	}
	// Altered text breaks the signature.
	good := signedCheckpoint(t, origin, 3, k.signer)
	if _, err := ledger.ParseCheckpointNote(bytes.Replace(good, []byte("\n3\n"), []byte("\n4\n"), 1), keys, nil); err == nil {
		t.Error("an altered tree size was accepted")
	}
	// A cosignature alone does not make the log's checkpoint.
	if _, err := ledger.ParseCheckpointNote(signedCheckpoint(t, origin, 3, ws), []note.Verifier{k.vkey}, policy); err == nil {
		t.Error("a note with no log signature was accepted")
	}
	// A policy that does not parse is an error, not "no witness".
	if _, err := ledger.ParseCheckpointNote(good, keys, []byte("quorum nobody\n")); err == nil {
		t.Error("a bad witness policy was accepted")
	}

	cosigned := signedCheckpoint(t, origin, 3, k.signer, ws)
	cp, err = ledger.ParseCheckpointNote(cosigned, keys, policy)
	if err != nil || !cp.Witnessed || len(cp.Cosigned) != 1 || cp.Cosigned[0] != "w1" {
		t.Fatalf("cosigned under the policy: %+v %v", cp, err)
	}
	cp, err = ledger.ParseCheckpointNote(good, keys, policy)
	if err != nil || cp.Witnessed || len(cp.Cosigned) != 0 {
		t.Fatalf("no cosignature under a policy must not count as witnessed: %+v %v", cp, err)
	}
	cp, err = ledger.ParseCheckpointNote(cosigned, keys, nil)
	if err != nil || cp.Witnessed {
		t.Fatalf("with no policy nothing is witnessed, however many cosignatures: %+v %v", cp, err)
	}
	// A rotation keeps the name: a retired key's checkpoints still verify when listed after the key in use.
	cp, err = ledger.ParseCheckpointNote(signedCheckpoint(t, origin, 2, other.signer), []note.Verifier{k.vkey, other.vkey}, nil)
	if err != nil || cp.Size != 2 {
		t.Fatalf("retired key: %+v %v", cp, err)
	}
}

func TestTreeLeafHashAndTamperedInclusion(t *testing.T) {
	var entries [][]byte
	for i := 0; i < 5; i++ {
		h := sha256.Sum256([]byte{byte(i)})
		entries = append(entries, h[:])
	}
	tree := ledger.NewTree(entries)
	if tree.Size() != 5 {
		t.Fatal(tree.Size())
	}
	// RFC 6962 leaf hash is SHA-256(0x00 || entry), not the entry itself.
	want := sha256.Sum256(append([]byte{0}, entries[2]...))
	if !bytes.Equal(tree.LeafHash(2), want[:]) {
		t.Fatalf("leaf hash %x", tree.LeafHash(2))
	}
	root, err := tree.Root(5)
	if err != nil {
		t.Fatal(err)
	}
	path, err := tree.Prove(2, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.VerifyInclusion(2, 5, entries[2], path, root); err != nil {
		t.Fatal(err)
	}
	if err := ledger.VerifyInclusion(3, 5, entries[2], path, root); err == nil {
		t.Error("proof accepted for the wrong index")
	}
	if err := ledger.VerifyInclusion(2, 5, entries[3], path, root); err == nil {
		t.Error("proof accepted for another entry")
	}
	bad := append([]byte(nil), root...)
	bad[0] ^= 1
	if err := ledger.VerifyInclusion(2, 5, entries[2], path, bad); err == nil {
		t.Error("proof accepted against another root")
	}
	if _, err := tree.Prove(-1, 5); err == nil {
		t.Error("negative seq")
	}
	if _, err := tree.Prove(0, 6); err == nil {
		t.Error("size past the tree")
	}
	if r, err := tree.Root(0); err != nil || len(r) != 32 {
		t.Errorf("empty root: %x %v", r, err)
	}
	if _, err := tree.Root(-1); err == nil {
		t.Error("negative root size")
	}
}

func TestKeyFilesRoundTripAndRefusals(t *testing.T) {
	dir := t.TempDir()
	skey, vkey, cosig, err := ledger.GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(skey, "PRIVATE+KEY+") || !strings.HasPrefix(vkey, origin+"+") || cosig == vkey {
		t.Fatal("unexpected key forms")
	}
	if _, _, _, err := ledger.GenerateKey("bad name"); err == nil {
		t.Error("a key name with a space")
	}
	kf := filepath.Join(dir, "log.key")
	if err := ledger.WriteKeyFile(kf, skey); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(kf); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", st, err)
	}
	if err := ledger.WriteKeyFile(kf, "PRIVATE+KEY+replacement"); err == nil {
		t.Fatal("WriteKeyFile replaced an existing key")
	}
	if b, _ := os.ReadFile(kf); strings.TrimSpace(string(b)) != skey {
		t.Fatal("the existing key was altered")
	}
	if err := ledger.WriteKeyFile(filepath.Join(dir, "no", "such", "dir", "k"), skey); err == nil {
		t.Error("write into a missing directory")
	}

	lk, err := ledger.LoadLogKey(kf, "")
	if err != nil || lk.Origin() != origin || len(lk.Verifiers) != 1 {
		t.Fatalf("%+v %v", lk, err)
	}
	if _, err := ledger.LoadLogKey(filepath.Join(dir, "missing"), ""); err == nil {
		t.Error("missing key file")
	}
	junk := filepath.Join(dir, "junk")
	_ = os.WriteFile(junk, []byte("not a key\n"), 0o600)
	_, err = ledger.LoadLogKey(junk, "")
	if err == nil || strings.Contains(err.Error(), "not a key\n") {
		t.Errorf("junk key: %v", err)
	}

	// Retired keys: comments and blank lines are skipped; the key in use stays first.
	_, oldVkey, _, _ := ledger.GenerateKey(origin)
	rf := filepath.Join(dir, "retired")
	_ = os.WriteFile(rf, []byte("# old keys\n\n"+oldVkey+" # rotated out\n"), 0o600)
	lk, err = ledger.LoadLogKey(kf, rf)
	if err != nil || len(lk.Verifiers) != 2 || lk.Verifiers[0].Name() != origin {
		t.Fatalf("retired: %+v %v", lk, err)
	}
	if _, err := ledger.LoadLogKey(kf, filepath.Join(dir, "no-retired")); err == nil {
		t.Error("missing retired file")
	}
	_ = os.WriteFile(rf, []byte("garbage\n"), 0o600)
	if _, err := ledger.LoadLogKey(kf, rf); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("garbage retired key: %v", err)
	}
	_, renamed, _, _ := ledger.GenerateKey("another-log")
	_ = os.WriteFile(rf, []byte(renamed+"\n"), 0o600)
	if _, err := ledger.LoadLogKey(kf, rf); err == nil || !strings.Contains(err.Error(), "keeps the log's name") {
		t.Errorf("a retired key under another name must be refused: %v", err)
	}

	// Witness key.
	wskey, _, _, _ := ledger.GenerateKey("w")
	wf := filepath.Join(dir, "w.key")
	if err := ledger.WriteKeyFile(wf, wskey); err != nil {
		t.Fatal(err)
	}
	if s, err := ledger.LoadWitnessKey(wf); err != nil || s.Name() != "w" {
		t.Fatalf("%v %v", s, err)
	}
	if _, err := ledger.LoadWitnessKey(junk); err == nil {
		t.Error("junk witness key")
	}
	if _, err := ledger.LoadWitnessKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing witness key")
	}

	// Trusted logs.
	lv := filepath.Join(dir, "logs")
	_ = os.WriteFile(lv, []byte("# trusted\n"+vkey+"\n"+oldVkey+"\n"), 0o600)
	vs, err := ledger.LoadLogVerifiers(lv)
	if err != nil || len(vs) != 2 {
		t.Fatalf("%v %v", vs, err)
	}
	_ = os.WriteFile(lv, []byte("# nothing\n\n"), 0o600)
	if _, err := ledger.LoadLogVerifiers(lv); err == nil {
		t.Error("an empty trust list must be refused, not trust nothing silently")
	}
	_ = os.WriteFile(lv, []byte(vkey+"\nnope\n"), 0o600)
	if _, err := ledger.LoadLogVerifiers(lv); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("bad line: %v", err)
	}
	if _, err := ledger.LoadLogVerifiers(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing trust file")
	}
}
