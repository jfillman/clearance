package ledger_test

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

// pairOf is a witness-lab key entry for a key the test only holds the public half of.
func pairOf(v note.Verifier) keyPair { return keyPair{vkey: v} }

func logSigners(t *testing.T, r *rotRig) (oldV, newV note.Verifier) {
	t.Helper()
	ks := r.keys(t)
	if len(ks) != 2 {
		t.Fatalf("%d keys", len(ks))
	}
	return verifierOf(t, ks[0]), verifierOf(t, ks[1])
}

// The whole ledger across a switch: checkpoints before not_before are signed by the old key, those after it by the new
// one, a witness that learned the new key beforehand accepts both, and every record is provable against the checkpoint
// of the new key (the tree is one tree, consistent across the switch).
func TestCheckpointsAreConsistentAcrossTheSwitch(t *testing.T) {
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	rot, err := r.rot.Rotate(context.Background(), ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	oldV, newV := logSigners(t, r)
	lab := newLab(t, pairOf(oldV), pairOf(newV)) // the witness learned the pending key first, as the lead intends
	cfg := lab.config(t.TempDir(), r.key)
	s, err := ledger.Open(bg, cfg, r.st, r.st, r.clk.Now, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)

	// Before the switch.
	r.clk.Set(rot.NotBefore.Add(-time.Minute))
	run(t, s, "the records so far witnessed under the old key", witnessedAll(s, r.st))
	cp1, err := r.st.LedgerCheckpoint(bg)
	if err != nil {
		t.Fatal(err)
	}
	if !opensWith(cp1.Note, oldV) || opensWith(cp1.Note, newV) {
		t.Fatal("the checkpoint before the switch is not signed by the old key alone")
	}

	// After the switch: more records, a new checkpoint, signed by the new key and accepted by the witness.
	r.clk.Set(rot.NotBefore)
	appendN(t, r.st, "after", 4)
	run(t, s, "the new records witnessed under the new key", witnessedAll(s, r.st))
	cp2, err := r.st.LedgerCheckpoint(bg)
	if err != nil {
		t.Fatal(err)
	}
	if cp2.Size <= cp1.Size || !opensWith(cp2.Note, newV) || opensWith(cp2.Note, oldV) {
		t.Fatalf("the checkpoint after the switch (size %d, was %d) is not signed by the new key alone", cp2.Size, cp1.Size)
	}
	// Both checkpoints verify with the log's own verifiers, with the witness's quorum.
	for name, raw := range map[string][]byte{"old": cp1.Note, "new": cp2.Note} {
		cp, err := s.Log().ParseCheckpoint(raw)
		if err != nil || !cp.Witnessed {
			t.Fatalf("the %s-key checkpoint: %+v %v", name, cp, err)
		}
	}
	// Every record, from before and after the switch, proves against the latest checkpoint.
	for seq := int64(0); seq < cp2.Size; seq++ {
		recs, _ := r.st.Records(bg, seq, 1)
		h, _ := hex.DecodeString(recs[0]["hash"].(string))
		p, err := s.Log().Prove(bg, seq, h)
		if err != nil {
			t.Fatalf("record %d: %v", seq, err)
		}
		if err := ledger.VerifyProof(p); err != nil {
			t.Fatalf("record %d does not verify across the switch: %v", seq, err)
		}
		if a := assurance(t, r.st, seq); a != store.AssuranceCheckpointed {
			t.Fatalf("record %d: %s", seq, a)
		}
	}
	if st := s.Status(bg); st.State != ledger.StateCurrent {
		t.Fatalf("%+v", st)
	}
}

// A witness that has not learned the new key rejects the first new-key checkpoint: the core publishes nothing it
// rejected and reports it, and a tier 3 change waits (no new code: this is today's behaviour, now with a key switch).
func TestAWitnessThatDidNotLearnTheKeyRejectsTheSwitch(t *testing.T) {
	r := newRotRig(t, ledger.RotateOptions{Lead: 10 * time.Minute})
	rot, err := r.rot.Rotate(context.Background(), ledger.RotateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	oldV, _ := logSigners(t, r)
	lab := newLab(t, pairOf(oldV)) // never told about the new key
	s, err := ledger.Open(bg, lab.config(t.TempDir(), r.key), r.st, r.st, r.clk.Now, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSvc(t, s)
	r.clk.Set(rot.NotBefore.Add(-time.Minute))
	run(t, s, "witnessed under the old key", witnessedAll(s, r.st))
	before := s.Status(bg).Witnessed

	r.clk.Set(rot.NotBefore)
	appendN(t, r.st, "after", 3)
	deadline := time.Now().Add(20 * time.Second)
	for s.Status(bg).State != ledger.StateWitnessRejected && time.Now().Before(deadline) {
		s.Step(bg)
		time.Sleep(60 * time.Millisecond)
	}
	st := s.Status(bg)
	if st.State != ledger.StateWitnessRejected || !st.Holding || st.Witnessed != before {
		t.Fatalf("a witness that does not know the new key: %+v (witnessed was %d)", st, before)
	}
}
