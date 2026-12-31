package gate_test

import (
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clearancehq.dev/clearance/internal/evidence"
	"clearancehq.dev/clearance/internal/gate"
	"clearancehq.dev/clearance/internal/packet"
	"clearancehq.dev/clearance/internal/verify"
)

// packetSubject builds the packet of the hours around T0, writes it to a new directory and returns that and the digest
// the packet names for change id.
func (f *fixture) packetSubject(t *testing.T, id string) (dir, sha string) {
	t.Helper()
	f.clock.advance(time.Minute)
	res, err := packet.Build(f.ctx, f.st, packet.Params{From: T0.Add(-time.Hour), To: f.clock.now(), Now: f.clock.now(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(f.ctx, dir, res, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Packet.Changes {
		if c.ID == id && c.Subject != nil {
			return dir, strings.TrimPrefix(c.Subject.SHA256, "sha256:")
		}
	}
	t.Fatalf("the packet has no subject for %s", id)
	return "", ""
}

// syncedAs reports that a sync applied the objects of tree under change id, with a subject of the provider's own.
func (f *fixture) syncedAs(t *testing.T, id, tree string) int64 {
	t.Helper()
	ev := map[string]any{"ts": evidence.ISO(f.clock.now()), "tool": "deploy.outcome", "boundary": "deployment", "app": "gate-api",
		"destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"},
		"target":      "t", "principal": "p", "result": "applied", "change": map[string]any{"id": id},
		"subject": map[string]any{"kind": "manifest-tree", "digests": map[string]any{"sha256": tree}},
		"outcome": map[string]any{"applied": true, "digests": map[string]any{"sha256": tree}}}
	rec, err := f.svc.RecordOutcome(f.ctx, ev, evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := gate.SeqInt(rec["seq"])
	return seq
}

func (f *fixture) clearedBy(t *testing.T, id string, people ...string) {
	t.Helper()
	for _, p := range people {
		if _, err := f.svc.Clear(f.ctx, principals[p], id, ""); err != nil {
			t.Fatal(p, err)
		}
	}
}

// A waiting change took another tree, and that tree was cleared, applied and attested. The packet names the tree that was
// cleared, not the one of the change's first record, and the attestation of it verifies.
func TestAPacketNamesTheTreeThatWasCleared(t *testing.T) {
	first, second := treeOf("1"), treeOf("2")
	f, ks := withTokens(t)
	a, _, _, _ := attestorFor(t, f)
	held := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": first}))
	f.clearedBy(t, held.ID, "erin") // one of two people, for the first tree
	if again := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": second})); again.ID != held.ID || again.State != gate.StateHolding {
		t.Fatalf("%s is %s, not the held change %s", again.ID, again.State, held.ID)
	}
	f.clearedBy(t, held.ID, "root", "erin")
	if c := f.get(t, held.ID); c.State != gate.StateCleared {
		t.Fatal(c.State)
	}
	seq := f.syncedAs(t, held.ID, second)
	if err := a.Process(f.ctx, held.ID, seq); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.attestation(t, held.ID); !ok {
		t.Fatal("not attested: the test proves nothing")
	}

	dir, sha := f.packetSubject(t, held.ID)
	if sha != second {
		t.Errorf("the packet names tree %.12s; the cleared one is %.12s and the replaced one %.12s", sha, second, first)
	}
	var keys []byte
	for _, k := range ks {
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	checked := false
	for _, c := range verify.Verify(dir, verify.Options{AttestKeys: keys, AttestKeysSrc: "test"}).Checks {
		if c.Name == "attestation of "+held.ID {
			checked = true
			if c.Status != verify.Pass {
				t.Errorf("a good attestation does not verify: %s: %s %v", c.Status, c.Detail, c.Findings)
			}
		}
	}
	if !checked {
		t.Error("clearance verify did not check the attestation")
	}
}

// The same without any attestation, where no check would fail; and a provider's own subject does not replace the gate's.
func TestAPacketSubjectFollowsTheGatesRecords(t *testing.T) {
	first, second, other := treeOf("1"), treeOf("2"), treeOf("3")
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, f *fixture, id string)
		want string
	}{
		{"cleared", func(t *testing.T, f *fixture, id string) { f.clearedBy(t, id, "root", "erin") }, second},
		{"cleared, and a provider names another tree", func(t *testing.T, f *fixture, id string) {
			f.clearedBy(t, id, "root", "erin")
			f.syncedAs(t, id, other)
		}, second},
		// One approval of the first tree is a deploy.clear too: it cleared nothing.
		{"denied after the replacement", func(t *testing.T, f *fixture, id string) {
			if _, err := f.svc.Deny(f.ctx, principals["erin"], id, "no", ""); err != nil {
				t.Fatal(err)
			}
		}, second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGate(t)
			held := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": first}))
			f.clearedBy(t, held.ID, "erin")
			f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": second}))
			tc.do(t, f, held.ID)
			if _, sha := f.packetSubject(t, held.ID); sha != tc.want {
				t.Errorf("the packet names tree %.12s, want %.12s", sha, tc.want)
			}
		})
	}
}

// Once a change is cleared, a registration with another tree is refused and writes nothing. So no record of the gate can name a
// tree that is newer than the cleared one.
func TestNoRecordNamesAnotherTreeAfterTheClear(t *testing.T) {
	first, second := treeOf("1"), treeOf("2")
	f := newGate(t)
	held := f.register(t, "ci", change(map[string]any{"objects": secret, "treeDigest": first}))
	f.clearedBy(t, held.ID, "root", "erin")
	n := len(f.records(t, ""))
	_, err := f.svc.Register(f.ctx, principals["ci"], change(map[string]any{"objects": secret, "treeDigest": second}))
	if r, _ := ruleOf(err); r != "DG-CHANGE-MISMATCH" {
		t.Fatalf("a cleared change took another tree: %v", err)
	}
	if got := len(f.records(t, "")); got != n {
		t.Errorf("%d new records", got-n)
	}
	if _, sha := f.packetSubject(t, held.ID); sha != first {
		t.Errorf("the packet names tree %.12s, want the cleared %.12s", sha, first)
	}
}
