package verify_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/statement"
	"github.com/jfillman/clearance/internal/verify"
)

func seenOpts(l *lab, file string) verify.Options {
	o := l.opts()
	o.SeenFile = file
	o.Now = func() time.Time { return time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC) }
	return o
}

func TestSeenNoteRecordsAndDetectsAFork(t *testing.T) {
	note := filepath.Join(t.TempDir(), "sub", "seen.json")
	l := newLab(t, labOpts{cosign: true})
	rep := verify.Verify(l.dir, seenOpts(l, note))
	c := wantStatus(t, rep, "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "first checkpoint of log") || !anyFinding(c, "recorded in") {
		t.Fatalf("%v", c.Findings)
	}
	// Seen again: same root, nothing new to record.
	c = wantStatus(t, verify.Verify(l.dir, seenOpts(l, note)), "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "seen before") {
		t.Fatalf("%v", c.Findings)
	}
	// A different tree of the same size and origin (another key, other records) is a fork against the note.
	l2 := newLab(t, labOpts{cosign: true, mutRecords: func(rs []map[string]any) { rs[0]["tool"] = "deploy.other" }})
	c = wantStatus(t, verify.Verify(l2.dir, seenOpts(l2, note)), "checkpoints seen before", verify.Fail)
	if !anyFinding(c, "FORK") {
		t.Fatalf("%v", c.Findings)
	}
	// A bigger and a smaller checkpoint of the same log.
	l3 := newLab(t, labOpts{cosign: true, records: 5})
	c = wantStatus(t, verify.Verify(l3.dir, seenOpts(l3, note)), "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "newer than the last checkpoint") {
		t.Fatalf("%v", c.Findings)
	}
	l4 := newLab(t, labOpts{cosign: true, records: 2})
	c = wantStatus(t, verify.Verify(l4.dir, seenOpts(l4, note)), "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "older than a checkpoint you have seen") {
		t.Fatalf("%v", c.Findings)
	}
	raw, err := os.ReadFile(note)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Logs map[string][]struct{ Size int64 }
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Logs[labOrigin]) != 3 {
		t.Fatalf("%v %s", err, raw)
	}
}

func TestSeenNoteIsNotWrittenOnWeakTrustOrFailure(t *testing.T) {
	dir := t.TempDir()
	// Keys taken from the packet: compared, never recorded.
	note := filepath.Join(dir, "a.json")
	l := newLab(t, labOpts{cosign: true})
	c := wantStatus(t, verify.Verify(l.dir, verify.Options{SeenFile: note}), "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "not recorded: its signature was not checked under log keys you supplied") {
		t.Fatalf("%v", c.Findings)
	}
	if _, err := os.Stat(note); err == nil {
		t.Fatal("a packet vouching for its own keys wrote into the note")
	}
	// Another check failed: not recorded.
	l2 := newLab(t, labOpts{cosign: true})
	if err := os.WriteFile(filepath.Join(l2.dir, "extra"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	note2 := filepath.Join(dir, "b.json")
	c = wantStatus(t, verify.Verify(l2.dir, seenOpts(l2, note2)), "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "the packet failed other checks") {
		t.Fatalf("%v", c.Findings)
	}
	// No checkpoint at all.
	l3 := newLab(t, labOpts{noCP: true})
	wantStatus(t, verify.Verify(l3.dir, seenOpts(l3, filepath.Join(dir, "c.json"))), "checkpoints seen before", verify.NotChecked)
	// Nothing asked for: no check.
	if find(verify.Verify(l.dir, l.opts()), "checkpoints seen before") != nil {
		t.Fatal("a seen check without a note")
	}
}

func TestSeenNoteThatIsNotOursIsNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	l := newLab(t, labOpts{cosign: true})
	for name, body := range map[string]string{"junk.json": "not json", "other.json": `{"schema":"something-else"}`} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, verify.Verify(l.dir, seenOpts(l, p)), "checkpoints seen before", verify.Fail)
		if got, _ := os.ReadFile(p); string(got) != body {
			t.Fatalf("%s was overwritten", name)
		}
	}
	// A directory where the note should be: unreadable.
	wantStatus(t, verify.Verify(l.dir, seenOpts(l, dir)), "checkpoints seen before", verify.Fail)
	// A note with no logs map is accepted and filled.
	p := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(p, []byte(`{"schema":"clearance.verify-seen/v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, verify.Verify(l.dir, seenOpts(l, p)), "checkpoints seen before", verify.Pass)
	// A note under a path that is not a directory cannot be read: a failure, not a silent fresh start.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, verify.Verify(l.dir, seenOpts(l, filepath.Join(blocker, "n.json"))), "checkpoints seen before", verify.Fail)
	// A note that cannot be written says so and does not fail the packet.
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	if os.Geteuid() == 0 {
		t.Skip("running as root: a read-only directory is still writable, so the unwritable-note case cannot be exercised")
	}
	c := wantStatus(t, verify.Verify(l.dir, seenOpts(l, filepath.Join(ro, "n.json"))), "checkpoints seen before", verify.Pass)
	if !anyFinding(c, "not recorded:") {
		t.Fatalf("%v", c.Findings)
	}
}

func run(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := verify.Main(args, &o, &e)
	return code, o.String(), e.String()
}

func TestMainPacketFlagsAndExitCodes(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	dir := t.TempDir()
	keys, pol := filepath.Join(dir, "k.txt"), filepath.Join(dir, "p.txt")
	_ = os.WriteFile(keys, l.vkeys, 0o644)
	_ = os.WriteFile(pol, l.policy, 0o644)
	seen := filepath.Join(dir, "seen.json")

	code, out, _ := run(l.dir, "--log-keys", keys, "--witness-policy", pol, "--seen-file", seen)
	// The lab has no observation scope, so the packet is complete but for that one check: exit 2, never 0.
	if code != 2 || !strings.Contains(out, "supplied by you ("+keys+")") || !strings.Contains(out, "NOT FULLY VERIFIED") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if _, err := os.Stat(seen); err != nil {
		t.Fatalf("the note was not written: %v", err)
	}
	// The directory may follow the flags.
	if code, _, _ = run("--no-seen", "--log-keys", keys, l.dir); code != 2 {
		t.Fatalf("exit %d", code)
	}
	// A tampered packet is exit 1.
	if err := os.WriteFile(filepath.Join(l.dir, "ledger", "log-keys.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ = run(l.dir, "--no-seen"); code != 1 || !strings.Contains(out, "FAILED") {
		t.Fatalf("exit %d\n%s", code, out)
	}

	for name, tc := range map[string][]string{
		"no arguments":            {},
		"not a directory":         {filepath.Join(dir, "nope")},
		"two directories":         {l.dir, l.dir},
		"unreadable log keys":     {l.dir, "--log-keys", filepath.Join(dir, "nope")},
		"unreadable policy":       {l.dir, "--witness-policy", filepath.Join(dir, "nope")},
		"identity without issuer": {l.dir, "--identity", "me"},
		"issuer without identity": {l.dir, "--issuer", "https://issuer.invalid"},
		"bad recipient keys":      {l.dir, "--recipient-keys", "noequals"},
		"recipient file missing":  {l.dir, "--recipient-keys", "r=" + filepath.Join(dir, "nope")},
		"bad product domain":      {l.dir, "--product-domain", "not a domain!"},
		"unknown flag":            {l.dir, "--frobnicate"},
		"statement flags alone":   {l.dir, "--status", "x"},
		"statement with a dir":    {l.dir, "--statement", "s.json"},
		"packet without sample":   {l.dir, "--packet", l.dir},
		"sample with a dir":       {l.dir, "--sample", "s.json"},
	} {
		if code, _, errOut := run(tc...); code != 2 {
			t.Errorf("%s: exit %d (stderr %q)", name, code, errOut)
		}
	}
	if code, _, _ := run(l.dir, "--no-seen", "--product-domain", "example.test"); code == 0 {
		t.Error("exit 0 for a packet that does not fully verify")
	}
}

func TestMainStatement(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	is := newIssuer(t)
	dir := t.TempDir()
	w := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	der, err := x509.MarshalPKIXPublicKey(is.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	keyFile := w("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	logKeys, policy := w("log.txt", l.vkeys), w("policy.txt", l.policy)
	statusFile := w("status.json", status(t, is, statement.Status{ID: stID, State: statement.StateValid, AsOf: time.Now().UTC().Format(time.RFC3339)}))
	env := w("st.json", statementFor(t, l, is, nil))
	code, out, _ := run("--statement", env, "--statement-issuer", "clearance", "--packet", l.dir)
	// No keys: checks 1 and 2 are not checked.
	if code != 2 || !strings.Contains(out, "clearance verify --statement") || !strings.Contains(out, "INCOMPLETE") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	code, out, _ = run("--statement", env, "--statement-keys", keyFile, "--statement-issuer", "clearance", "--packet", l.dir, "--log-keys", logKeys,
		"--witness-policy", policy, "--status", statusFile)
	// Everything supplied, but the lab's only witness is not known to be independent: not exit 0.
	if code != 2 || !strings.Contains(out, "[PASS] 7. not superseded or revoked") || !strings.Contains(out, "NOT INDEPENDENTLY WITNESSED") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	wv := strings.SplitN(l.witV, "+", 2)[0]
	code, out, _ = run("--statement", env, "--statement-keys", keyFile, "--statement-issuer", "clearance", "--packet", l.dir, "--log-keys", logKeys,
		"--witness-policy", policy, "--status", statusFile, "--independent-witness", wv+"="+l.witV)
	if !strings.Contains(out, "[PASS] a witness the issuer does not run") && !strings.Contains(out, "4. the checkpoint is countersigned by a witness Clearance does not run") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _, _ := run("--statement", filepath.Join(dir, "missing.json")); code != 1 {
		t.Fatalf("a missing statement: exit %d", code)
	}
	for name, tc := range map[string][]string{
		"a bad witness entry":   {"--statement", env, "--independent-witness", "bare"},
		"missing keys file":     {"--statement", env, "--statement-keys", filepath.Join(dir, "nope")},
		"keys that are junk":    {"--statement", env, "--statement-keys", w("junk", []byte("junk"))},
		"missing status":        {"--statement", env, "--status", filepath.Join(dir, "nope")},
		"bad recipient":         {"--statement", env, "--recipient-keys", "x"},
		"missing recipient":     {"--statement", env, "--recipient-keys", "r=" + filepath.Join(dir, "nope")},
		"packet not a dir":      {"--statement", env, "--packet", env},
		"statement with sample": {"--statement", env, "--sample", "x"},
	} {
		if code, _, _ := run(tc...); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	rk := w("r.json", []byte(`{"keys":[]}`))
	if code, _, _ := run("--statement", env, "--recipient-keys", "r="+rk, "--packet", l.dir); code == 0 {
		t.Error("exit 0 without issuer keys")
	}
}
