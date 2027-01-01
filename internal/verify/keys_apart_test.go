package verify_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/verify"
)

// A name in a signed note is a label. Here keys share names, and each signature counts for
// what its own key is: the log's, or that one witness's.

// witnessKey makes a witness's signer and its key as a policy lists it.
func witnessKey(t *testing.T, name string) (note.Signer, string) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, name)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := f_note.VKeyToCosignatureV1(vkey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f_note.NewSignerForCosignatureV1(skey)
	if err != nil {
		t.Fatal(err)
	}
	return s, listed
}

// resign replaces the lab's checkpoint with one over the same tree, signed by these.
func (l *lab) resign(signers ...note.Signer) {
	l.t.Helper()
	cp := f_log.Checkpoint{Origin: labOrigin, Size: uint64(l.size), Hash: l.root}
	raw, err := note.Sign(&note.Note{Text: string(cp.Marshal())}, signers...)
	if err != nil {
		l.t.Fatal(err)
	}
	l.files["ledger/checkpoint.txt"] = raw
}

func (l *lab) logSigner() note.Signer {
	l.t.Helper()
	s, _, err := f_note.NewEd25519SignerVerifier(l.logS)
	if err != nil {
		l.t.Fatal(err)
	}
	return s
}

func TestAWitnessNamedAsTheLogDoesNotSignForTheLog(t *testing.T) {
	stream := func(p map[string]any) {
		p["header"].(map[string]any)["chain"].(map[string]any)["stream"] = map[string]any{"id": "site-a", "origin": labOrigin}
	}
	for name, mut := range map[string]func(map[string]any){"own chain": nil, "mirrored stream": stream} {
		t.Run(name, func(t *testing.T) {
			good := newLab(t, labOpts{cosign: true, mutPacket: mut})
			other := newLab(t, labOpts{cosign: true, mutPacket: mut, mutRecords: func(r []map[string]any) { r[1]["decision"] = "changed" }})
			asLog, asLogKey := witnessKey(t, labOrigin)
			second, secondKey := witnessKey(t, "w2")
			other.resign(asLog, second)
			other.files["ledger/log-keys.txt"] = good.vkeys
			other.files["ledger/witness-policy.txt"] = []byte(fmt.Sprintf("witness a %s https://a.invalid\nwitness b %s https://b.invalid\ngroup g any a b\nquorum g\n", asLogKey, secondKey))
			other.reManifest()

			seen := filepath.Join(t.TempDir(), "seen.json")
			rep := verify.Verify(other.dir, verify.Options{LogKeys: good.vkeys, LogKeysSrc: "log-vkeys.txt", SeenFile: seen})
			c := wantStatus(t, rep, "ledger: checkpoint signed by", verify.Fail)
			if !strings.Contains(c.Detail, "no signature by a log key you gave verifies") || rep.ExitCode() != 1 {
				t.Errorf("exit %d, %q", rep.ExitCode(), c.Detail)
			}
			if _, err := os.Stat(seen); err == nil {
				t.Error("a checkpoint that the log did not sign is in the note of checkpoints seen")
			}
			// The genuine packet of the same size is not held against it.
			o := good.opts()
			o.SeenFile = seen
			if rep := verify.Verify(good.dir, o); rep.Failed() {
				var b bytes.Buffer
				rep.Write(&b)
				t.Errorf("the genuine packet fails:\n%s", b.String())
			}
		})
	}
}

func TestTheIndependentWitnessIsTheKeyThatWasGivenNotItsName(t *testing.T) {
	type keys struct{ log, policy []byte }
	verifyWith := func(t *testing.T, l *lab, k keys, independent string) verify.Check {
		t.Helper()
		l.files["ledger/log-keys.txt"], l.files["ledger/witness-policy.txt"] = k.log, k.policy
		l.reManifest()
		is := newIssuer(t)
		rep := verify.VerifyStatement(statementFor(t, l, is, nil), "st", verify.StatementOptions{
			Options: verify.Options{LogKeys: k.log, LogKeysSrc: "vkeys.txt", WitnessPolicy: k.policy, WitnessPolicySrc: "policy.txt"},
			Keys:    is.keys, Issuer: "clearance", PacketDir: l.dir, IndependentWitnesses: []string{"indep=" + independent}})
		if rep.Checks[2].Status != verify.Pass {
			t.Fatalf("check 3 is %s (%v): this packet must stand on everything but the witness", rep.Checks[2].Status, rep.Checks[2].Findings)
		}
		return rep.Checks[3]
	}
	policy := func(lines ...string) []byte {
		out, names := "", ""
		for i, k := range lines {
			out += fmt.Sprintf("witness w%d %s https://w%d.invalid\n", i, k, i)
			names += fmt.Sprintf(" w%d", i)
		}
		return []byte(out + "group g any" + names + "\nquorum g\n")
	}

	l := newLab(t, labOpts{cosign: true})
	own, ownKey := witnessKey(t, "own")
	indep, realKey := witnessKey(t, "indep")

	t.Run("it signed", func(t *testing.T) {
		l.resign(l.logSigner(), own, indep)
		if c := verifyWith(t, l, keys{l.vkeys, policy(ownKey, realKey)}, realKey); c.Status != verify.Pass {
			t.Errorf("%s: %v", c.Status, c.Findings)
		}
	})
	t.Run("it did not sign", func(t *testing.T) {
		l.resign(l.logSigner(), own)
		if c := verifyWith(t, l, keys{l.vkeys, policy(ownKey, realKey)}, realKey); c.Status != verify.NotWitnessed {
			t.Errorf("%s: %v", c.Status, c.Findings)
		}
	})
	t.Run("a log key has its name", func(t *testing.T) {
		skey, vkey, err := note.GenerateKey(nil, "indep")
		if err != nil {
			t.Fatal(err)
		}
		fake, _, err := f_note.NewEd25519SignerVerifier(skey)
		if err != nil {
			t.Fatal(err)
		}
		l.resign(l.logSigner(), own, fake)
		if c := verifyWith(t, l, keys{[]byte(l.logV + "\n" + vkey + "\n"), policy(ownKey, realKey)}, realKey); c.Status != verify.NotWitnessed {
			t.Errorf("%s: %v", c.Status, c.Findings)
		}
	})
	t.Run("another witness of the policy has its name", func(t *testing.T) {
		fake, fakeKey := witnessKey(t, "indep")
		l.resign(l.logSigner(), own, fake)
		if c := verifyWith(t, l, keys{l.vkeys, policy(ownKey, realKey, fakeKey)}, realKey); c.Status != verify.NotWitnessed {
			t.Errorf("%s: %v", c.Status, c.Findings)
		}
	})
	t.Run("both signed under the name", func(t *testing.T) {
		fake, fakeKey := witnessKey(t, "indep")
		l.resign(l.logSigner(), fake, indep)
		if c := verifyWith(t, l, keys{l.vkeys, policy(fakeKey, realKey)}, realKey); c.Status != verify.Pass {
			t.Errorf("%s: %v", c.Status, c.Findings)
		}
	})
}

// An issuer declares its independent witnesses by name alone. A name that two keys of the policy have says nothing.
func TestADeclaredWitnessNameThatTwoKeysHaveCountsForNothing(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	_, realKey := witnessKey(t, "indep")
	fake, fakeKey := witnessKey(t, "indep")
	l.resign(l.logSigner(), fake)
	is := newIssuer(t)
	run := func(policy string) verify.Status {
		l.files["ledger/witness-policy.txt"] = []byte(policy)
		l.reManifest()
		so := verify.StatementOptions{Options: verify.Options{LogKeys: l.vkeys, WitnessPolicy: []byte(policy)}, Keys: is.keys, Issuer: "clearance", PacketDir: l.dir,
			DeclaredIndependent: []string{"indep"}}
		return verify.VerifyStatement(statementFor(t, l, is, nil), "st", so).Checks[3].Status
	}
	two := fmt.Sprintf("witness a %s https://a.invalid\nwitness b %s https://b.invalid\ngroup g any a b\nquorum g\n", realKey, fakeKey)
	if got := run(two); got != verify.NotWitnessed {
		t.Errorf("two keys under the declared name: %s", got)
	}
	if got := run(fmt.Sprintf("witness a %s https://a.invalid\nquorum a\n", fakeKey)); got != verify.PassDeclared {
		t.Errorf("one key under the declared name: %s", got)
	}
}

// The same key given twice is one key: a witness at two URLs, a flag repeated, a log key listed twice.
func TestAKeyGivenTwiceIsStillThatKey(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	indep, key := witnessKey(t, "indep")
	l.resign(l.logSigner(), indep)
	is := newIssuer(t)
	one := fmt.Sprintf("witness a %s https://a.invalid\nquorum a\n", key)
	two := fmt.Sprintf("witness a %s https://a.invalid\nwitness b %s https://b.invalid\ngroup g any a b\nquorum g\n", key, key)
	for name, tc := range map[string]struct {
		keys, policy string
		independent  []string
	}{
		"the flag twice":              {l.logV + "\n", one, []string{"indep=" + key, "indep=" + key}},
		"the witness under two URLs":  {l.logV + "\n", two, []string{"indep=" + key}},
		"the log key twice":           {l.logV + "\n" + l.logV + "\n", one, []string{"indep=" + key}},
		"all of them, and once wrong": {l.logV + "\n" + l.logV + "\n", two, []string{"indep=" + key, "indep", "indep=" + key}},
	} {
		t.Run(name, func(t *testing.T) {
			l.files["ledger/log-keys.txt"], l.files["ledger/witness-policy.txt"] = []byte(tc.keys), []byte(tc.policy)
			l.reManifest()
			rep := verify.VerifyStatement(statementFor(t, l, is, nil), "st", verify.StatementOptions{
				Options: verify.Options{LogKeys: []byte(tc.keys), WitnessPolicy: []byte(tc.policy)},
				Keys:    is.keys, Issuer: "clearance", PacketDir: l.dir, IndependentWitnesses: tc.independent})
			for _, i := range []int{2, 3} {
				if c := rep.Checks[i]; c.Status != verify.Pass {
					t.Errorf("check %d is %s: %v", i+1, c.Status, c.Findings)
				}
			}
		})
	}
}
