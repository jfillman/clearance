package verify_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/verify"
)

const chg = "chg-1"

func runAttest(t *testing.T, dir string, opts verify.Options) verify.Check {
	t.Helper()
	return checkNamed(t, verify.Verify(dir, opts), "attestation")
}

func keylessOptions(ca *testCA, r *testRekor) verify.Options {
	return verify.Options{TrustRoot: ca.pem, RekorKey: r.pem, Identity: attIdentity, Issuer: attIssuer}
}

// A keyless attestation that is wrong in one way each: every case must FAIL and say why. The pinned identity and issuer are right unless the
// case is about them.
func TestAttestationsKeylessRefusals(t *testing.T) {
	ca := newTestCA(t, "test root", attNow.Add(-time.Hour), attNow.Add(24*time.Hour))
	rk := newTestRekor(t)
	otherCA := newTestCA(t, "another root", attNow.Add(-time.Hour), attNow.Add(24*time.Hour))
	otherRekor := newTestRekor(t)
	st := attStatement(chg)

	cases := []struct {
		name  string
		build func(o *keylessOpts)
		opts  func(v *verify.Options)
		want  string
	}{
		{"certificate from a CA the verifier does not trust", func(o *keylessOpts) { o.ca = otherCA }, nil, "does not verify to the trust root"},
		{"certificate expired at Rekor's time", func(o *keylessOpts) { o.certNB, o.certNA = attNow.Add(-time.Hour), attNow.Add(-30*time.Minute) }, nil, "does not verify to the trust root"},
		{"certificate not yet valid at Rekor's time", func(o *keylessOpts) { o.certNB, o.certNA = attNow.Add(time.Hour), attNow.Add(2*time.Hour) }, nil, "does not verify to the trust root"},
		{"wrong identity pinned", nil, func(v *verify.Options) { v.Identity = "https://ci.test/workflows/other@refs/heads/main" }, "the certificate's identity is"},
		{"wrong issuer pinned", nil, func(v *verify.Options) { v.Issuer = "https://evil.test" }, "the certificate's OIDC issuer is"},
		{"signed entry timestamp is not this log's", func(o *keylessOpts) { o.rekor = otherRekor }, func(v *verify.Options) {}, "signed entry timestamp is not Rekor's"},
		{"entry logs a different payload", func(o *keylessOpts) {
			o.editEntry = func(te *attest.TlogEntry) { te.CanonicalizedBody = []byte(`{"kind":"dsse","spec":{}}`) }
		}, nil, "signed entry timestamp is not Rekor's"},
		{"entry has no signed entry timestamp", func(o *keylessOpts) { o.editEntry = func(te *attest.TlogEntry) { te.InclusionPromise = nil } }, nil, "no signed entry timestamp"},
		{"integrated time is not a number", func(o *keylessOpts) { o.editEntry = func(te *attest.TlogEntry) { te.IntegratedTime = "x" } }, nil, "integrated time is not a number"},
		{"inclusion proof does not reach the stated root", func(o *keylessOpts) {
			o.editEntry = func(te *attest.TlogEntry) { te.InclusionProof.RootHash = strings.Repeat("00", 32) }
		}, nil, "does not reach the stated root"},
		{"inclusion proof is malformed", func(o *keylessOpts) { o.editEntry = func(te *attest.TlogEntry) { te.InclusionProof.TreeSize = "many" } }, nil, "malformed"},
		{"Rekor key missing for a PEM trust root", nil, func(v *verify.Options) { v.RekorKey = nil }, "needs Rekor's public key"},
		{"Rekor key is not a key", nil, func(v *verify.Options) { v.RekorKey = []byte("nope") }, "does not parse"},
		{"trust root is not a certificate", nil, func(v *verify.Options) { v.TrustRoot = []byte("-----BEGIN NOTHING-----") }, "does not parse"},
		{"trust root JSON is not a trusted root", nil, func(v *verify.Options) { v.TrustRoot = []byte(`{"x":1}`) }, "does not parse"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := defaultKeyless(ca, rk)
			if tc.build != nil {
				tc.build(&o)
			}
			// The Rekor entry for "another log" is signed by otherRekor but verified against rk.
			bundle, _ := keylessBundle(t, attPayload(t, st), o)
			vo := keylessOptions(ca, rk)
			if tc.opts != nil {
				tc.opts(&vo)
			}
			c := runAttest(t, attPacket(t, chg, bundle, "", "", nil), vo)
			wantFail(t, c, tc.want)
		})
	}
}

func TestAttestationsKeylessSignatureAndStatement(t *testing.T) {
	ca := newTestCA(t, "test root", attNow.Add(-time.Hour), attNow.Add(24*time.Hour))
	rk := newTestRekor(t)
	vo := keylessOptions(ca, rk)

	t.Run("statement is about another change", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement("chg-other")), defaultKeyless(ca, rk))
		wantFail(t, runAttest(t, attPacket(t, chg, b, "", "", nil), vo), `the signed statement is about change "chg-other", not "chg-1"`)
	})
	t.Run("statement of an unknown predicate type", func(t *testing.T) {
		st := attStatement(chg)
		st.PredicateType = "https://example.test/other/v1"
		b, _ := keylessBundle(t, attPayload(t, st), defaultKeyless(ca, rk))
		wantFail(t, runAttest(t, attPacket(t, chg, b, "", "", nil), vo), "predicateType")
	})
	t.Run("a product domain's predicate type is accepted when supplied", func(t *testing.T) {
		st := attStatement(chg)
		st.PredicateType = "https://example.test/other/v1"
		b, _ := keylessBundle(t, attPayload(t, st), defaultKeyless(ca, rk))
		v := vo
		v.PredicateTypes = []string{st.PredicateType}
		if c := runAttest(t, attPacket(t, chg, b, "", "", nil), v); c.Status != verify.Pass {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("signature does not verify under the leaf", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		sig := doc["dsseEnvelope"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
		d, _ := base64.StdEncoding.DecodeString(sig["sig"].(string))
		d[len(d)-1] ^= 0xff
		sig["sig"] = base64.StdEncoding.EncodeToString(d)
		b, _ = json.Marshal(doc)
		// The tampered signature no longer matches what Rekor logged, so it fails either at the log or at the signature.
		c := runAttest(t, attPacket(t, chg, b, "", "", nil), vo)
		if c.Status != verify.Fail {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("payload altered after signing", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		env := doc["dsseEnvelope"].(map[string]any)
		env["payload"] = base64.StdEncoding.EncodeToString(attPayload(t, attStatement("chg-forged")))
		b, _ = json.Marshal(doc)
		if c := runAttest(t, attPacket(t, chg, b, "", "", nil), vo); c.Status != verify.Fail {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("payload type is not in-toto", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		doc["dsseEnvelope"].(map[string]any)["payloadType"] = "text/plain"
		b, _ = json.Marshal(doc)
		wantFail(t, runAttest(t, attPacket(t, chg, b, "", "", nil), vo), "payloadType")
	})
	t.Run("leaf names no identity", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		doc["verificationMaterial"].(map[string]any)["x509CertificateChain"] = map[string]any{"certificates": []any{}}
		b, _ = json.Marshal(doc)
		wantFail(t, runAttest(t, attPacket(t, chg, b, "", "", nil), vo), "certificate chain is empty")
	})
}

// A trusted-root.json carries windows: the entry's signed time picks the key and the chain, so a retired root still verifies for what it
// signed while valid and nothing else.
func TestAttestationsTrustedRootJSON(t *testing.T) {
	ca := newTestCA(t, "test root", attNow.Add(-time.Hour), attNow.Add(24*time.Hour))
	rk := newTestRekor(t)
	bundle, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
	root := func(caWin, logWin attest.Window) []byte {
		b, err := attest.BuildTrustedRoot([]attest.BuildCA{{URI: "https://fulcio.test", PEM: ca.pem, Window: caWin}},
			[]attest.BuildLog{{BaseURL: "https://rekor.test", PEM: rk.pem, Window: logWin}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	vo := func(tr []byte) verify.Options {
		return verify.Options{TrustRoot: tr, TrustRootSrc: "trusted-root.json", Identity: attIdentity, Issuer: attIssuer}
	}
	open := attest.Window{}
	dir := attPacket(t, chg, bundle, "", "", nil)

	if c := runAttest(t, dir, vo(root(open, open))); c.Status != verify.Pass || !findingsHave(c, "signed entry timestamp verified") {
		t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
	}
	before := attest.Window{End: attNow.Add(-time.Hour)}
	wantFail(t, runAttest(t, dir, vo(root(before, open))), "does not verify to the trusted root")
	wantFail(t, runAttest(t, dir, vo(root(open, before))), "outside the key's window")
	// An entry whose log id the root does not know.
	other := newTestRekor(t)
	b2, err := attest.BuildTrustedRoot([]attest.BuildCA{{URI: "u", PEM: ca.pem}}, []attest.BuildLog{{BaseURL: "https://rekor.test", PEM: other.pem}})
	if err != nil {
		t.Fatal(err)
	}
	wantFail(t, runAttest(t, dir, vo(b2)), "no Rekor key in the trusted root matches")
}

func TestAttestationsKeylessSuccessAndTrustReporting(t *testing.T) {
	ca := newTestCA(t, "test root", attNow.Add(-time.Hour), attNow.Add(24*time.Hour))
	rk := newTestRekor(t)

	t.Run("pinned identity and issuer: PASS with the log entry and the proof noted", func(t *testing.T) {
		b, env := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		dir := attPacket(t, chg, b, attest.EnvelopeDigest(env), attest.EnvelopeDigest(env), nil)
		c := runAttest(t, dir, keylessOptions(ca, rk))
		if c.Status != verify.Pass || c.Detail != "verifies under the trust root you supplied" {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
		if !findingsHave(c, "keyless signature verified") || !findingsHave(c, "Rekor entry 0") || !findingsHave(c, "inclusion proof reaches its stated root") {
			t.Fatalf("notes %q", c.Findings)
		}
	})
	t.Run("no inclusion proof is said, not hidden", func(t *testing.T) {
		o := defaultKeyless(ca, rk)
		o.proof = false
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), o)
		c := runAttest(t, attPacket(t, chg, b, "", "", nil), keylessOptions(ca, rk))
		if c.Status != verify.Pass || !findingsHave(c, "carries no Rekor inclusion proof") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("identity not pinned: SELF-VOUCHED, never PASS", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		vo := keylessOptions(ca, rk)
		vo.Identity, vo.Issuer = "", ""
		c := runAttest(t, attPacket(t, chg, b, "", "", nil), vo)
		if c.Status != verify.SelfVouched || !strings.Contains(c.Trust, attIdentity) || !strings.Contains(c.Trust, "not pinned") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Trust)
		}
	})
	t.Run("only the identity pinned is still not pinned", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		vo := keylessOptions(ca, rk)
		vo.Issuer = ""
		if c := runAttest(t, attPacket(t, chg, b, "", "", nil), vo); c.Status != verify.SelfVouched {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("no trust root: NOT CHECKED, and the proof is still checked", func(t *testing.T) {
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), defaultKeyless(ca, rk))
		c := runAttest(t, attPacket(t, chg, b, "", "", nil), verify.Options{})
		if c.Status != verify.NotChecked || !strings.Contains(c.Detail, "no trust root was supplied") {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("no trust root but a broken inclusion proof still fails", func(t *testing.T) {
		o := defaultKeyless(ca, rk)
		o.editEntry = func(te *attest.TlogEntry) { te.InclusionProof.RootHash = strings.Repeat("11", 32) }
		b, _ := keylessBundle(t, attPayload(t, attStatement(chg)), o)
		wantFail(t, runAttest(t, attPacket(t, chg, b, "", "", nil), verify.Options{}), "does not reach the stated root")
	})
}

func TestAttestationsStaticKey(t *testing.T) {
	payload := attPayload(t, attStatement(chg))
	b, pub, env := staticBundle(t, payload)

	t.Run("right key: PASS", func(t *testing.T) {
		c := runAttest(t, attPacket(t, chg, b, attest.EnvelopeDigest(env), "", nil), verify.Options{AttestKeys: pub, AttestKeysSrc: "k.pem"})
		if c.Status != verify.Pass || !findingsHave(c, "static signature verified") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("a bare DSSE envelope is read too", func(t *testing.T) {
		bare, _ := json.Marshal(env)
		if c := runAttest(t, attPacket(t, chg, bare, "", "", nil), verify.Options{AttestKeys: pub}); c.Status != verify.Pass {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("another key: FAIL", func(t *testing.T) {
		_, other, _ := staticBundle(t, payload)
		wantFail(t, runAttest(t, attPacket(t, chg, b, "", "", nil), verify.Options{AttestKeys: other}), "signed by no key in the key set")
	})
	t.Run("no key supplied: NOT CHECKED", func(t *testing.T) {
		c := runAttest(t, attPacket(t, chg, b, "", "", nil), verify.Options{})
		if c.Status != verify.NotChecked || !strings.Contains(c.Detail, "no attestation key was supplied") {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("keys that do not parse: FAIL", func(t *testing.T) {
		c := runAttest(t, attPacket(t, chg, b, "", "", nil), verify.Options{AttestKeys: []byte("nope")})
		wantFail(t, c, "does not parse")
	})
	t.Run("statement of another change", func(t *testing.T) {
		b2, pub2, _ := staticBundle(t, attPayload(t, attStatement("chg-other")))
		wantFail(t, runAttest(t, attPacket(t, chg, b2, "", "", nil), verify.Options{AttestKeys: pub2}), "a valid attestation of another change")
	})
	t.Run("payload altered after signing", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		doc["dsseEnvelope"].(map[string]any)["payload"] = base64.StdEncoding.EncodeToString(attPayload(t, attStatement("chg-forged")))
		forged, _ := json.Marshal(doc)
		wantFail(t, runAttest(t, attPacket(t, chg, forged, "", "", nil), verify.Options{AttestKeys: pub}), "bad signature")
	})
}

// The bundle must be the one the packet and the chain name for the change.
func TestAttestationsBundleBinding(t *testing.T) {
	payload := attPayload(t, attStatement(chg))
	b, pub, env := staticBundle(t, payload)
	good := attest.EnvelopeDigest(env)
	vo := verify.Options{AttestKeys: pub}

	t.Run("packet names another envelope digest", func(t *testing.T) {
		wantFail(t, runAttest(t, attPacket(t, chg, b, "sha256:"+strings.Repeat("a", 64), "", nil), vo), "the packet says this change's attestation is")
	})
	t.Run("chain's deploy.attestation names another envelope", func(t *testing.T) {
		wantFail(t, runAttest(t, attPacket(t, chg, b, good, "sha256:"+strings.Repeat("b", 64), nil), vo), "not the attestation the chain records")
	})
	t.Run("both agree", func(t *testing.T) {
		if c := runAttest(t, attPacket(t, chg, b, good, good, nil), vo); c.Status != verify.Pass {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("bundle file is missing", func(t *testing.T) {
		dir := attPacket(t, chg, b, "", "", nil)
		if err := os.Remove(filepath.Join(dir, "evidence", "attestations", chg+".json")); err != nil {
			t.Fatal(err)
		}
		wantFail(t, runAttest(t, dir, vo), "cannot be read")
	})
	t.Run("bundle path escapes the packet", func(t *testing.T) {
		dir := attPacket(t, chg, b, "", "", map[string]any{"changes": []any{map[string]any{"id": chg, "attestation": map[string]any{"bundle": "../outside.json"}}}})
		wantFail(t, runAttest(t, dir, vo), "is not a path inside the packet")
	})
	t.Run("bundle is not a bundle", func(t *testing.T) {
		for name, raw := range map[string]string{"not json": "nope", "neither bundle nor envelope": `{"a":1}`, "unknown field": `{"dsseEnvelope":{},"extra":1}`} {
			c := runAttest(t, attPacket(t, chg, []byte(raw), "", "", nil), vo)
			if c.Status != verify.Fail {
				t.Errorf("%s: %s %q", name, c.Status, c.Detail)
			}
		}
	})
	t.Run("bundle over the size cap", func(t *testing.T) {
		wantFail(t, runAttest(t, attPacket(t, chg, []byte(`{"dsseEnvelope":"`+strings.Repeat("x", 9<<20)+`"}`), "", "", nil), vo), "too large")
	})
}

func TestAttestationsMissingFromThePacket(t *testing.T) {
	t.Run("no bundle carried and some missing: NOT CHECKED, named", func(t *testing.T) {
		dir := writeFixturePacket(t, map[string]any{"verification": map[string]any{"attestations_missing": []string{"chg-7", "chg-8"}}},
			[]map[string]any{{"seq": 1, "ts": "2026-11-20T11:00:00Z", "tool": "x"}}, nil)
		c := checkNamed(t, verify.Verify(dir, verify.Options{}), "attestations")
		if c.Status != verify.NotChecked || !strings.Contains(c.Detail, "chg-7, chg-8") {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("one carried and one missing: both reported", func(t *testing.T) {
		b, pub, _ := staticBundle(t, attPayload(t, attStatement(chg)))
		dir := attPacket(t, chg, b, "", "", map[string]any{"verification": map[string]any{"attestations_missing": []string{"chg-9"}}})
		rep := verify.Verify(dir, verify.Options{AttestKeys: pub})
		if checkNamed(t, rep, "attestation of ").Status != verify.Pass {
			t.Fatalf("%+v", rep.Checks)
		}
		if m := checkNamed(t, rep, "attestations missing"); m.Status != verify.NotChecked || m.Detail != "chg-9" {
			t.Fatalf("%+v", m)
		}
	})
	t.Run("nothing carried and nothing missing: no check", func(t *testing.T) {
		dir := writeFixturePacket(t, map[string]any{}, []map[string]any{{"seq": 1, "ts": "2026-11-20T11:00:00Z", "tool": "x"}}, nil)
		for _, c := range verify.Verify(dir, verify.Options{}).Checks {
			if strings.HasPrefix(c.Name, "attestation") {
				t.Fatalf("unexpected %+v", c)
			}
		}
	})
}

// The statement must name the commit and the tree or plan digest the packet records for the change (changes[].subject).
func TestAttestationsSubjectsMatchThePacket(t *testing.T) {
	commit, tree, plan := strings.Repeat("1", 40), strings.Repeat("2", 64), strings.Repeat("3", 64)
	statement := func(kind, digest, gitCommit string) attest.Statement {
		st := attStatement(chg)
		st.Subject = []attest.Subject{{Name: kind + ":example/app/dev", Digest: map[string]string{"sha256": digest}},
			{Name: "commit:example/app", Digest: map[string]string{"gitCommit": gitCommit}},
			{Name: "registry.example.com/app", Digest: map[string]string{"sha256": strings.Repeat("4", 64)}}}
		return st
	}
	packet := func(t *testing.T, st attest.Statement, subject map[string]any) (string, verify.Options) {
		b, pub, _ := staticBundle(t, attPayload(t, st))
		ch := map[string]any{"id": chg, "attestation": map[string]any{"seq": 3, "bundle": "evidence/attestations/" + chg + ".json"}}
		if subject != nil {
			ch["subject"] = subject
		}
		return attPacket(t, chg, b, "", "", map[string]any{"changes": []any{ch}}), verify.Options{AttestKeys: pub}
	}
	recorded := func(kind, digest, gitCommit string) map[string]any {
		return map[string]any{"kind": kind, "name": "app/dev", "sha256": digest, "git_commit": gitCommit}
	}

	t.Run("matching commit and tree: PASS as before", func(t *testing.T) {
		dir, vo := packet(t, statement("manifest-tree", tree, commit), recorded("manifest-tree", tree, commit))
		if c := runAttest(t, dir, vo); c.Status != verify.Pass || findingsHave(c, "not compared") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("matching plan digest and commit: PASS", func(t *testing.T) {
		dir, vo := packet(t, statement("terraform-plan", plan, commit), recorded("terraform-plan", "sha256:"+plan, commit))
		if c := runAttest(t, dir, vo); c.Status != verify.Pass {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("right change, another commit: FAIL", func(t *testing.T) {
		dir, vo := packet(t, statement("manifest-tree", tree, strings.Repeat("9", 40)), recorded("manifest-tree", tree, commit))
		wantFail(t, runAttest(t, dir, vo), "the signed statement names commit 999999999999..., the packet records 111111111111...")
	})
	t.Run("right change, another tree: FAIL", func(t *testing.T) {
		dir, vo := packet(t, statement("manifest-tree", strings.Repeat("8", 64), commit), recorded("manifest-tree", tree, commit))
		wantFail(t, runAttest(t, dir, vo), "the signed statement names manifest-tree sha256:888888888888..., the packet records sha256:222222222222...")
	})
	t.Run("right change, another plan: FAIL", func(t *testing.T) {
		dir, vo := packet(t, statement("terraform-plan", strings.Repeat("8", 64), commit), recorded("terraform-plan", plan, commit))
		wantFail(t, runAttest(t, dir, vo), "the signed statement names terraform-plan sha256:888888888888...")
	})
	t.Run("statement names no commit: FAIL", func(t *testing.T) {
		st := statement("manifest-tree", tree, commit)
		st.Subject = st.Subject[:1]
		dir, vo := packet(t, st, recorded("manifest-tree", tree, commit))
		wantFail(t, runAttest(t, dir, vo), "the signed statement names commit none")
	})
	t.Run("packet records no tree digest: a note, the status of today", func(t *testing.T) {
		dir, vo := packet(t, statement("manifest-tree", tree, commit), recorded("manifest-tree", "", commit))
		if c := runAttest(t, dir, vo); c.Status != verify.Pass || !findingsHave(c, "the packet records no manifest-tree digest for this change, so the statement's is not compared") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("packet records no subject: notes, the status of today", func(t *testing.T) {
		dir, vo := packet(t, statement("manifest-tree", tree, commit), nil)
		c := runAttest(t, dir, vo)
		if c.Status != verify.Pass || !findingsHave(c, "records no commit") || !findingsHave(c, "records no subject for this change") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("a mismatch is not checked without a key, as today", func(t *testing.T) {
		dir, _ := packet(t, statement("manifest-tree", strings.Repeat("8", 64), commit), recorded("manifest-tree", tree, commit))
		if c := runAttest(t, dir, verify.Options{}); c.Status != verify.NotChecked {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
}
