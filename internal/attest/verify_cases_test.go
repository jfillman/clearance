package attest_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/attest/attesttest"
	"github.com/jfillman/clearance/internal/token"
)

// staticBundle signs the test statement with a fresh static key and returns the bundle, the key set that verifies it
// and the bundle as a struct to damage.
func staticBundle(t *testing.T, rekor *attest.Rekor) (attest.Bundle, token.KeySet) {
	t.Helper()
	sg, ks := staticKey(t)
	s, err := (&attest.Static{Signer: sg, Rekor: rekor}).Sign(context.Background(), payload(t, testStatement()))
	if err != nil {
		t.Fatal(err)
	}
	return s.Bundle, ks
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// What Verify must refuse in the envelope itself, whoever signed it.
func TestVerifyRefusesAMalformedEnvelope(t *testing.T) {
	b, ks := staticBundle(t, nil)
	if _, err := attest.Verify(marshal(t, b), attest.VerifyOptions{Keys: ks}); err != nil {
		t.Fatal("the good bundle does not verify:", err)
	}
	cases := map[string]func(b *attest.Bundle){
		"another payload type": func(b *attest.Bundle) { b.DSSEEnvelope.PayloadType = "text/plain" },
		"no signature":         func(b *attest.Bundle) { b.DSSEEnvelope.Signatures = nil },
		"two signatures": func(b *attest.Bundle) {
			b.DSSEEnvelope.Signatures = append(b.DSSEEnvelope.Signatures, b.DSSEEnvelope.Signatures[0])
		},
		"a payload not base64":   func(b *attest.Bundle) { b.DSSEEnvelope.Payload = "!!!" },
		"a signature not base64": func(b *attest.Bundle) { b.DSSEEnvelope.Signatures[0].Sig = "!!!" },
		"an empty signature":     func(b *attest.Bundle) { b.DSSEEnvelope.Signatures[0].Sig = "" },
		"a garbage signature": func(b *attest.Bundle) {
			b.DSSEEnvelope.Signatures[0].Sig = base64.StdEncoding.EncodeToString([]byte("not a DER signature"))
		},
		"an empty key id": func(b *attest.Bundle) { b.DSSEEnvelope.Signatures[0].KeyID = "" },
	}
	for name, mod := range cases {
		c := b
		c.DSSEEnvelope.Signatures = append([]token.Signature(nil), b.DSSEEnvelope.Signatures...)
		mod(&c)
		if _, err := attest.Verify(marshal(t, c), attest.VerifyOptions{Keys: ks}); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// A static bundle is refused for the wrong key with the right id, a payload swapped under the same signature, and a
// log entry that does not belong to it.
func TestVerifyStaticRefusesAWrongKeyAndAWrongLogEntry(t *testing.T) {
	r := attesttest.NewRekor(t)
	rk, _ := attest.NewRekor(r.URL(), nil)
	rkey, _ := attest.ParseRekorKey(r.KeyPEM)
	b, ks := staticBundle(t, rk)
	opts := attest.VerifyOptions{Keys: ks, RekorKey: rkey}
	if res, err := attest.Verify(marshal(t, b), opts); err != nil || !res.LogVerified {
		t.Fatalf("the good logged bundle: %v %+v", err, res)
	}
	// The key id is a known one but the key behind it is another: the signature does not verify.
	other, _ := staticKey(t)
	var kid string
	for k := range ks {
		kid = k
	}
	swapped := token.KeySet{kid: other.Public()}
	if _, err := attest.Verify(marshal(t, b), attest.VerifyOptions{Keys: swapped}); !errors.Is(err, token.ErrSignature) {
		t.Errorf("a key that is not the signer's: %v", err)
	}
	// Another Rekor's key does not vouch for the entry.
	otherRekor := attesttest.NewRekor(t)
	ok, _ := attest.ParseRekorKey(otherRekor.KeyPEM)
	if _, err := attest.Verify(marshal(t, b), attest.VerifyOptions{Keys: ks, RekorKey: ok}); err == nil {
		t.Error("an entry vouched for by the wrong Rekor key verified")
	}
	cases := map[string]func(b *attest.Bundle){
		"two entries": func(b *attest.Bundle) {
			b.VerificationMaterial.TlogEntries = append(b.VerificationMaterial.TlogEntries, b.VerificationMaterial.TlogEntries[0])
		},
		"no signed timestamp": func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].InclusionPromise = nil },
		"an empty timestamp": func(b *attest.Bundle) {
			b.VerificationMaterial.TlogEntries[0].InclusionPromise.SignedEntryTimestamp = nil
		},
		"a flipped timestamp": func(b *attest.Bundle) {
			b.VerificationMaterial.TlogEntries[0].InclusionPromise.SignedEntryTimestamp[len(b.VerificationMaterial.TlogEntries[0].InclusionPromise.SignedEntryTimestamp)-1] ^= 1
		},
		"another log index":        func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].LogIndex = "9" },
		"a log index not a number": func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].LogIndex = "x" },
		"a negative log index":     func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].LogIndex = "-1" },
		"another integrated time":  func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].IntegratedTime = "1" },
		"a zero integrated time":   func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].IntegratedTime = "0" },
		"another log id":           func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries[0].LogID.KeyID = []byte("other") },
		"a body that is not dsse": func(b *attest.Bundle) {
			b.VerificationMaterial.TlogEntries[0].CanonicalizedBody = []byte(`{"kind":"hashedrekord"}`)
		},
	}
	for name, mod := range cases {
		c := b
		c.VerificationMaterial.TlogEntries = []attest.TlogEntry{b.VerificationMaterial.TlogEntries[0]}
		e := &c.VerificationMaterial.TlogEntries[0]
		e.CanonicalizedBody = append([]byte(nil), e.CanonicalizedBody...)
		e.InclusionPromise = &attest.Promise{SignedEntryTimestamp: append([]byte(nil), e.InclusionPromise.SignedEntryTimestamp...)}
		e.LogID.KeyID = append([]byte(nil), e.LogID.KeyID...)
		mod(&c)
		if _, err := attest.Verify(marshal(t, c), opts); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// A log entry for a different envelope, correctly signed by Rekor, is not this envelope's entry.
	b2, _ := staticBundle(t, rk)
	c := b
	c.VerificationMaterial.TlogEntries = b2.VerificationMaterial.TlogEntries
	if _, err := attest.Verify(marshal(t, c), opts); err == nil {
		t.Error("another envelope's genuine Rekor entry verified")
	}
}

// Every digest the caller expects must be among the statement's subjects, and an expected digest is "alg:hex".
func TestVerifyNeedsEveryExpectedSubject(t *testing.T) {
	b, ks := staticBundle(t, nil)
	raw := marshal(t, b)
	good := []string{"sha256:" + treeRoot, "gitCommit:" + commit, "sha256:" + imageHex}
	if _, err := attest.Verify(raw, attest.VerifyOptions{Keys: ks, Subjects: good}); err != nil {
		t.Fatal(err)
	}
	for name, subs := range map[string][]string{
		"one of two missing":   {"sha256:" + treeRoot, "gitCommit:" + strings.Repeat("2", 40)},
		"the wrong algorithm":  {"sha512:" + treeRoot},
		"the commit as sha256": {"sha256:" + commit},
		"no algorithm":         {treeRoot},
		"no digest":            {"sha256:"},
		"no algorithm, colon":  {":" + treeRoot},
		"upper-case digest":    {"sha256:" + strings.ToUpper(treeRoot)},
		"a prefix of a digest": {"sha256:" + treeRoot[:32]},
	} {
		if _, err := attest.Verify(raw, attest.VerifyOptions{Keys: ks, Subjects: subs}); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// The statement's shape is checked after the signature: a signed statement of an unknown shape is still refused.
func TestStatementCheckRefusesWhatIsOutOfShape(t *testing.T) {
	if err := testStatement().Check(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(s *attest.Statement){
		"another _type":                      func(s *attest.Statement) { s.Type = "https://in-toto.io/Statement/v0.1" },
		"no _type":                           func(s *attest.Statement) { s.Type = "" },
		"an unknown predicate":               func(s *attest.Statement) { s.PredicateType = "https://example.test/other/v1" },
		"no predicate type":                  func(s *attest.Statement) { s.PredicateType = "" },
		"no subject":                         func(s *attest.Statement) { s.Subject = nil },
		"no clearance id":                    func(s *attest.Statement) { s.Predicate.Clearance.ID = "" },
		"no limitations":                     func(s *attest.Statement) { s.Predicate.Limitations = []string{} },
		"a subject with no name":             func(s *attest.Statement) { s.Subject[1].Name = "" },
		"a subject with no digest":           func(s *attest.Statement) { s.Subject[2].Digest = nil },
		"a subject with an empty digest map": func(s *attest.Statement) { s.Subject[0].Digest = map[string]string{} },
	}
	for name, mod := range cases {
		s := testStatement()
		mod(s)
		if err := s.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A configured product domain's predicate type is accepted only when the caller names it.
	custom := "https://clearance.example.test/change-attestation/v1"
	s := testStatement()
	s.PredicateType = custom
	if err := s.Check(); err == nil {
		t.Error("an unlisted predicate type accepted")
	}
	if err := s.Check(custom); err != nil {
		t.Errorf("a named predicate type: %v", err)
	}
	if err := s.Check("https://another.example.test/x"); err == nil {
		t.Error("another domain's predicate type accepted")
	}
}

func TestVerifyAcceptsAConfiguredPredicateTypeOnlyWhenNamed(t *testing.T) {
	custom := "https://clearance.example.test/change-attestation/v1"
	sg, ks := staticKey(t)
	st := testStatement()
	st.PredicateType = custom
	s, err := (&attest.Static{Signer: sg}).Sign(context.Background(), payload(t, st))
	if err != nil {
		t.Fatal(err)
	}
	raw := marshal(t, s.Bundle)
	if _, err := attest.Verify(raw, attest.VerifyOptions{Keys: ks}); err == nil {
		t.Error("a predicate type nobody configured verified")
	}
	res, err := attest.Verify(raw, attest.VerifyOptions{Keys: ks, PredicateTypes: []string{custom}})
	if err != nil || res.Statement.PredicateType != custom {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestHasSubject(t *testing.T) {
	s := testStatement()
	for digest, want := range map[string]bool{
		"sha256:" + treeRoot: true, "gitCommit:" + commit: true, "sha256:" + imageHex: true,
		"sha256:" + commit: false, "gitcommit:" + commit: false, "sha256:": false, ":": false, "": false,
		"sha256": false, ":" + treeRoot: false, "sha256:" + treeRoot + "x": false,
	} {
		if got := s.HasSubject(digest); got != want {
			t.Errorf("%q: %v, want %v", digest, got, want)
		}
	}
}

func TestParseBundleRefusesWhatIsNotABundle(t *testing.T) {
	b, _ := staticBundle(t, nil)
	good := marshal(t, b)
	if _, err := attest.ParseBundle(good); err != nil {
		t.Fatal(err)
	}
	env := marshal(t, b.DSSEEnvelope)
	if got, err := attest.ParseBundle(env); err != nil || got.DSSEEnvelope.PayloadType != attest.PayloadType || got.VerificationMaterial.X509CertificateChain != nil {
		t.Fatalf("a bare envelope: %v %+v", err, got)
	}
	for name, raw := range map[string][]byte{
		"empty":                      nil,
		"an array":                   []byte(`[]`),
		"an object of nothing":       []byte(`{}`),
		"an unknown bundle member":   []byte(strings.Replace(string(good), `{"mediaType"`, `{"extra":1,"mediaType"`, 1)),
		"an unknown envelope member": []byte(strings.Replace(string(env), `{"payloadType"`, `{"extra":1,"payloadType"`, 1)),
		"trailing data":              append(append([]byte(nil), good...), []byte(` {}`)...),
		"over the size cap":          []byte(`{"payloadType":"` + strings.Repeat("a", token.MaxEnvelopeBytes) + `"}`),
	} {
		if _, err := attest.ParseBundle(raw); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// keylessBundle signs with a fresh fake Fulcio and Rekor and returns the bundle, the fixture and the options that
// verify it.
func keylessBundle(t *testing.T) (attest.Bundle, keyless) {
	t.Helper()
	k := newKeyless(t)
	s, err := k.b.Sign(context.Background(), payload(t, testStatement()))
	if err != nil {
		t.Fatal(err)
	}
	return s.Bundle, k
}

func TestKeylessIdentityIsReadFromTheBundle(t *testing.T) {
	b, k := keylessBundle(t)
	id, iss, ok, err := attest.KeylessIdentity(marshal(t, b))
	if err != nil || !ok || id != identity || iss != attesttest.Issuer {
		t.Fatalf("%q %q %v %v", id, iss, ok, err)
	}
	// A bundle the claim came from is not thereby trusted: the same bundle still fails an identity pin of another.
	o := k.opts
	o.Identity = "https://example.test/someone-else"
	if _, err := attest.Verify(marshal(t, b), o); err == nil {
		t.Error("a claimed identity was taken for a verified one")
	}
	// A static bundle has no certificate.
	sb, _ := staticBundle(t, nil)
	if id, iss, ok, err := attest.KeylessIdentity(marshal(t, sb)); err != nil || ok || id != "" || iss != "" {
		t.Errorf("a static bundle: %q %q %v %v", id, iss, ok, err)
	}
	empty := b
	empty.VerificationMaterial.X509CertificateChain = &attest.CertChain{}
	junk := b
	junk.VerificationMaterial.X509CertificateChain = &attest.CertChain{Certificates: []attest.RawBytes{{RawBytes: []byte("junk")}}}
	for name, raw := range map[string][]byte{
		"an empty chain": marshal(t, empty), "a junk certificate": marshal(t, junk), "not JSON": []byte("nope"),
	} {
		if _, _, ok, err := attest.KeylessIdentity(raw); err == nil || ok {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

// A certificate with no SAN names no identity, so no pin can match it.
func TestKeylessIdentityRefusesACertificateWithNoIdentity(t *testing.T) {
	b, _ := keylessBundle(t)
	cert := &x509.Certificate{SerialNumber: bigOne(), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	key, _ := ecdsa.GenerateKey(elliptic256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b.VerificationMaterial.X509CertificateChain = &attest.CertChain{Certificates: []attest.RawBytes{{RawBytes: der}}}
	if _, _, ok, err := attest.KeylessIdentity(marshal(t, b)); err == nil || ok {
		t.Fatalf("%v %v", ok, err)
	}
}

// Keyless verification refuses a certificate chain that is empty, too long, junk, or not the one that signed.
func TestKeylessVerifyRefusesABrokenChain(t *testing.T) {
	b, k := keylessBundle(t)
	leaf := b.VerificationMaterial.X509CertificateChain.Certificates[0]
	cases := map[string]func(b *attest.Bundle){
		"an empty chain": func(b *attest.Bundle) { b.VerificationMaterial.X509CertificateChain = &attest.CertChain{} },
		"a chain of nine": func(b *attest.Bundle) {
			b.VerificationMaterial.X509CertificateChain = &attest.CertChain{Certificates: []attest.RawBytes{leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf}}
		},
		"a junk certificate": func(b *attest.Bundle) {
			b.VerificationMaterial.X509CertificateChain = &attest.CertChain{Certificates: []attest.RawBytes{{RawBytes: []byte("junk")}}}
		},
		"no Rekor entry": func(b *attest.Bundle) { b.VerificationMaterial.TlogEntries = nil },
		"a signature by another key": func(b *attest.Bundle) {
			b.DSSEEnvelope.Signatures = []token.Signature{{Sig: base64.StdEncoding.EncodeToString(mustSig(t))}}
		},
	}
	for name, mod := range cases {
		c := b
		mod(&c)
		if _, err := attest.Verify(marshal(t, c), k.opts); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// What a verifier is given to trust: neither root nor Rekor key, or a trusted root and nothing to pin.
	for name, mod := range map[string]func(o *attest.VerifyOptions){
		"no trust at all":    func(o *attest.VerifyOptions) { o.Roots, o.RekorKey = nil, nil },
		"no Rekor key":       func(o *attest.VerifyOptions) { o.RekorKey = nil },
		"no issuer pinned":   func(o *attest.VerifyOptions) { o.Issuer = "" },
		"no identity pinned": func(o *attest.VerifyOptions) { o.Identity = "" },
	} {
		o := k.opts
		mod(&o)
		if _, err := attest.Verify(marshal(t, b), o); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// Rekor's signed time picks the Fulcio chain: a chain not yet valid, or expired, at that time does not vouch.
func TestTrustedRootWindowsAreEnforcedAtRekorsTime(t *testing.T) {
	b, k := keylessBundle(t)
	raw := marshal(t, b)
	now := time.Now()
	build := func(ca, lg attest.Window) attest.VerifyOptions {
		tr, err := attest.BuildTrustedRoot([]attest.BuildCA{{PEM: k.fulcio.RootPEM, Window: ca}},
			[]attest.BuildLog{{PEM: k.rekor.KeyPEM, Window: lg}})
		if err != nil {
			t.Fatal(err)
		}
		return trustOpts(tr, t)
	}
	if _, err := attest.Verify(raw, build(attest.Window{}, attest.Window{})); err != nil {
		t.Fatal("open windows:", err)
	}
	if _, err := attest.Verify(raw, build(attest.Window{Start: now.Add(-time.Hour), End: now.Add(time.Hour)}, attest.Window{Start: now.Add(-time.Hour), End: now.Add(time.Hour)})); err != nil {
		t.Fatal("windows holding now:", err)
	}
	for name, o := range map[string]attest.VerifyOptions{
		"a CA not valid yet":  build(attest.Window{Start: now.Add(time.Hour)}, attest.Window{}),
		"a CA expired":        build(attest.Window{End: now.Add(-time.Hour)}, attest.Window{}),
		"a Rekor key not yet": build(attest.Window{}, attest.Window{Start: now.Add(time.Hour)}),
		"a Rekor key expired": build(attest.Window{}, attest.Window{End: now.Add(-time.Hour)}),
	} {
		if _, err := attest.Verify(raw, o); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// A bundle whose Rekor entry names a log the trusted root does not list, and a root with no CA or no log.
	c := b
	c.VerificationMaterial.TlogEntries = []attest.TlogEntry{b.VerificationMaterial.TlogEntries[0]}
	c.VerificationMaterial.TlogEntries[0].LogID = attest.LogID{KeyID: []byte("not-listed")}
	good := build(attest.Window{}, attest.Window{})
	if _, err := attest.Verify(marshal(t, c), good); err == nil {
		t.Error("an entry from an unlisted log verified")
	}
	other := attesttest.NewFulcio(t)
	tr, _ := attest.BuildTrustedRoot([]attest.BuildCA{{PEM: other.RootPEM}}, []attest.BuildLog{{PEM: k.rekor.KeyPEM}})
	if _, err := attest.Verify(raw, trustOpts(tr, t)); err == nil {
		t.Error("a chain from a CA the root does not list verified")
	}
	if _, err := attest.Verify(raw, attest.VerifyOptions{Trust: &attest.TrustedRoot{}, Identity: identity, Issuer: attesttest.Issuer}); err == nil {
		t.Error("an empty trusted root verified a bundle")
	}
}

func TestWindowContainsIsInclusiveAtBothEnds(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	w := attest.Window{Start: t0, End: t1}
	for at, want := range map[time.Time]bool{t0.Add(-time.Nanosecond): false, t0: true, t0.Add(time.Minute): true, t1: true, t1.Add(time.Nanosecond): false} {
		if got := w.Contains(at); got != want {
			t.Errorf("%s: %v", at, got)
		}
	}
	if !(attest.Window{}).Contains(t0) || !(attest.Window{End: t1}).Contains(t0.Add(-1000*time.Hour)) || (attest.Window{Start: t1}).Contains(t0) {
		t.Error("an open end")
	}
}

func TestBuildTrustedRootRefusesAWindowThatEndsBeforeItStarts(t *testing.T) {
	f, r := attesttest.NewFulcio(t), attesttest.NewRekor(t)
	t1 := time.Now()
	bad := attest.Window{Start: t1, End: t1.Add(-time.Hour)}
	if _, err := attest.BuildTrustedRoot([]attest.BuildCA{{PEM: f.RootPEM, Window: bad}}, []attest.BuildLog{{PEM: r.KeyPEM}}); err == nil {
		t.Error("a CA window ending before it starts")
	}
	if _, err := attest.BuildTrustedRoot([]attest.BuildCA{{PEM: f.RootPEM}}, []attest.BuildLog{{PEM: r.KeyPEM, Window: bad}}); err == nil {
		t.Error("a log window ending before it starts")
	}
	ok := attest.Window{Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	tr, err := attest.BuildTrustedRoot([]attest.BuildCA{{PEM: f.RootPEM, Window: ok}}, []attest.BuildLog{{PEM: r.KeyPEM}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attest.ParseTrustedRoot(tr); err != nil {
		t.Fatal(err)
	}
	// A hand-edited document with the window reversed is refused on the way back in.
	edited := strings.Replace(string(tr), "2026-06-01T00:00:00Z", "2025-06-01T00:00:00Z", 1)
	if edited == string(tr) {
		t.Fatal("the window end is not in the document")
	}
	if _, err := attest.ParseTrustedRoot([]byte(edited)); err == nil {
		t.Error("a trusted root with a window ending before it starts parsed")
	}
}

func TestParseKeysRefusesWhatIsNotAnECDSAKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	for name, raw := range map[string][]byte{
		"empty": nil, "text": []byte("hello"), "an ed25519 key": edPEM, "a JWKS that is not one": []byte(`{"keys":[{"kty":"RSA","kid":"x"}]}`),
		"JSON that is not a key set": []byte(`{"keys":"x"}`),
	} {
		if ks, err := attest.ParseKeys(raw); err == nil {
			t.Errorf("%s: parsed %v", name, ks)
		}
		if _, err := attest.ParseRekorKey(raw); err == nil {
			t.Errorf("%s: ParseRekorKey accepted it", name)
		}
	}
	// An empty JWKS is a key set with nothing in it: there is no Rekor key to take from it.
	if _, err := attest.ParseRekorKey([]byte(`{"keys":[]}`)); err == nil {
		t.Error("ParseRekorKey took a key from an empty key set")
	}
	// A real key in a JWKS and in PEM gives the same key id.
	sg, ks := staticKey(t)
	jwk, err := token.PublicJWK(sg.Public())
	if err != nil {
		t.Fatal(err)
	}
	jwks := marshal(t, token.JWKS{Keys: []token.JWK{jwk}})
	got, err := attest.ParseKeys(jwks)
	if err != nil || len(got) != 1 || got[sg.KeyID()] == nil {
		t.Fatalf("a JWKS: %v %v", got, err)
	}
	pk, _ := x509.MarshalPKIXPublicKey(ks[sg.KeyID()])
	got2, err := attest.ParseKeys(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pk}))
	if err != nil || got2[sg.KeyID()] == nil {
		t.Fatalf("a PEM key: %v %v", got2, err)
	}
}

func TestParseRootsRefusesWhatHoldsNoCertificate(t *testing.T) {
	for name, raw := range map[string][]byte{
		"empty": nil, "text": []byte("hello"),
		"a key, not a certificate":      pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")}),
		"a certificate block with junk": []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
	} {
		if _, err := attest.ParseRoots(raw); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	f := attesttest.NewFulcio(t)
	if p, err := attest.ParseRoots(f.RootPEM); err != nil || p == nil {
		t.Fatal(err)
	}
}

// --- inclusion proofs ---

// proofBundle is a keyless bundle whose Rekor entry carries an inclusion proof into a log of the given size built
// around its body: its leaf is leaf 0, the other leaves are made up. A checkpoint is added when cp is not nil.
func proofBundle(t *testing.T, size int, cp func(size int, root []byte) any) attest.Bundle {
	t.Helper()
	b, _ := keylessBundle(t)
	e := &b.VerificationMaterial.TlogEntries[0]
	h := rfc6962.DefaultHasher
	leaves := [][]byte{h.HashLeaf(e.CanonicalizedBody)}
	for i := 1; i < size; i++ {
		leaves = append(leaves, h.HashLeaf([]byte{byte(i)}))
	}
	var hashes []string
	var root func(l [][]byte) []byte
	root = func(l [][]byte) []byte {
		if len(l) == 1 {
			return l[0]
		}
		k := 1
		for k*2 < len(l) {
			k *= 2
		}
		return h.HashChildren(root(l[:k]), root(l[k:]))
	}
	// The audit path of leaf 0 in an RFC 6962 tree: the sibling subtrees from the bottom up.
	var path func(l [][]byte) [][]byte
	path = func(l [][]byte) [][]byte {
		if len(l) == 1 {
			return nil
		}
		k := 1
		for k*2 < len(l) {
			k *= 2
		}
		return append(path(l[:k]), root(l[k:]))
	}
	for _, p := range path(leaves) {
		hashes = append(hashes, hex.EncodeToString(p))
	}
	rt := root(leaves)
	p := &attest.InclProof{LogIndex: "0", TreeSize: strconv.Itoa(size), RootHash: hex.EncodeToString(rt), Hashes: hashes}
	if cp != nil {
		p.Checkpoint = marshal(t, cp(size, rt))
	}
	e.InclusionProof = p
	return b
}

func checkpointText(size int, root []byte) string {
	return "rekor.example.test - 123\n" + strconv.Itoa(size) + "\n" + base64.StdEncoding.EncodeToString(root) + "\n\n- sig\n"
}

func TestCheckInclusionProofAcceptsAProofToTheStatedRoot(t *testing.T) {
	for _, size := range []int{1, 2, 3, 4, 5, 8, 11} {
		b := proofBundle(t, size, nil)
		present, err := attest.CheckInclusionProof(marshal(t, b))
		if err != nil || !present {
			t.Errorf("size %d: %v %v", size, present, err)
		}
	}
	// With Rekor's checkpoint stating the same tree, as a note string and as an envelope.
	for name, cp := range map[string]func(int, []byte) any{
		"a string":    func(n int, r []byte) any { return checkpointText(n, r) },
		"an envelope": func(n int, r []byte) any { return map[string]string{"envelope": checkpointText(n, r)} },
	} {
		b := proofBundle(t, 5, cp)
		if present, err := attest.CheckInclusionProof(marshal(t, b)); err != nil || !present {
			t.Errorf("checkpoint as %s: %v %v", name, present, err)
		}
	}
	// The proof's own log index may be absent: the entry's is used.
	b := proofBundle(t, 3, nil)
	b.VerificationMaterial.TlogEntries[0].InclusionProof.LogIndex = ""
	b.VerificationMaterial.TlogEntries[0].LogIndex = "0"
	if present, err := attest.CheckInclusionProof(marshal(t, b)); err != nil || !present {
		t.Errorf("entry log index: %v %v", present, err)
	}
}

func TestCheckInclusionProofRefusesWhatDoesNotProve(t *testing.T) {
	good := proofBundle(t, 5, func(n int, r []byte) any { return checkpointText(n, r) })
	if _, err := attest.CheckInclusionProof(marshal(t, good)); err != nil {
		t.Fatal(err)
	}
	flip := func(s string) string {
		b := []byte(s)
		if b[0] == '0' {
			b[0] = '1'
		} else {
			b[0] = '0'
		}
		return string(b)
	}
	clone := func() attest.Bundle {
		c := good
		c.VerificationMaterial.TlogEntries = []attest.TlogEntry{good.VerificationMaterial.TlogEntries[0]}
		e := &c.VerificationMaterial.TlogEntries[0]
		e.CanonicalizedBody = append([]byte(nil), e.CanonicalizedBody...)
		p := *e.InclusionProof
		p.Hashes = append([]string(nil), p.Hashes...)
		e.InclusionProof = &p
		return c
	}
	cases := map[string]func(c *attest.Bundle){
		"a changed body": func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].CanonicalizedBody[0] ^= 1 },
		"another root": func(c *attest.Bundle) {
			p := c.VerificationMaterial.TlogEntries[0].InclusionProof
			p.RootHash = flip(p.RootHash)
		},
		"a changed path hash": func(c *attest.Bundle) {
			p := c.VerificationMaterial.TlogEntries[0].InclusionProof
			p.Hashes[0] = flip(p.Hashes[0])
		},
		"a path hash dropped": func(c *attest.Bundle) {
			p := c.VerificationMaterial.TlogEntries[0].InclusionProof
			p.Hashes = p.Hashes[1:]
		},
		"a path hash added": func(c *attest.Bundle) {
			p := c.VerificationMaterial.TlogEntries[0].InclusionProof
			p.Hashes = append(p.Hashes, p.Hashes[0])
		},
		"another leaf index":     func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.LogIndex = "1" },
		"an index past the size": func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.LogIndex = "5" },
		"a bigger tree size":     func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.TreeSize = "6" },
		"a zero tree size":       func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.TreeSize = "0" },
		"a size not a number":    func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.TreeSize = "five" },
		"an index not a number":  func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.LogIndex = "-1" },
		"a root not hex":         func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.RootHash = "zz" },
		"a short root":           func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.RootHash = "00" },
		"a path hash not hex":    func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.Hashes[0] = "zz" },
		"a short path hash":      func(c *attest.Bundle) { c.VerificationMaterial.TlogEntries[0].InclusionProof.Hashes[0] = "00" },
		"a checkpoint of fewer lines": func(c *attest.Bundle) {
			c.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint = marshal(t, "origin\n5")
		},
		"a checkpoint size not a number": func(c *attest.Bundle) {
			c.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint = marshal(t, "o\nx\n"+base64.StdEncoding.EncodeToString(make([]byte, 32)))
		},
		"a checkpoint root not base64": func(c *attest.Bundle) {
			c.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint = marshal(t, "o\n5\n!!!")
		},
		"a checkpoint of another size": func(c *attest.Bundle) {
			p := c.VerificationMaterial.TlogEntries[0].InclusionProof
			root, _ := hex.DecodeString(p.RootHash)
			p.Checkpoint = marshal(t, checkpointText(6, root))
		},
		"a checkpoint of another root": func(c *attest.Bundle) {
			c.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint = marshal(t, checkpointText(5, make([]byte, 32)))
		},
	}
	for name, mod := range cases {
		c := clone()
		mod(&c)
		if _, err := attest.CheckInclusionProof(marshal(t, c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A second entry with a bad proof is refused even when the first is good.
	c := clone()
	bad := *c.VerificationMaterial.TlogEntries[0].InclusionProof
	bad.RootHash = flip(bad.RootHash)
	bad.Checkpoint = nil
	e2 := c.VerificationMaterial.TlogEntries[0]
	e2.InclusionProof = &bad
	c.VerificationMaterial.TlogEntries = append(c.VerificationMaterial.TlogEntries, e2)
	if _, err := attest.CheckInclusionProof(marshal(t, c)); err == nil {
		t.Error("a bad second entry accepted")
	}
}

// No proof is not a failed proof: it is reported as absent, so the caller knows only the signed timestamp vouches.
func TestCheckInclusionProofReportsAnAbsentProof(t *testing.T) {
	b, _ := keylessBundle(t)
	if present, err := attest.CheckInclusionProof(marshal(t, b)); err != nil || present {
		t.Errorf("an entry with no proof: %v %v", present, err)
	}
	b.VerificationMaterial.TlogEntries = nil
	if present, err := attest.CheckInclusionProof(marshal(t, b)); err != nil || present {
		t.Errorf("no entries: %v %v", present, err)
	}
	if _, err := attest.CheckInclusionProof([]byte("nope")); err == nil {
		t.Error("not a bundle")
	}
}

// Pins today's behaviour with more than one Rekor entry: the first entry without an inclusion proof ends the check
// and the proof is reported absent, even when another entry carries one. Bundles carry one tlog entry today; a change
// to check every entry would change this test on purpose.
func TestCheckInclusionProofStopsAtTheFirstEntryWithoutAProof(t *testing.T) {
	withProof := proofBundle(t, 5, nil).VerificationMaterial.TlogEntries[0]
	noProof := withProof
	noProof.InclusionProof = nil

	b := proofBundle(t, 5, nil)
	b.VerificationMaterial.TlogEntries = append(b.VerificationMaterial.TlogEntries[:0], noProof, withProof)
	if present, err := attest.CheckInclusionProof(marshal(t, b)); err != nil || present {
		t.Errorf("first entry without a proof, second with one: got present=%v err=%v, want absent", present, err)
	}

	b = proofBundle(t, 5, nil)
	b.VerificationMaterial.TlogEntries = append(b.VerificationMaterial.TlogEntries[:0], withProof, noProof)
	if present, err := attest.CheckInclusionProof(marshal(t, b)); err != nil || present {
		t.Errorf("first entry with a proof, second without: got present=%v err=%v, want absent", present, err)
	}
}

func bigOne() *big.Int { return big.NewInt(1) }

func elliptic256() elliptic.Curve { return elliptic.P256() }

// mustSig is a well-formed ECDSA signature by a key nobody trusts.
func mustSig(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sig, err := ecdsa.SignASN1(rand.Reader, k, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}
