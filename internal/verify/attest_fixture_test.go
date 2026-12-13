package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/token"
)

// A throwaway Sigstore: a CA that issues Fulcio-shaped leaf certificates, a Rekor key that signs entry timestamps, and bundles built
// from them. Generated in the test; no network, no real key or certificate, and no part of the public-good trust root.

const (
	attIssuer   = "https://issuer.test"
	attIdentity = "https://ci.test/workflows/deploy@refs/heads/main"
)

var attNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

func newTestCA(t *testing.T, cn string, notBefore, notAfter time.Time) *testCA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{key: k, cert: c, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue makes a leaf for identity and issuer, valid between nb and na, and returns the leaf's key and DER.
func (ca *testCA) issue(t *testing.T, identity, issuer string, nb, na time.Time) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(identity)
	ext, _ := asn1.Marshal(issuer)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{}, NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, URIs: []*url.URL{u},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, Value: ext}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return k, der
}

type testRekor struct {
	key   *ecdsa.PrivateKey
	pem   []byte
	logID []byte
}

func newTestRekor(t *testing.T) *testRekor {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	id := sha256.Sum256(der)
	return &testRekor{key: k, pem: pubPEMOf(t, &k.PublicKey), logID: id[:]}
}

// attStatement is a valid change-attestation statement about change id.
func attStatement(id string) attest.Statement {
	var st attest.Statement
	st.Type = attest.StatementType
	st.PredicateType = attest.PredicateType
	st.Subject = []attest.Subject{{Name: "tree", Digest: map[string]string{"sha256": hex.EncodeToString(make([]byte, 32))}}}
	st.Predicate.Clearance.ID = id
	st.Predicate.Clearance.ClearedBy = "policy"
	st.Predicate.Clearance.DecidedAt = "2026-11-20T11:00:00Z"
	st.Predicate.Limitations = []string{"test"}
	return st
}

func attPayload(t *testing.T, st attest.Statement) []byte {
	t.Helper()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// envelopeBy signs payload with sign (over the SHA-256 of the DSSE PAE) as a one-signature envelope.
func envelopeBy(t *testing.T, payload []byte, keyID string, sign func(digest []byte) []byte) token.Envelope {
	t.Helper()
	d := sha256.Sum256(token.PAE(attest.PayloadType, payload))
	return token.Envelope{PayloadType: attest.PayloadType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []token.Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sign(d[:]))}}}
}

func ecSign(t *testing.T, k *ecdsa.PrivateKey) func([]byte) []byte {
	return func(d []byte) []byte {
		sig, err := ecdsa.SignASN1(rand.Reader, k, d)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

// staticBundle is a static-key attestation: the signed envelope in a bundle with no material, the key's public half as PEM.
func staticBundle(t *testing.T, payload []byte) (bundle []byte, pubPEM []byte, env token.Envelope) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	env = envelopeBy(t, payload, s.KeyID(), ecSign(t, k))
	b, err := json.Marshal(attest.Bundle{MediaType: attest.BundleMediaType, DSSEEnvelope: env})
	if err != nil {
		t.Fatal(err)
	}
	return b, pubPEMOf(t, &k.PublicKey), env
}

type keylessOpts struct {
	ca         *testCA
	rekor      *testRekor
	identity   string
	issuer     string
	certNB     time.Time
	certNA     time.Time
	integrated time.Time // Rekor's signed time
	proof      bool      // carry an inclusion proof for a one-entry tree
	editEntry  func(*attest.TlogEntry)
}

func defaultKeyless(ca *testCA, r *testRekor) keylessOpts {
	return keylessOpts{ca: ca, rekor: r, identity: attIdentity, issuer: attIssuer, certNB: attNow.Add(-time.Minute), certNA: attNow.Add(10 * time.Minute),
		integrated: attNow, proof: true}
}

// keylessBundle is a keyless attestation: leaf signed by an ephemeral key, Rekor's entry with a signed entry timestamp.
func keylessBundle(t *testing.T, payload []byte, o keylessOpts) (bundle []byte, env token.Envelope) {
	t.Helper()
	leafKey, der := o.ca.issue(t, o.identity, o.issuer, o.certNB, o.certNA)
	env = envelopeBy(t, payload, "", ecSign(t, leafKey))
	ph := sha256.Sum256(payload)
	body, _ := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "dsse", "spec": map[string]any{
		"payloadHash": map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(ph[:])},
		"signatures":  []map[string]string{{"signature": env.Signatures[0].Sig}}}})
	const idx = 0
	set, _ := json.Marshal(struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       int64  `json:"logIndex"`
	}{base64.StdEncoding.EncodeToString(body), o.integrated.Unix(), hex.EncodeToString(o.rekor.logID), idx})
	sd := sha256.Sum256(set)
	sigSET, err := ecdsa.SignASN1(rand.Reader, o.rekor.key, sd[:])
	if err != nil {
		t.Fatal(err)
	}
	te := attest.TlogEntry{LogIndex: strconv.Itoa(idx), LogID: attest.LogID{KeyID: o.rekor.logID}, KindVersion: attest.KindVersion{Kind: "dsse", Version: "0.0.1"},
		IntegratedTime: strconv.FormatInt(o.integrated.Unix(), 10), InclusionPromise: &attest.Promise{SignedEntryTimestamp: sigSET}, CanonicalizedBody: body}
	if o.proof {
		leaf := rfc6962.DefaultHasher.HashLeaf(body)
		te.InclusionProof = &attest.InclProof{LogIndex: strconv.Itoa(idx), TreeSize: "1", RootHash: hex.EncodeToString(leaf)}
	}
	if o.editEntry != nil {
		o.editEntry(&te)
	}
	b := attest.Bundle{MediaType: attest.BundleMediaType, DSSEEnvelope: env}
	b.VerificationMaterial.X509CertificateChain = &attest.CertChain{Certificates: []attest.RawBytes{{RawBytes: der}}}
	b.VerificationMaterial.TlogEntries = []attest.TlogEntry{te}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw, env
}

// attPacket writes a packet whose change id carries the bundle (and the chain's deploy.attestation record when chainDigest is set).
func attPacket(t *testing.T, id string, bundle []byte, packetDigest, chainDigest string, extra map[string]any) string {
	t.Helper()
	att := map[string]any{"seq": 3, "bundle": "evidence/attestations/" + id + ".json"}
	if packetDigest != "" {
		att["digest"] = packetDigest
	}
	sections := map[string]any{"changes": []any{map[string]any{"id": id, "attestation": att}}}
	for k, v := range extra {
		sections[k] = v
	}
	recs := []map[string]any{{"seq": 1, "ts": "2026-11-20T11:00:00Z", "tool": "x"}}
	if chainDigest != "" {
		recs = append(recs, map[string]any{"seq": 3, "ts": "2026-11-20T11:30:00Z", "tool": "deploy.attestation",
			"change": map[string]any{"id": id}, "attestation": map[string]any{"digest": chainDigest}})
	}
	return writeFixturePacket(t, sections, recs, map[string][]byte{"evidence/attestations/" + id + ".json": bundle})
}
