package attest_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/jfillman/clearance/internal/attest"
)

// A bundle is read from a file anyone can hand a verifier. Whatever it holds, ParseBundle returns an error or a bundle,
// never panics, and a bundle it accepts survives a marshal and a parse unchanged. Verify with nothing trusted never
// accepts: an arbitrary file is not an attestation made by a key or a certificate the verifier was told to trust.
func FuzzParseBundle(f *testing.F) {
	f.Add([]byte(`{"mediaType":"` + attest.BundleMediaType + `","verificationMaterial":{"publicKey":{"hint":"k"}},"dsseEnvelope":{"payloadType":"` + attest.PayloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}}`))
	f.Add([]byte(`{"payloadType":"` + attest.PayloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`))
	f.Add([]byte(`{"mediaType":"x","verificationMaterial":{"x509CertificateChain":{"certificates":[{"rawBytes":"AAAA"}]},"tlogEntries":[{"logIndex":"1","logId":{"keyId":"AA=="},"kindVersion":{"kind":"dsse","version":"0.0.1"},"integratedTime":"1","inclusionPromise":{"signedEntryTimestamp":"AA=="},"canonicalizedBody":"e30="}]},"dsseEnvelope":{"payloadType":"p","payload":"","signatures":[]}}`))
	f.Add([]byte(`{"dsseEnvelope":{},"unknown":1}`))
	f.Add([]byte(`{"payloadType":"p","extra":true}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := attest.ParseBundle(raw)
		if err == nil {
			if b == nil {
				t.Fatal("no bundle and no error")
			}
			m1, err := json.Marshal(b)
			if err != nil {
				t.Fatalf("an accepted bundle does not marshal: %v", err)
			}
			b2, err := attest.ParseBundle(m1)
			if err != nil {
				t.Fatalf("an accepted bundle does not parse again: %v\n%s", err, m1)
			}
			m2, err := json.Marshal(b2)
			if err != nil || !bytes.Equal(m1, m2) {
				t.Fatalf("a bundle changed on a round trip:\n%s\n%s", m1, m2)
			}
		}
		if res, err := attest.Verify(raw, attest.VerifyOptions{}); err == nil {
			t.Fatalf("an arbitrary file verified with nothing trusted: %+v", res)
		}
	})
}
