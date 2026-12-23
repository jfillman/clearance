package attest_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/token"
)

const artifactType = "https://example.com/artifact/v1"

// signArtifact signs an artifact statement built from the given parts with a static key.
func signArtifact(t *testing.T, sg token.Signer, subjects []any, predicate any) []byte {
	t.Helper()
	st := map[string]any{"_type": attest.StatementType, "predicateType": artifactType, "subject": subjects, "predicate": predicate}
	s, err := (&attest.Static{Signer: sg}).Sign(context.Background(), marshal(t, st))
	if err != nil {
		t.Fatal(err)
	}
	return marshal(t, s.Bundle)
}

// VerifyArtifact (SDK-2, review fix 5): one subject, named by its exact lowercase sha256, and an object predicate.
func TestVerifyArtifactChecksTheSubjectAndThePredicate(t *testing.T) {
	sg, ks := staticKey(t)
	sum := sha256.Sum256([]byte("the artifact"))
	hexSum := hex.EncodeToString(sum[:])
	digest := "sha256:" + hexSum
	one := func(h string) map[string]any {
		return map[string]any{"name": "a.json", "digest": map[string]any{"sha256": h}}
	}
	opts := attest.VerifyOptions{Keys: ks}
	if _, err := attest.VerifyArtifact(signArtifact(t, sg, []any{one(hexSum)}, map[string]any{}), digest, []string{artifactType}, opts); err != nil {
		t.Fatal("the good attestation does not verify:", err)
	}
	other := sha256.Sum256([]byte("another artifact"))
	for name, tc := range map[string]struct {
		bundle []byte
		digest string
		want   string
	}{
		"an uppercase digest in the statement": {signArtifact(t, sg, []any{one(strings.ToUpper(hexSum))}, map[string]any{}), digest, "does not name subject"},
		"an uppercase digest asked for":        {signArtifact(t, sg, []any{one(hexSum)}, map[string]any{}), "sha256:" + strings.ToUpper(hexSum), "lowercase hex"},
		"two subjects":                         {signArtifact(t, sg, []any{one(hexSum), one(hex.EncodeToString(other[:]))}, map[string]any{}), digest, "exactly one"},
		"the same subject twice":               {signArtifact(t, sg, []any{one(hexSum), one(hexSum)}, map[string]any{}), digest, "exactly one"},
		"another subject":                      {signArtifact(t, sg, []any{one(hex.EncodeToString(other[:]))}, map[string]any{}), digest, "does not name subject"},
		"a predicate that is a list":           {signArtifact(t, sg, []any{one(hexSum)}, []any{}), digest, "not a JSON object"},
		"a predicate that is a string":         {signArtifact(t, sg, []any{one(hexSum)}, "{}"), digest, "not a JSON object"},
		"a null predicate":                     {signArtifact(t, sg, []any{one(hexSum)}, nil), digest, "not a JSON object"},
		"no subject":                           {signArtifact(t, sg, []any{}, map[string]any{}), digest, "no subject"},
		"another digest algorithm":             {signArtifact(t, sg, []any{one(hexSum)}, map[string]any{}), "sha512:" + hexSum, "lowercase hex"},
	} {
		_, err := attest.VerifyArtifact(tc.bundle, tc.digest, []string{artifactType}, opts)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error naming %q, got %v", name, tc.want, err)
		}
	}
}

// A signature with no key id (as cosign writes it) verifies only when the caller opts in and gives exactly one key.
func TestASignatureWithNoKeyIDNeedsOneKeyAndTheOptIn(t *testing.T) {
	sg, ks := staticKey(t)
	sum := sha256.Sum256([]byte("the artifact"))
	hexSum := hex.EncodeToString(sum[:])
	b, err := attest.ParseBundle(signArtifact(t, sg, []any{map[string]any{"name": "a", "digest": map[string]any{"sha256": hexSum}}}, map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	b.DSSEEnvelope.Signatures[0].KeyID = ""
	raw := marshal(t, b)
	types := []string{artifactType}
	if _, err := attest.VerifyArtifact(raw, "sha256:"+hexSum, types, attest.VerifyOptions{Keys: ks}); err == nil {
		t.Fatal("a signature with no key id verified without the opt-in")
	}
	if _, err := attest.VerifyArtifact(raw, "sha256:"+hexSum, types, attest.VerifyOptions{Keys: ks, KeyIDOptional: true}); err != nil {
		t.Fatal(err)
	}
	_, ks2 := staticKey(t)
	two := token.KeySet{}
	for k, v := range ks {
		two[k] = v
	}
	for k, v := range ks2 {
		two[k] = v
	}
	if _, err := attest.VerifyArtifact(raw, "sha256:"+hexSum, types, attest.VerifyOptions{Keys: two, KeyIDOptional: true}); err == nil {
		t.Fatal("a signature with no key id verified against a set of two keys")
	}
	if _, err := attest.VerifyArtifact(raw, "sha256:"+hexSum, types, attest.VerifyOptions{Keys: ks2, KeyIDOptional: true}); err == nil {
		t.Fatal("a signature with no key id verified against another key")
	}
}
