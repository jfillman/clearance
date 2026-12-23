package attest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// An artifact attestation signs a file rather than a change: an in-toto Statement v1 whose subject names the file's
// sha256 and whose predicate type says what the file is (a kind pack: SDK-2). The envelope, the signature, the
// keyless identity and Rekor's entry are checked exactly as Verify checks a change attestation's; only the statement
// differs, because its predicate is not a change's.

var lowerHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ArtifactStatement is the statement of an artifact attestation. Its predicate is kept as written: the verifier reads
// the subject and the predicate type, never the predicate.
type ArtifactStatement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// ArtifactResult is what a good artifact bundle says.
type ArtifactResult struct {
	*Result
	PredicateType string
}

// VerifyArtifact checks a bundle that signs a file: the envelope and signature as Verify checks them (opts.Keys for
// a static key; opts.Trust or Roots and RekorKey, with Identity and Issuer, for a keyless certificate), then that the
// statement is an in-toto Statement v1 of one of predicateTypes with exactly one subject, whose digest is digest
// ("sha256:<64 lowercase hex>", compared exactly: an uppercase spelling of the same hash is refused), and that its
// predicate is a JSON object. One signature covers one file. Any failure is an error.
func VerifyArtifact(raw []byte, digest string, predicateTypes []string, opts VerifyOptions) (*ArtifactResult, error) {
	if len(predicateTypes) == 0 {
		return nil, errors.New("attest: no predicate type to accept")
	}
	payload, res, err := verifyEnvelope(raw, opts)
	if err != nil {
		return nil, err
	}
	var st ArtifactStatement
	if err := strictJSON(payload, &st); err != nil {
		return nil, fmt.Errorf("attest: the statement: %w", err)
	}
	switch {
	case st.Type != StatementType:
		return nil, fmt.Errorf("attest: _type is %q, want %s", st.Type, StatementType)
	case !slices.Contains(predicateTypes, st.PredicateType):
		return nil, fmt.Errorf("attest: predicateType is %q, want one of %s", st.PredicateType, strings.Join(predicateTypes, ", "))
	case len(st.Subject) == 0:
		return nil, errors.New("attest: no subject")
	case !bytes.HasPrefix(bytes.TrimSpace(st.Predicate), []byte("{")):
		return nil, errors.New("attest: the predicate is not a JSON object")
	}
	alg, hex, ok := strings.Cut(digest, ":")
	if !ok || alg != "sha256" || !lowerHex64.MatchString(hex) {
		return nil, fmt.Errorf("attest: %q is not sha256:<64 lowercase hex>", digest)
	}
	if len(st.Subject) != 1 {
		return nil, fmt.Errorf("attest: the statement names %d subjects; an artifact attestation names exactly one", len(st.Subject))
	}
	sub := st.Subject[0]
	if sub.Name == "" || len(sub.Digest) == 0 {
		return nil, errors.New("attest: a subject needs a name and a digest")
	}
	if sub.Digest[alg] != hex {
		return nil, fmt.Errorf("attest: the statement does not name subject %s", digest)
	}
	return &ArtifactResult{Result: res, PredicateType: st.PredicateType}, nil
}
