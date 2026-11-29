package attest_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/attestor"
	"github.com/jfillman/clearance/internal/product"
)

// N-7: a verifier configured with a product domain accepts both predicate types, so a packet signed before the change
// (the legacy type) still verifies; a statement under the new type verifies only where that domain is accepted; and
// the signer writes the new type once the domain is set.
func TestPredicateTypeBothAccepted(t *testing.T) {
	n, err := product.New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	sg, ks := staticKey(t)
	b := &attest.Static{Signer: sg}
	sign := func(pt string) []byte {
		st := testStatement()
		st.PredicateType = pt
		s, err := b.Sign(context.Background(), payload(t, st))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(s.Bundle)
		return raw
	}
	old, neu := sign(product.LegacyPredicateType), sign(n.PredicateType())
	withDomain := attest.VerifyOptions{Keys: ks, PredicateTypes: []string{n.PredicateType()}}
	if res, err := attest.Verify(old, withDomain); err != nil || res.Statement.PredicateType != product.LegacyPredicateType {
		t.Fatalf("a legacy-type attestation must still verify with the domain set: %v", err)
	}
	if _, err := attest.Verify(old, attest.VerifyOptions{Keys: ks}); err != nil {
		t.Fatalf("legacy, no domain: %v", err)
	}
	if res, err := attest.Verify(neu, withDomain); err != nil || res.Statement.PredicateType != "https://clearance.example/change-attestation/v1" {
		t.Fatalf("the new type: %v", err)
	}
	if _, err := attest.Verify(neu, attest.VerifyOptions{Keys: ks}); err == nil {
		t.Fatal("a predicate type of a domain the verifier was not given verified")
	}
	other, _ := product.New("other.example")
	if _, err := attest.Verify(neu, attest.VerifyOptions{Keys: ks, PredicateTypes: []string{other.PredicateType()}}); err == nil {
		t.Fatal("another domain's acceptance let this one through")
	}

	st, err := attestor.BuildStatementAs(manifestChange(), outcomeRec(true, treeRoot), "clearance", n.PredicateType())
	if err != nil || st.PredicateType != n.PredicateType() {
		t.Fatalf("the signer under the domain: %+v %v", st, err)
	}
	if st, _ := attestor.BuildStatement(manifestChange(), outcomeRec(true, treeRoot), "clearance"); st.PredicateType != attest.PredicateType {
		t.Fatalf("the default signer: %s", st.PredicateType)
	}
}
