package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/product"
)

// previousReleasePacket is an evidence packet the previous release (v0.74.0, its published image) made and signed: a
// witnessed ledger checkpoint, the inclusion proofs, two static-key change attestations and the signed OSCAL component
// definition. testdata/packets/v0.74.0/README.md says how it was made; its trust/ directory holds the public keys only.
const previousReleasePacket = "../../testdata/packets/v0.74.0"

func previousReleaseVerifyArgs(dir string) []string {
	trust := func(f string) string { return filepath.Join(previousReleasePacket, "trust", f) }
	return []string{"verify", dir, "--no-seen",
		"--log-keys", trust("log-vkeys.txt"), "--witness-policy", trust("witness-policy.txt"),
		"--attest-key", trust("attest-key.pub.pem")}
}

// SEP-5: `clearance verify` on a packet signed by the previous release passes, with and without a product domain named
// (verifiers accept the legacy predicate type for ever, beside the domain's own).
func TestVerifyAPacketThePreviousReleaseSigned(t *testing.T) {
	t.Setenv(product.EnvDomain, "")
	dir := filepath.Join(previousReleasePacket, "packet")

	// What the fixture is: made by v0.74.0, with attestations of the legacy predicate type.
	var pk struct {
		Header struct {
			Producer string `json:"producer"`
		} `json:"header"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "packet.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &pk); err != nil || pk.Header.Producer != "clearance v0.74.0" {
		t.Fatalf("producer %q %v: the fixture is not the previous release's", pk.Header.Producer, err)
	}
	bundles, _ := filepath.Glob(filepath.Join(dir, "attestations", "*.json"))
	if len(bundles) != 2 {
		t.Fatalf("%d attestation bundles, want 2", len(bundles))
	}
	for _, b := range bundles {
		var bundle struct {
			DSSE struct {
				Payload string `json:"payload"`
			} `json:"dsseEnvelope"`
		}
		raw, err := os.ReadFile(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatal(err)
		}
		payload, err := base64.StdEncoding.DecodeString(bundle.DSSE.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var st struct {
			PredicateType string `json:"predicateType"`
		}
		if err := json.Unmarshal(payload, &st); err != nil || st.PredicateType != product.LegacyPredicateType {
			t.Fatalf("%s: predicate type %q %v, want the legacy type", filepath.Base(b), st.PredicateType, err)
		}
	}

	for _, extra := range [][]string{nil, {"--product-domain", product.DefaultDomain}} {
		code, out, errs := runCLI(append(previousReleaseVerifyArgs(dir), extra...)...)
		if code != 0 || !strings.Contains(out, "VERIFIED: every check passed") {
			t.Fatalf("%v: exit %d\n%s\n%s", extra, code, out, errs)
		}
		for _, want := range []string{"[PASS] ledger: checkpoint signed by the log", "[PASS] ledger: witness countersignatures",
			"[PASS] ledger: inclusion proofs: 12 records"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: no %q in\n%s", extra, want, out)
			}
		}
		if n := strings.Count(out, "static signature verified"); n != 2 {
			t.Errorf("%v: %d static attestation signatures verified, want 2\n%s", extra, n, out)
		}
	}
}

// The pass above is not vacuous: the same packet with one record altered fails.
func TestVerifyThePreviousReleasesPacketAlteredFails(t *testing.T) {
	t.Setenv(product.EnvDomain, "")
	src := filepath.Join(previousReleasePacket, "packet")
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if rel == filepath.Join("evidence", "records.jsonl") {
			if !bytes.Contains(b, []byte(`"fixture-app"`)) {
				t.Fatal("records.jsonl does not name fixture-app")
			}
			b = bytes.Replace(b, []byte(`"fixture-app"`), []byte(`"fixture-apq"`), 1)
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(previousReleaseVerifyArgs(dst)...)
	if code != 1 || !strings.Contains(out, "FAILED") {
		t.Fatalf("an altered packet: exit %d\n%s\n%s", code, out, errs)
	}
}
