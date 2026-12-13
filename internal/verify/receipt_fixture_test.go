package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/verify"
)

// Everything here is generated inside the test: throwaway P-256 keys, throwaway packets in a temp dir. Nothing is read
// from testdata and nothing touches the network.

type rcptSigner struct {
	t         *testing.T
	recipient string
	signer    *token.KeySigner
}

func newRcptSigner(t *testing.T, recipient string) *rcptSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return &rcptSigner{t: t, recipient: recipient, signer: s}
}

func (s *rcptSigner) payload() receipt.Payload {
	d := strings.Repeat("ab", 32)
	return receipt.Payload{Type: receipt.Type, PacketID: "pk-" + d[:32], PacketDigest: d, Delivery: "dl-12", Recipient: s.recipient,
		Engagement: "FY26 audit", Mappings: []string{"soc2/2017"}, Verdict: receipt.Accepted, SignedAt: "2026-11-14T10:00:00Z"}
}

func (s *rcptSigner) sign(p receipt.Payload) []byte {
	s.t.Helper()
	env, err := receipt.Sign(context.Background(), s.signer, p)
	if err != nil {
		s.t.Fatal(err)
	}
	return env
}

func (s *rcptSigner) pubPEM() []byte { return pubPEMOf(s.t, s.signer.Public()) }

// row is the acceptances-section row the packet builder would print for a receipt: the signed fields, the key it carries.
func (s *rcptSigner) row(env []byte, seq int64, recordHash string) map[string]any {
	s.t.Helper()
	pl, err := receipt.Read(env)
	if err != nil {
		s.t.Fatal(err)
	}
	v, err := receipt.Verify(env, token.KeySet{s.signer.KeyID(): s.signer.Public()})
	if err != nil {
		s.t.Fatal(err)
	}
	jwk, err := token.PublicJWK(s.signer.Public())
	if err != nil {
		s.t.Fatal(err)
	}
	return map[string]any{"seq": seq, "record_hash": recordHash, "packet_id": pl.PacketID, "packet_digest": pl.PacketDigest, "delivery": pl.Delivery,
		"recipient": pl.Recipient, "engagement": pl.Engagement, "framework_mapping_versions": pl.Mappings, "checkpoint": pl.Checkpoint,
		"verdict": pl.Verdict, "control_notes": pl.ControlNotes, "signed_at": pl.SignedAt, "key_id": s.signer.KeyID(), "key": jwk,
		"payload_sha256": v.PayloadSHA256, "envelope": json.RawMessage(env)}
}

// receiptRecord is the packet.receipt chain record the core writes for a receipt.
func receiptRecord(seq int64, ts string, row map[string]any) map[string]any {
	return map[string]any{"seq": seq, "ts": ts, "tool": "packet.receipt", "receipt": map[string]any{"payload_sha256": row["payload_sha256"]},
		"packet": map[string]any{"id": row["packet_id"]}}
}

// revokeRecord is the assurance.key.revoke record the core writes.
func revokeRecord(seq int64, ts, recipient, kid, asOf string) map[string]any {
	return map[string]any{"seq": seq, "ts": ts, "tool": "assurance.key.revoke", "decision": "allow", "boundary": "deployment",
		"provider": map[string]any{"name": "clearance"}, "verified": []any{"tool", "revocation"},
		"revocation": map[string]any{"kind": "recipient-key", "recipient": recipient, "key_id": kid, "as_of": asOf}}
}

// hashed sets prev_hash and hash on a record as the verifier recomputes them, and returns the hash.
func hashed(t *testing.T, m map[string]any) string {
	t.Helper()
	m["prev_hash"] = ""
	delete(m, "hash")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	v, err := canon.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := canon.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	h := canon.SHA256Hex(cb)
	m["hash"] = h
	return h
}

// writeFixturePacket writes packet.json (schema, the given extra top-level sections), the records (seqs ascending, not adjacent so no prev_hash
// link is asserted) and any extra files, and returns the directory. There is no manifest.
func writeFixturePacket(t *testing.T, sections map[string]any, recs []map[string]any, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	doc := map[string]any{"schema": "clearance.packet/v1"}
	for k, v := range sections {
		doc[k] = v
	}
	put := func(name string, b []byte) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	put("packet.json", b)
	var lines []byte
	for _, r := range recs {
		hashed(t, r)
		lb, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(append(lines, lb...), '\n')
	}
	put("evidence/records.jsonl", lines)
	for n, c := range files {
		put(n, c)
	}
	return dir
}

func acceptancesSection(rows []map[string]any, revs ...map[string]any) map[string]any {
	return map[string]any{"acceptances": map[string]any{"status": "received", "receipts": rows, "key_revocations": revs}}
}

// checkNamed returns the report's check whose name starts with prefix.
func checkNamed(t *testing.T, rep *verify.Report, prefix string) verify.Check {
	t.Helper()
	for _, c := range rep.Checks {
		if strings.HasPrefix(c.Name, prefix) {
			return c
		}
	}
	t.Fatalf("no check named %q* in %+v", prefix, rep.Checks)
	return verify.Check{}
}

func findingsHave(c verify.Check, sub string) bool {
	for _, f := range c.Findings {
		if strings.Contains(f, sub) {
			return true
		}
	}
	return strings.Contains(c.Detail, sub)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
