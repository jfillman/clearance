package verify_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jfillman/clearance/internal/verify"
)

// A packet is a directory anyone can hand a reviewer. Its three entry files are the manifest, packet.json and the
// carried records; whatever they hold, Verify returns a report and never panics, and never exit 0, because arbitrary
// files are not a packet whose records recompute and whose figures agree. (The valid case is exercised by the server
// tests: a fuzzer cannot assemble a packet that verifies.) The ledger files are fed the same bytes, so the key and
// checkpoint readers see them too.
func FuzzVerifyPacket(f *testing.F) {
	const pkt = `{"schema":"clearance.packet/v1","header":{"generated_at":"2026-01-01T00:00:00Z","observation_scopes":["s"],"scopes_named":true,"filter":{"App":"a","Env":"e","Cluster":"c"},"chain":{"count":1,"head":"00","first_seq":1,"last_seq":1,"records_in_window":1,"records_carried":1}},"coverage_statement":{"total_records":1,"by_coverage":[{"state":"covered","count":1}]},"changes":[{"id":"c","attestation":{"seq":1,"digest":"d","bundle":"attestations/c.json"}}],"acceptances":{"status":"none"},"verification":{"statement":"s","proofs_file":"evidence/proofs.json","ledger":{"state":"checkpointed","origin":"o","size":1,"root":"00","checkpoint_file":"ledger/checkpoint.txt"},"attestations_carried":1}}`
	const rec = `{"seq":1,"prev_hash":"","hash":"0000000000000000000000000000000000000000000000000000000000000000","kind":"decision"}`
	f.Add([]byte(pkt), []byte(rec+"\n"), []byte(`{"files":{"packet.json":"00"}}`))
	f.Add([]byte(`{"schema":"clearance.packet/v1"}`), []byte(rec), []byte(`{}`))
	f.Add([]byte(`{"schema":"other"}`), []byte("not json\n\n"), []byte(`[]`))
	f.Add([]byte(`not json`), []byte(`{"seq":"x"}`+"\n"), []byte(``))
	f.Add([]byte(``), []byte(``), []byte(``))
	f.Fuzz(func(t *testing.T, packet, records, manifest []byte) {
		dir := t.TempDir()
		for name, b := range map[string][]byte{
			"packet.json":               packet,
			"evidence/records.jsonl":    records,
			"MANIFEST.json":             manifest,
			"evidence/proofs.json":      packet,
			"ledger/checkpoint.txt":     records,
			"ledger/log-keys.txt":       manifest,
			"ledger/witness-policy.txt": manifest,
		} {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Skip()
			}
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Skip()
			}
		}
		rep := verify.Verify(dir, verify.Options{})
		if rep == nil || len(rep.Checks) == 0 {
			t.Fatalf("no report for %q %q %q", packet, records, manifest)
		}
		if rep.ExitCode() == 0 {
			t.Fatalf("arbitrary files verified as a packet: %q %q %q", packet, records, manifest)
		}
	})
}
