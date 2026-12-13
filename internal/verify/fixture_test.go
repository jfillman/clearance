package verify_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/verify"
)

// A small hand-made packet, written the way the packet builder writes one (the layout docs/packet.md describes), with every
// key generated in the test and no network: a hash-chained set of records, a checkpoint signed by a throwaway log key and
// countersigned by a throwaway witness, an inclusion proof for each record under it, the packet.json figures that recount
// from the records, and the manifest. The tests then damage one thing at a time.

const (
	labOrigin = "verify-test-log"
	labFrom   = "2026-10-01T00:00:00Z"
	labTo     = "2026-11-01T00:00:00Z"
	labGen    = "2026-11-02T00:00:00Z"
)

type lab struct {
	t       *testing.T
	dir     string
	files   map[string][]byte
	recs    []map[string]any // as written, with "hash"
	hashes  []string
	size    int // the checkpoint's size
	logV    string
	logS    string
	witV    string
	policy  []byte
	vkeys   []byte
	root    []byte
	cpRaw   []byte
	packet  map[string]any
	witSkey string
}

type labOpts struct {
	records    int  // carried records (default 4)
	size       int  // the checkpoint's tree size (default: all records); 0 with noCP false means all
	noCP       bool // no ledger at all
	cosign     bool // countersign the checkpoint with the witness
	mutRecords func([]map[string]any)
	mutPacket  func(map[string]any)
}

func newLab(t *testing.T, o labOpts) *lab {
	t.Helper()
	n := o.records
	if n == 0 {
		n = 4
	}
	l := &lab{t: t, files: map[string][]byte{}}
	var prev string
	var jsonl []byte
	for i := 0; i < n; i++ {
		m := map[string]any{"seq": int64(i), "ts": fmt.Sprintf("2026-10-12T08:%02d:00Z", i), "tool": "deploy.apply", "decision": "allow",
			"prev_hash": prev, "change": map[string]any{"id": fmt.Sprintf("ch-%d", i), "app": "web", "env": "prod", "cluster": "c1"}}
		l.recs = append(l.recs, m)
	}
	if o.mutRecords != nil {
		o.mutRecords(l.recs)
	}
	for i, m := range l.recs {
		m["prev_hash"] = prev
		cb, err := canon.Canonical(m)
		if err != nil {
			t.Fatal(err)
		}
		h := canon.SHA256Hex(cb)
		m["hash"] = h
		l.hashes = append(l.hashes, h)
		prev = h
		line, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		jsonl = append(jsonl, line...)
		jsonl = append(jsonl, '\n')
		_ = i
	}
	l.files["evidence/records.jsonl"] = jsonl
	l.size = o.size
	if l.size == 0 {
		l.size = n
	}

	ledger := map[string]any{"state": "no-checkpoint"}
	if !o.noCP {
		l.buildLedger(o.cosign)
		ledger = map[string]any{"state": "checkpointed", "origin": labOrigin, "size": l.size, "root": hex.EncodeToString(l.root),
			"checkpoint_file": "ledger/checkpoint.txt", "witnessed": o.cosign, "records_checkpointed": l.size, "records_not_checkpointed": n - l.size, "proofs_carried": l.size}
	}
	byCov := []any{}
	for _, s := range evidence.Coverage {
		c := 0
		if s == evidence.CoverageAuthorizedAndVerified {
			c = n
		}
		byCov = append(byCov, map[string]any{"state": s, "count": c})
	}
	ck := l.size
	if o.noCP {
		ck = 0
	}
	byAss := []any{map[string]any{"state": "checkpointed", "count": ck}, map[string]any{"state": "recorded-not-checkpointed", "count": n - ck}, map[string]any{"state": "not-recorded", "count": 0}}
	l.packet = map[string]any{
		"schema": "clearance.packet/v1",
		"header": map[string]any{"generated_at": labGen, "from": labFrom, "to": labTo, "observation_scopes": []any{}, "scopes_named": false, "filter": map[string]any{},
			"chain": map[string]any{"count": n, "head": prev, "first_seq": 0, "last_seq": n - 1, "records_in_window": n, "records_carried": n}},
		"coverage_statement": map[string]any{"total_records": n, "by_coverage": byCov, "by_assurance": byAss, "observation_health": []any{}},
		"changes":            []any{},
		"acceptances":        map[string]any{"status": "none", "receipts": []any{}},
		"exceptions":         map[string]any{"by_class": []any{}, "rows": []any{}},
		"verification":       map[string]any{"ledger": ledger, "attestations_carried": 0},
	}
	if !o.noCP {
		l.packet["verification"].(map[string]any)["proofs_file"] = "evidence/proofs.json"
	}
	if o.mutPacket != nil {
		o.mutPacket(l.packet)
	}
	l.flush()
	return l
}

// flush writes packet.json and the manifest from the current files, then everything to a fresh directory.
func (l *lab) flush() {
	l.t.Helper()
	pj, err := json.MarshalIndent(l.packet, "", " ")
	if err != nil {
		l.t.Fatal(err)
	}
	l.files["packet.json"] = pj
	l.reManifest()
}

func (l *lab) reManifest() {
	l.t.Helper()
	m := map[string]string{}
	for name, b := range l.files {
		if name != "MANIFEST.json" {
			m[name] = sha(b)
		}
	}
	mb, err := json.Marshal(map[string]any{"schema": "clearance.packet-manifest/v1", "files": m})
	if err != nil {
		l.t.Fatal(err)
	}
	l.files["MANIFEST.json"] = mb
	l.write()
}

func (l *lab) write() {
	l.t.Helper()
	l.dir = filepath.Join(l.t.TempDir(), "packet")
	for name, b := range l.files {
		p := filepath.Join(l.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			l.t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			l.t.Fatal(err)
		}
	}
}

// buildLedger writes the checkpoint over the first l.size records, the proofs and the keys.
func (l *lab) buildLedger(cosign bool) {
	t := l.t
	var err error
	l.logS, l.logV, err = note.GenerateKey(nil, labOrigin)
	if err != nil {
		t.Fatal(err)
	}
	wS, wV, err := note.GenerateKey(nil, "lab-witness")
	if err != nil {
		t.Fatal(err)
	}
	l.witSkey = wS
	l.witV, err = f_note.VKeyToCosignatureV1(wV)
	if err != nil {
		t.Fatal(err)
	}
	leaves := make([][]byte, l.size)
	for i := range leaves {
		b, _ := hex.DecodeString(l.hashes[i])
		leaves[i] = rfc6962.DefaultHasher.HashLeaf(b)
	}
	l.root = mth(leaves)
	cp := f_log.Checkpoint{Origin: labOrigin, Size: uint64(l.size), Hash: l.root}
	signer, _, err := f_note.NewEd25519SignerVerifier(l.logS)
	if err != nil {
		t.Fatal(err)
	}
	signers := []note.Signer{signer}
	if cosign {
		ws, err := f_note.NewSignerForCosignatureV1(wS)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, ws)
	}
	l.cpRaw, err = note.Sign(&note.Note{Text: string(cp.Marshal())}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	type pr struct {
		Seq      int64    `json:"seq"`
		Hash     string   `json:"hash"`
		LeafHash string   `json:"leaf_hash"`
		Path     []string `json:"path"`
		TreeSize int64    `json:"tree_size"`
	}
	var prs []pr
	for i := 0; i < l.size; i++ {
		var path []string
		for _, h := range inclPath(i, leaves) {
			path = append(path, hex.EncodeToString(h))
		}
		prs = append(prs, pr{Seq: int64(i), Hash: l.hashes[i], LeafHash: hex.EncodeToString(leaves[i]), Path: path, TreeSize: int64(l.size)})
	}
	pd, _ := json.Marshal(map[string]any{"schema": "clearance.packet-proofs/v1", "origin": labOrigin, "tree_size": l.size, "root": hex.EncodeToString(l.root), "proofs": prs})
	l.files["evidence/proofs.json"] = pd
	l.files["ledger/checkpoint.txt"] = l.cpRaw
	l.vkeys = []byte(l.logV + "\n")
	l.files["ledger/log-keys.txt"] = l.vkeys
	l.policy = []byte(fmt.Sprintf("witness lab %s https://witness.invalid\nquorum lab\n", l.witV))
	l.files["ledger/witness-policy.txt"] = l.policy
}

// opts are the trust inputs a verifier is given for the lab: its own log key and witness policy.
func (l *lab) opts() verify.Options {
	return verify.Options{LogKeys: l.vkeys, LogKeysSrc: "log-keys.txt", WitnessPolicy: l.policy, WitnessPolicySrc: "policy.txt"}
}

func (l *lab) setFile(name string, b []byte) {
	l.t.Helper()
	l.files[name] = b
	l.reManifest()
}

// mth is the RFC 6962 Merkle tree hash over leaf hashes.
func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := split(len(leaves))
	return rfc6962.DefaultHasher.HashChildren(mth(leaves[:k]), mth(leaves[k:]))
}

func split(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

// inclPath is the RFC 6962 audit path of leaf m.
func inclPath(m int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := split(len(leaves))
	if m < k {
		return append(inclPath(m, leaves[:k]), mth(leaves[k:]))
	}
	return append(inclPath(m-k, leaves[k:]), mth(leaves[:k]))
}

func sha(b []byte) string { return canon.SHA256Hex(b) }

func find(rep *verify.Report, prefix string) *verify.Check {
	for i := range rep.Checks {
		if strings.HasPrefix(rep.Checks[i].Name, prefix) {
			return &rep.Checks[i]
		}
	}
	return nil
}

func mustCheck(t *testing.T, rep *verify.Report, prefix string) verify.Check {
	t.Helper()
	c := find(rep, prefix)
	if c == nil {
		names := []string{}
		for _, c := range rep.Checks {
			names = append(names, c.Name)
		}
		t.Fatalf("no check %q in %v", prefix, names)
	}
	return *c
}

func wantStatus(t *testing.T, rep *verify.Report, prefix string, want verify.Status) verify.Check {
	t.Helper()
	c := mustCheck(t, rep, prefix)
	if c.Status != want {
		t.Fatalf("check %q is %s (%s; %v), want %s", c.Name, c.Status, c.Detail, c.Findings, want)
	}
	return c
}

func anyFinding(c verify.Check, sub string) bool {
	if strings.Contains(c.Detail, sub) {
		return true
	}
	for _, f := range c.Findings {
		if strings.Contains(f, sub) {
			return true
		}
	}
	return false
}

func canonBytes(m map[string]any) ([]byte, error) { return canon.Canonical(m) }

func writeFile(p string, b []byte) error { return os.WriteFile(p, b, 0o644) }
