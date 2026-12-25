package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/verify"
)

// verifyLongPacket writes the packet of a generated chain of n records, all in the window and all under the checkpoint.
// Neither the chain nor the packet is ever held whole.
func verifyLongPacket(t *testing.T, n int64) string {
	t.Helper()
	_, vkey := goldKey(t, goldOrigin)
	res, err := packet.Build(t.Context(), newGoldGenerating(t, n), goldParams(t, packet.Params{LogKeys: []string{vkey}}))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	dir := filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(t.Context(), dir, res, nil, nil); err != nil {
		t.Fatal(err)
	}
	if h, l := res.Packet.Header.Chain, res.Packet.Verification.Ledger; int64(h.Carried) != n || int64(l.ProofsCarried) != n {
		t.Fatalf("the packet of %d records: %+v, %+v", n, h, l)
	}
	return dir
}

// verifyTail changes the end of a file in place and gives what puts it back. The file is not read whole.
func verifyTail(t testing.TB, path string, fn func(end []byte) []byte) (restore func()) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		t.Fatal(err)
	}
	at := max(0, size-32<<10)
	end := make([]byte, size-at)
	if _, err := f.ReadAt(end, at); err != nil {
		t.Fatal(err)
	}
	put := func(f *os.File, b []byte) {
		if err := f.Truncate(at); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(b, at); err != nil {
			t.Fatal(err)
		}
	}
	put(f, fn(slices.Clone(end)))
	return func() {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		put(f, end)
	}
}

// verifyRemanifest makes the manifest of dir say what file now is.
func verifyRemanifest(t testing.TB, dir, file string) {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "MANIFEST.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m packet.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.Files[file] = fmt.Sprintf("%x", h.Sum(nil))
	if raw, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Every way of tampering the verifier's tests hold, done to the last record of a long chain or to its proof, fails the
// check that is for it. Without the race detector the chain has 100,000 records; -short makes it small.
func TestVerifyNamesTamperingAtTheEndOfALongChain(t *testing.T) {
	n := int64(100_000)
	if raceEnabled || testing.Short() {
		n = 2_000
	}
	dir := verifyLongPacket(t, n)
	last := n - 1
	lines := func(fn func(ls []string) []string) func([]byte) []byte { // the first of ls is the end of a line only
		return func(b []byte) []byte {
			ls := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
			return []byte(strings.Join(fn(ls), "\n") + "\n")
		}
	}
	record := func(fn func(l string) string) func([]byte) []byte {
		return lines(func(ls []string) []string { ls[len(ls)-1] = fn(ls[len(ls)-1]); return ls })
	}
	reseal := func(fn func(m map[string]any)) func([]byte) []byte {
		return record(func(l string) string { return verifyReseal(t, l, fn) })
	}
	proof := func(fn func(m map[string]any)) func([]byte) []byte {
		return func(b []byte) []byte {
			i, j := bytes.LastIndex(b, []byte(`{"hash"`)), bytes.LastIndex(b, []byte(`],"root"`))
			return slices.Concat(b[:i], []byte(verifyEdit(t, string(b[i:j]), fn)), b[j:])
		}
	}
	const (
		records = "records: hashes and chain links"
		proofs  = "ledger: inclusion proofs"
		figures = "packet.json: counted figures recompute from the records"
		scopes  = "packet.json: each scope's coverage statement recomputes from the records"
	)
	type want struct{ check, finding string }
	altered := func(m map[string]any) { m["result"] = "changed" }
	seq := fmt.Sprintf("seq %d", last)

	fails := func(rep *verify.Report) map[string]string {
		out := map[string]string{}
		for _, c := range rep.Checks {
			if c.Status == verify.Fail {
				out[c.Name] = c.Detail + "\n" + strings.Join(c.Findings, "\n")
			}
		}
		return out
	}
	good := fails(verify.Verify(dir, verifyGoldKeys(t)))
	for name := range good {
		if !strings.HasPrefix(name, "attestation of ") { // its bundle is made up
			t.Fatalf("the packet as made fails %q: %s", name, good[name])
		}
	}
	for _, tc := range []struct {
		name, file  string
		do          func([]byte) []byte
		oldManifest bool
		want        []want
	}{
		{"altered", vRecords, record(func(l string) string { return verifyEdit(t, l, altered) }), false,
			[]want{{records, "(" + seq + "): ALTERED"}, {proofs, seq + ": the log committed to hash"}}},
		{"altered, and the manifest left as it was", vRecords, record(func(l string) string { return verifyEdit(t, l, altered) }), true,
			[]want{{"manifest", vRecords + ": changed since the manifest was written"}, {records, "ALTERED"}}},
		{"altered and hashed again", vRecords, reseal(altered), false,
			[]want{{records, seq + " is the last record of the chain and does not hash to the head"}, {proofs, seq + ": the log committed to hash"}}},
		{"linked to another record", vRecords, reseal(func(m map[string]any) { m["prev_hash"] = goldHex('0') }), false,
			[]want{{records, seq + fmt.Sprintf(" (line %d): its prev_hash is not the hash of", n)}}},
		{"of another coverage", vRecords, reseal(func(m map[string]any) { m["coverage"] = "break-glass" }), false,
			[]want{{figures, "coverage: records break-glass: the packet says 0, the records give 1"}}},
		{"now says a feed was blind", vRecords, reseal(func(m map[string]any) {
			m["tool"], m["scope"], m["source"] = "observation.health", "acct-one", map[string]any{"name": "cloudtrail"}
			m["health"] = map[string]any{"state": "blind", "interval_seconds": json.Number("300")}
		}), false, []want{{scopes, "scope acct-one, seconds that could not be seen"}}},
		{"missing", vRecords, lines(func(ls []string) []string { return ls[:len(ls)-1] }), false,
			[]want{{proofs, fmt.Sprintf("a proof for seq %d, which the packet does not carry", last)}, {figures, "header: records carried"}}},
		{"there twice", vRecords, lines(func(ls []string) []string { return append(ls, ls[len(ls)-1]) }), false,
			[]want{{records, fmt.Sprintf("line %d (%s) does not come after %s", n+1, seq, seq)}, {figures, "header: records carried"}}},
		{"before the one before it", vRecords, lines(func(ls []string) []string {
			k := len(ls)
			ls[k-1], ls[k-2] = ls[k-2], ls[k-1]
			return ls
		}), false, []want{{records, "records are out of order or repeated"}}},
		{"not a record", vRecords, record(func(l string) string { return l[:len(l)/2] }), false,
			[]want{{records, fmt.Sprintf("line %d: not a record", n)}, {proofs, "which the packet does not carry"}}},

		{"its proof missing", vProofs, func(b []byte) []byte {
			i, j := bytes.LastIndex(b, []byte(`,{"hash"`)), bytes.LastIndex(b, []byte(`],"root"`))
			return slices.Concat(b[:i], b[j:])
		}, false, []want{{proofs, seq + " is under the checkpoint and has no valid inclusion proof"}}},
		{"its proof there twice", vProofs, func(b []byte) []byte {
			i, j := bytes.LastIndex(b, []byte(`,{"hash"`)), bytes.LastIndex(b, []byte(`],"root"`))
			return slices.Concat(b[:j], b[i:j], b[j:])
		}, false, []want{{proofs, seq + " has two proofs"}}},
		{"its proof of another tree", vProofs, proof(func(m map[string]any) { m["tree_size"] = json.Number("3") }), false,
			[]want{{proofs, seq + ": its proof is for a tree of 3 records"}}},
		{"its proof of another hash", vProofs, proof(func(m map[string]any) { m["hash"] = goldHex('0') }), false,
			[]want{{proofs, seq + ": the log committed to hash"}}},
		{"its proof with a path that is no hash", vProofs, proof(func(m map[string]any) { m["path"] = []any{"zz"} }), false,
			[]want{{proofs, seq + ": a hash in its proof is not a SHA-256"}}},
		{"its proof with another path", vProofs, proof(func(m map[string]any) { m["path"].([]any)[0] = goldHex('1') }), false,
			[]want{{proofs, seq + ": NOT under the checkpoint"}}},
		{"its proof of a seq that is not carried", vProofs, proof(func(m map[string]any) { m["seq"] = json.Number(fmt.Sprint(n)) }), false,
			[]want{{proofs, fmt.Sprintf("a proof for seq %d, which the packet does not carry", n)}}},
		{"its proof cut", vProofs, func(b []byte) []byte { return b[:bytes.LastIndex(b, []byte(`"leaf_hash"`))] }, false,
			[]want{{proofs, "evidence/proofs.json is not readable: unexpected end of JSON input"}}},
		{"the proofs of another checkpoint", vProofs, func(b []byte) []byte { return append(b[:len(b)-1], '0', '}') }, false,
			[]want{{proofs, "proofs.json describes a different checkpoint"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := verifyTail(t, filepath.Join(dir, tc.file), tc.do)
			defer func() { restore(); verifyRemanifest(t, dir, tc.file) }()
			if !tc.oldManifest {
				verifyRemanifest(t, dir, tc.file)
			}
			rep := verify.Verify(dir, verifyGoldKeys(t))
			got := fails(rep)
			for _, w := range tc.want {
				if !strings.Contains(got[w.check], w.finding) {
					t.Errorf("%q does not fail with %q: %.600q", w.check, w.finding, got[w.check])
				}
			}
			if rep.ExitCode() != 1 {
				t.Errorf("exit code %d", rep.ExitCode())
			}
		})
	}
	if again := fails(verify.Verify(dir, verifyGoldKeys(t))); len(again) != len(good) {
		t.Fatalf("the packet was not put back: %v", again)
	}
}
