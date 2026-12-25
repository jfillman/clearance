package main

// Golden reports: what `clearance verify` prints for the golden packets (packet_golden_test.go) and for damaged copies
// of two of them. They were recorded before the verifier stopped holding the records in memory, so a difference is a
// change in what is checked, in what order, or in how it is said.
//
//	go test ./cmd/clearance -run 'TestVerifyGolden' -count=1            compare
//	go test ./cmd/clearance -run 'TestVerifyGolden' -count=1 -update    write testdata/verify-goldens

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/verify"
)

const verifyGoldDir = "testdata/verify-goldens"

// verifyReport is the report on dir and the exit code, with the directory's own name taken out.
func verifyReport(dir string, o verify.Options) string {
	rep := verify.Verify(dir, o)
	var b bytes.Buffer
	rep.Write(&b)
	return fmt.Sprintf("%sexit code %d\n", strings.ReplaceAll(b.String(), dir, "PACKET"), rep.ExitCode())
}

func verifyGoldKeys(t testing.TB) verify.Options {
	t.Helper()
	_, vkey := goldKey(t, goldOrigin)
	return verify.Options{LogKeys: []byte(vkey + "\n"), LogKeysSrc: "log-keys.txt"}
}

// verifyGoldReports is the report with no trust input and, under it, the one with the log's key.
func verifyGoldReports(t testing.TB, dir string) string {
	t.Helper()
	return "== no trust inputs\n" + verifyReport(dir, verify.Options{}) + "\n== the log's key supplied\n" + verifyReport(dir, verifyGoldKeys(t))
}

func verifyGoldCompare(t testing.TB, name, got string) {
	t.Helper()
	path := filepath.Join(verifyGoldDir, name+".txt")
	if *goldUpdate {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no golden (generate with -update): %v", err)
	}
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range max(len(g), len(w)) {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			t.Fatalf("%s, line %d:\nwas %q\nis  %q", path, i+1, a, b)
		}
	}
}

// verifyGoldPacket writes the golden packet of ch and c, from the memory store or from a dump.
func verifyGoldPacket(t testing.TB, ch *goldChain, c goldCase, dump bool) string {
	t.Helper()
	mem := memory.New()
	t.Cleanup(mem.Close)
	recs, marks := goldAppend(t, mem, ch)
	p := goldParams(t, c.p)
	if c.keys {
		_, vkey := goldKey(t, goldOrigin)
		p.LogKeys = []string{vkey}
	}
	if c.cp != "" {
		size := int64(len(recs))
		if c.cp != "all" {
			size = marks[c.cp] + 1
		}
		goldCheckpoint(t, mem, recs, size)
	}
	var src packet.Source = mem
	if dump {
		src = goldFileReader(t, recs)
	}
	res, err := packet.Build(context.Background(), src, p)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	_, dir := goldWrite(t, res, c, "verify."+ch.name+"."+c.name)
	return dir
}

// Every golden packet, each of which a golden manifest holds to its bytes.
func TestVerifyGoldenPackets(t *testing.T) {
	chains, cases := goldSet()
	for _, ch := range chains {
		for _, c := range cases[ch.name] {
			label := ch.name + "." + c.name
			t.Run(label, func(t *testing.T) {
				verifyGoldCompare(t, label, verifyGoldReports(t, verifyGoldPacket(t, ch, c, false)))
				if c.cp != "" || len(ch.atts) > 0 { // the packets a dump gives other bytes for
					verifyGoldCompare(t, label+".file", verifyGoldReports(t, verifyGoldPacket(t, ch, c, true)))
				}
			})
		}
	}
	ch := goldMixed()
	for _, c := range []goldCase{
		{name: "no-checkpoint"},
		{name: "checkpoint-mid", cp: "cp"},
		{name: "checkpoint-all", cp: "all"},
		{name: "checkpoint-mid-incident", cp: "cp", p: packet.Params{View: packet.ViewIncident, Title: "made-up incident", App: "app-two"}},
	} {
		label := "stream." + c.name
		t.Run(label, func(t *testing.T) {
			src, st := memory.New(), memory.New()
			t.Cleanup(src.Close)
			t.Cleanup(st.Close)
			recs, marks := goldAppend(t, src, ch)
			var size int64
			if c.cp == "all" {
				size = int64(len(recs))
			} else if c.cp != "" {
				size = marks[c.cp] + 1
			}
			goldLoadStream(t, st, recs, size)
			res, err := packet.BuildStream(context.Background(), st, goldStream, goldParams(t, c.p))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Close()
			_, dir := goldWrite(t, res, c, "verify."+label)
			verifyGoldCompare(t, label, verifyGoldReports(t, dir))
		})
	}
}

// verifyFiles is a packet as its files, to be damaged.
type verifyFiles map[string][]byte

const (
	vRecords = "evidence/records.jsonl"
	vProofs  = "evidence/proofs.json"
)

func readVerifyFiles(t testing.TB, dir string) verifyFiles {
	t.Helper()
	out := verifyFiles{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)], err = os.ReadFile(p)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// write puts the files in a new directory, with a manifest that matches them.
func (f verifyFiles) write(t testing.TB) string {
	t.Helper()
	digests := map[string]string{}
	for n, b := range f {
		if n != "MANIFEST.json" {
			digests[n] = fmt.Sprintf("%x", sha256.Sum256(b))
		}
	}
	man, err := json.Marshal(map[string]any{"schema": "clearance.packet-manifest/v1", "files": digests})
	if err != nil {
		t.Fatal(err)
	}
	f["MANIFEST.json"] = man
	dir := filepath.Join(t.TempDir(), "packet")
	for n, b := range f {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func (f verifyFiles) lines() []string {
	return strings.Split(strings.TrimRight(string(f[vRecords]), "\n"), "\n")
}

func (f verifyFiles) setLines(ls []string) { f[vRecords] = []byte(strings.Join(ls, "\n") + "\n") }

// swap replaces the first old in a file, which must be there.
func (f verifyFiles) swap(t testing.TB, file, old, with string) {
	t.Helper()
	if !bytes.Contains(f[file], []byte(old)) {
		t.Fatalf("%s does not hold %q", file, old)
	}
	f[file] = bytes.Replace(f[file], []byte(old), []byte(with), 1)
}

// edit changes a JSON file as a document.
func (f verifyFiles) edit(t testing.TB, file string, fn func(m map[string]any)) {
	t.Helper()
	f[file] = []byte(verifyEdit(t, string(f[file]), fn))
}

func verifyEdit(t testing.TB, raw string, fn func(m map[string]any)) string {
	t.Helper()
	v, err := canon.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	fn(m)
	c, err := canon.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

// verifyReseal changes a record and gives it the hash of what it then says.
func verifyReseal(t testing.TB, line string, fn func(m map[string]any)) string {
	t.Helper()
	bare := verifyEdit(t, line, func(m map[string]any) { fn(m); delete(m, "hash") })
	return verifyEdit(t, bare, func(m map[string]any) { m["hash"] = canon.SHA256Hex([]byte(bare)) })
}

func verifyProof(m map[string]any, i int) map[string]any {
	l := m["proofs"].([]any)
	if i < 0 {
		i += len(l)
	}
	return l[i].(map[string]any)
}

type verifyDamage struct {
	name string
	do   func(t testing.TB, f verifyFiles)
}

// verifyLinesDamage is a change to the records as lines.
func verifyLinesDamage(name string, fn func(t testing.TB, ls []string) []string) verifyDamage {
	return verifyDamage{name, func(t testing.TB, f verifyFiles) { f.setLines(fn(t, f.lines())) }}
}

func verifyDocDamage(name, file string, fn func(m map[string]any)) verifyDamage {
	return verifyDamage{name, func(t testing.TB, f verifyFiles) { f.edit(t, file, fn) }}
}

func verifySwapDamage(name, file, old, with string) verifyDamage {
	return verifyDamage{name, func(t testing.TB, f verifyFiles) { f.swap(t, file, old, with) }}
}

func verifyBytesDamage(name, file string, fn func(b []byte) []byte) verifyDamage {
	return verifyDamage{name, func(_ testing.TB, f verifyFiles) { f[file] = fn(f[file]) }}
}

func verifyFind(t testing.TB, ls []string, has string) int {
	t.Helper()
	i := slices.IndexFunc(ls, func(l string) bool { return strings.Contains(l, has) })
	if i < 0 {
		t.Fatalf("no record has %s", has)
	}
	return i
}

func verifyHeader(m map[string]any) map[string]any { return m["header"].(map[string]any) }

func verifyMixedDamages() []verifyDamage {
	after := func(s string) func([]byte) []byte {
		return func(b []byte) []byte { return append(slices.Clone(b), s...) }
	}
	is := func(s string) func([]byte) []byte { return func([]byte) []byte { return []byte(s) } }
	blind := `"state":"healthy"`
	return []verifyDamage{
		// The lines of the records.
		verifyBytesDamage("records-no-final-newline", vRecords, func(b []byte) []byte { return bytes.TrimRight(b, "\n") }),
		verifyBytesDamage("records-more-final-newlines", vRecords, after("\n\n")),
		verifyBytesDamage("records-final-blank-with-space", vRecords, after(" \n")),
		verifyBytesDamage("records-crlf", vRecords, func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) }),
		verifyBytesDamage("records-first-lines-blank", vRecords, func(b []byte) []byte { return append([]byte("\n\n"), b...) }),
		verifyLinesDamage("records-blank-lines-inside", func(_ testing.TB, ls []string) []string { return slices.Insert(ls, 5, "", "") }),
		verifyBytesDamage("records-only-newlines", vRecords, is("\n\n\n")),
		verifyBytesDamage("records-empty", vRecords, is("")),
		{"records-missing", func(_ testing.TB, f verifyFiles) { delete(f, vRecords) }},
		{"records-is-a-directory", func(_ testing.TB, f verifyFiles) { delete(f, vRecords); f[vRecords+"/x"] = []byte("x") }},
		verifyLinesDamage("records-long-line-good", func(_ testing.TB, ls []string) []string {
			ls[7] = "{" + strings.Repeat(" ", 300_000) + ls[7][1:]
			return ls
		}),
		verifyLinesDamage("records-long-line-altered", func(_ testing.TB, ls []string) []string {
			ls[7] = `{"added":"` + strings.Repeat("y", 300_000) + `",` + ls[7][1:]
			return ls
		}),
		verifyLinesDamage("records-line-65536", func(_ testing.TB, ls []string) []string {
			ls[3] = "{" + strings.Repeat(" ", 65535-len(ls[3])) + ls[3][1:]
			ls[4] = "{" + strings.Repeat(" ", 65536-len(ls[4])) + ls[4][1:]
			return ls
		}),
		verifyBytesDamage("records-last-line-cut", vRecords, func(b []byte) []byte { return b[:len(b)-40] }),
		verifyLinesDamage("records-not-records", func(_ testing.TB, ls []string) []string {
			return append(ls, "not json", `[1,2]`, `{"seq":1}`, `{"seq":1,"hash":"`+goldHex('a')+`"} {}`, `{"seq":1.0,"hash":"`+goldHex('a')+`"}`, "null")
		}),
		// What a record says.
		verifyLinesDamage("record-duplicate-key-last-wins", func(_ testing.TB, ls []string) []string {
			ls[6] = `{"result":"changed",` + ls[6][1:]
			return ls
		}),
		verifyLinesDamage("record-duplicate-key-altered", func(_ testing.TB, ls []string) []string {
			ls[6] = ls[6][:len(ls[6])-1] + `,"result":"changed"}`
			return ls
		}),
		verifyLinesDamage("record-altered", func(t testing.TB, ls []string) []string {
			ls[9] = verifyEdit(t, ls[9], func(m map[string]any) { m["result"] = "changed" })
			return ls
		}),
		verifyLinesDamage("record-altered-and-hashed", func(t testing.TB, ls []string) []string {
			ls[9] = verifyReseal(t, ls[9], func(m map[string]any) { m["result"] = "changed" })
			return ls
		}),
		verifyLinesDamage("record-moved-out-of-the-window", func(t testing.TB, ls []string) []string {
			ls[9] = verifyReseal(t, ls[9], func(m map[string]any) { m["ts"] = "2026-12-09T00:00:00Z" })
			return ls
		}),
		verifyLinesDamage("record-coverage-changed", func(t testing.TB, ls []string) []string {
			ls[12] = verifyReseal(t, ls[12], func(m map[string]any) { m["coverage"] = "made-up-state" })
			return ls
		}),
		verifyLinesDamage("record-seq-negative", func(t testing.TB, ls []string) []string {
			ls[0] = verifyReseal(t, ls[0], func(m map[string]any) { m["seq"] = json.Number("-4") })
			return ls
		}),
		verifyLinesDamage("records-one-missing", func(_ testing.TB, ls []string) []string { return slices.Delete(ls, 11, 12) }),
		verifyLinesDamage("records-last-missing", func(_ testing.TB, ls []string) []string { return ls[:len(ls)-1] }),
		verifyLinesDamage("records-last-altered", func(t testing.TB, ls []string) []string {
			ls[len(ls)-1] = verifyEdit(t, ls[len(ls)-1], func(m map[string]any) { m["result"] = "changed" })
			return ls
		}),
		verifyLinesDamage("records-swapped", func(_ testing.TB, ls []string) []string { ls[3], ls[4] = ls[4], ls[3]; return ls }),
		verifyLinesDamage("records-reversed", func(_ testing.TB, ls []string) []string { slices.Reverse(ls); return ls }),
		verifyLinesDamage("records-one-repeated", func(_ testing.TB, ls []string) []string { return slices.Insert(ls, 5, ls[4]) }),
		verifyLinesDamage("records-observation-repeated-altered", func(t testing.TB, ls []string) []string {
			i := verifyFind(t, ls, `"tool":"observation"`)
			return append(ls, verifyReseal(t, ls[i], func(m map[string]any) { m["integrity"] = map[string]any{"sourceVerified": true} }))
		}),
		verifyLinesDamage("records-health-out-of-order", func(t testing.TB, ls []string) []string {
			i := verifyFind(t, ls, `"tool":"observation.health"`)
			l := verifyReseal(t, ls[i], func(m map[string]any) { m["health"].(map[string]any)["state"] = "blind" })
			return append(slices.Delete(ls, i, i+1), l)
		}),
		verifyLinesDamage("records-health-blind", func(t testing.TB, ls []string) []string {
			i := verifyFind(t, ls, blind)
			ls[i] = strings.Replace(ls[i], blind, `"state":"blind"`, 1)
			return ls
		}),
		verifyLinesDamage("records-attestation-recorded-again", func(t testing.TB, ls []string) []string {
			i := verifyFind(t, ls, `"tool":"deploy.attestation"`)
			return append(ls, verifyReseal(t, ls[i], func(m map[string]any) {
				m["seq"], m["attestation"].(map[string]any)["digest"] = json.Number("4000"), goldHex('7')
			}))
		}),
		// The document of the proofs.
		{"proofs-missing", func(_ testing.TB, f verifyFiles) { delete(f, vProofs) }},
		verifyBytesDamage("proofs-empty", vProofs, is("")),
		verifyBytesDamage("proofs-null", vProofs, is("null")),
		verifyBytesDamage("proofs-an-array", vProofs, is("[]")),
		verifyBytesDamage("proofs-an-empty-object", vProofs, is("{}")),
		verifyBytesDamage("proofs-space-around", vProofs, func(b []byte) []byte { return append(append([]byte(" \r\n\t"), b...), " \n\n"...) }),
		verifyBytesDamage("proofs-indented", vProofs, func(b []byte) []byte {
			var out bytes.Buffer
			_ = json.Indent(&out, b, "", "  ")
			return out.Bytes()
		}),
		verifyBytesDamage("proofs-data-after", vProofs, after(" x")),
		verifyBytesDamage("proofs-another-document-after", vProofs, after("\n{}")),
		verifyBytesDamage("proofs-bracket-after", vProofs, after("}")),
		verifyBytesDamage("proofs-cut-after-good-ones", vProofs, func(b []byte) []byte { return b[:bytes.LastIndex(b, []byte(`{"hash"`))] }),
		verifyBytesDamage("proofs-cut-in-the-last", vProofs, func(b []byte) []byte { return b[:bytes.LastIndex(b, []byte(`"leaf_hash"`))+20] }),
		verifyBytesDamage("proofs-cut-before-the-end", vProofs, func(b []byte) []byte { return b[:len(b)-1] }),
		verifySwapDamage("proofs-comma-too-many", vProofs, `],"root"`, `,],"root"`),
		verifySwapDamage("proofs-comma-at-the-end", vProofs, `"schema":"clearance.packet-proofs/v1"`, `"schema":"clearance.packet-proofs/v1",`),
		verifySwapDamage("proofs-comma-missing", vProofs, `},{"hash"`, `}{"hash"`),
		verifySwapDamage("proofs-unknown-key", vProofs, `{"origin"`, `{"added":{"a":[1,2]},"origin"`),
		verifySwapDamage("proofs-key-in-capitals", vProofs, `"proofs":[`, `"PROOFS":[`),
		verifySwapDamage("proofs-origin-twice-last-good", vProofs, `{"origin"`, `{"origin":"other-log","origin"`),
		verifySwapDamage("proofs-origin-twice-last-bad", vProofs, `"schema":"clearance.packet-proofs/v1"`, `"origin":"other-log"`),
		verifySwapDamage("proofs-twice-first-empty", vProofs, `"proofs":[`, `"proofs":[],"proofs":[`),
		verifySwapDamage("proofs-twice-last-empty", vProofs, `"schema":"clearance.packet-proofs/v1"`, `"proofs":[]`),
		verifySwapDamage("proofs-twice-last-partial", vProofs, `"schema":"clearance.packet-proofs/v1"`, `"proofs":[{},{"path":[]},{"seq":1}]`),
		verifySwapDamage("proofs-twice-last-null", vProofs, `"schema":"clearance.packet-proofs/v1"`, `"proofs":null`),
		verifySwapDamage("proofs-origin-null", vProofs, `"origin":"made-up-log"`, `"origin":null`),
		verifyDocDamage("proofs-is-null", vProofs, func(m map[string]any) { m["proofs"] = nil }),
		verifyDocDamage("proofs-is-an-object", vProofs, func(m map[string]any) { m["proofs"] = map[string]any{} }),
		verifyDocDamage("proofs-origin-is-a-number", vProofs, func(m map[string]any) { m["origin"] = 4 }),
		verifyDocDamage("proofs-describes-another-checkpoint", vProofs, func(m map[string]any) { m["tree_size"] = 3 }),
		// One proof.
		verifyDocDamage("proof-null", vProofs, func(m map[string]any) { m["proofs"].([]any)[2] = nil }),
		verifyDocDamage("proof-a-number", vProofs, func(m map[string]any) { m["proofs"].([]any)[2] = 7 }),
		verifyDocDamage("proof-seq-is-text-in-the-last", vProofs, func(m map[string]any) { verifyProof(m, -1)["seq"] = "4" }),
		verifyDocDamage("proof-seq-is-a-fraction", vProofs, func(m map[string]any) { verifyProof(m, 3)["seq"] = 3.5 }),
		verifyDocDamage("proof-path-holds-a-number", vProofs, func(m map[string]any) { verifyProof(m, 3)["path"].([]any)[1] = 9 }),
		verifyDocDamage("proof-path-holds-null", vProofs, func(m map[string]any) { verifyProof(m, 3)["path"].([]any)[1] = nil }),
		verifyDocDamage("proof-path-not-a-hash", vProofs, func(m map[string]any) { verifyProof(m, 3)["path"].([]any)[1] = "zz" }),
		verifyDocDamage("proof-path-wrong", vProofs, func(m map[string]any) { verifyProof(m, 3)["path"].([]any)[1] = goldHex('1') }),
		verifyDocDamage("proof-hash-wrong", vProofs, func(m map[string]any) { verifyProof(m, 3)["hash"] = goldHex('1') }),
		verifyDocDamage("proof-hash-in-capitals", vProofs, func(m map[string]any) {
			verifyProof(m, 3)["hash"] = strings.ToUpper(verifyProof(m, 3)["hash"].(string))
		}),
		verifyDocDamage("proof-of-another-tree", vProofs, func(m map[string]any) { verifyProof(m, 3)["tree_size"] = 2 }),
		verifyDocDamage("proof-of-a-record-not-carried", vProofs, func(m map[string]any) { verifyProof(m, 3)["seq"] = 999 }),
		verifyDocDamage("proof-past-the-checkpoint", vProofs, func(m map[string]any) { verifyProof(m, 3)["seq"] = 22 }),
		verifyDocDamage("proof-twice", vProofs, func(m map[string]any) { m["proofs"] = append(m["proofs"].([]any), verifyProof(m, 3)) }),
		verifyDocDamage("proof-missing", vProofs, func(m map[string]any) { m["proofs"] = slices.Delete(m["proofs"].([]any), 3, 4) }),
		verifyDocDamage("proof-with-an-added-key", vProofs, func(m map[string]any) { verifyProof(m, 3)["added"] = []any{1, map[string]any{}} }),
		verifySwapDamage("proof-key-twice", vProofs, `"proofs":[{`, `"proofs":[{"seq":77,"path":["x","y"],`),
		verifySwapDamage("proof-key-in-capitals", vProofs, `"leaf_hash"`, `"SEQ":30,"leaf_hash"`),
		verifySwapDamage("proofs-not-utf8", vProofs, `"origin":"made-up-log"`, "\"origin\":\"made-up-log\xff\""),
		// packet.json.
		verifyBytesDamage("packet-data-after", "packet.json", after(" x")),
		verifyBytesDamage("packet-cut", "packet.json", func(b []byte) []byte { return b[:len(b)/2] }),
		verifyBytesDamage("packet-empty", "packet.json", is("")),
		{"packet-missing", func(_ testing.TB, f verifyFiles) { delete(f, "packet.json") }},
		verifySwapDamage("packet-schema-twice", "packet.json", `{`, `{"schema":"other",`),
		verifyDocDamage("packet-another-schema", "packet.json", func(m map[string]any) { m["schema"] = "clearance.packet/v9" }),
		verifyDocDamage("packet-from-with-an-offset", "packet.json", func(m map[string]any) { verifyHeader(m)["from"] = "2026-10-10T02:00:00+02:00" }),
		verifyDocDamage("packet-to-with-an-offset", "packet.json", func(m map[string]any) { verifyHeader(m)["to"] = "2026-11-08T22:00:00-02:00" }),
		verifyDocDamage("packet-from-with-a-fraction", "packet.json", func(m map[string]any) { verifyHeader(m)["from"] = "2026-10-10T00:00:00.000Z" }),
		verifyDocDamage("packet-from-not-a-time", "packet.json", func(m map[string]any) { verifyHeader(m)["from"] = "soon" }),
		verifyDocDamage("packet-to-earlier", "packet.json", func(m map[string]any) { verifyHeader(m)["to"] = "2026-10-20T00:00:00Z" }),
		verifyDocDamage("packet-made-inside-the-window", "packet.json", func(m map[string]any) { verifyHeader(m)["generated_at"] = "2026-10-31T00:00:00Z" }),
		verifyDocDamage("packet-another-head", "packet.json", func(m map[string]any) { verifyHeader(m)["chain"].(map[string]any)["head"] = goldHex('1') }),
		verifyDocDamage("packet-scopes-named", "packet.json", func(m map[string]any) { verifyHeader(m)["scopes_named"] = true }),
		verifyDocDamage("packet-scope-twice-and-one-made-up", "packet.json", func(m map[string]any) {
			cs := m["coverage_statement"].(map[string]any)
			l := cs["observation_health"].([]any)
			made := map[string]any{"scope": "made-up", "collector": true, "statement": map[string]any{"state": "healthy", "clean": true}}
			cs["observation_health"] = append(l, l[0], made)
		}),
		verifyDocDamage("packet-says-clean", "packet.json", func(m map[string]any) {
			for _, s := range m["coverage_statement"].(map[string]any)["observation_health"].([]any) {
				s.(map[string]any)["statement"].(map[string]any)["clean"] = true
			}
		}),
		verifyDocDamage("packet-another-total", "packet.json", func(m map[string]any) { m["coverage_statement"].(map[string]any)["total_records"] = 4 }),
	}
}

func verifyReceiptDamages() []verifyDamage {
	section := func(m map[string]any) map[string]any { return m["acceptances"].(map[string]any) }
	return []verifyDamage{
		{"receipts-as-made", func(testing.TB, verifyFiles) {}},
		verifyDocDamage("receipts-revocation-left-out", "packet.json", func(m map[string]any) { section(m)["key_revocations"] = []any{} }),
		verifyDocDamage("receipts-another-kind-of-record", "packet.json", func(m map[string]any) {
			section(m)["key_revocations"].([]any)[0].(map[string]any)["seq"] = 3
		}),
		verifyLinesDamage("receipts-revocation-altered", func(t testing.TB, ls []string) []string {
			i := verifyFind(t, ls, `"tool":"assurance.key.revoke"`)
			ls[i] = verifyReseal(t, ls[i], func(m map[string]any) { m["provider"].(map[string]any)["name"] = "someone" })
			return ls
		}),
	}
}

// Damaged packets: the odd forms of a file a reader can meet, and the tampering each check is for.
func TestVerifyGoldenDamaged(t *testing.T) {
	for _, base := range []struct {
		ch      *goldChain
		c       goldCase
		damages []verifyDamage
	}{
		{goldMixed(), goldCase{name: "cp-mid-keys", cp: "cp", keys: true}, verifyMixedDamages()},
		{goldReceipts(), goldCase{name: "packet"}, verifyReceiptDamages()},
	} {
		dir := verifyGoldPacket(t, base.ch, base.c, false)
		for _, d := range base.damages {
			t.Run(d.name, func(t *testing.T) {
				f := readVerifyFiles(t, dir)
				d.do(t, f)
				verifyGoldCompare(t, "damaged/"+d.name, verifyReport(f.write(t), verifyGoldKeys(t)))
			})
		}
	}
}
