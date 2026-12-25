package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
)

// writePacketFile is a verifier's view of a directory that holds one file.
func writePacketFile(t *testing.T, name, body string) *ctx {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &ctx{dir: dir, rep: &Report{}}
}

// The lines are the ones splitting the whole file gives, whatever their lengths and wherever the newlines are.
func TestEachLineGivesTheLinesOfTheWholeFile(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	bodies := []string{"", "\n", "\n\n\n", "a", "a\n", "a\n\n\n", "\na", "\n\na\n\nb\n\n", "a\r\n\r\nb", " \n", "a\n \n", "a\nb"}
	for _, n := range []int{65534, 65535, 65536, 65537, 131071, 131072, 200_000} {
		bodies = append(bodies, long(n), long(n)+"\n", "a\n"+long(n)+"\nb\n\n"+long(n), long(n)+"\n\n\n"+long(3)+"\n"+long(n)+"\n\n")
	}
	for i, body := range bodies {
		var want []string
		if len(body) > 0 {
			for _, l := range bytes.Split(bytes.TrimRight([]byte(body), "\n"), []byte("\n")) {
				want = append(want, string(l))
			}
		}
		c := writePacketFile(t, fileRecords, body)
		for _, from := range []string{"disk", "memory"} {
			if from == "memory" {
				c.mem = map[string][]byte{fileRecords: []byte(body)}
			}
			var got []string
			if err := c.eachLine(fileRecords, func(n int, l []byte) {
				if got = append(got, string(l)); n != len(got) {
					t.Errorf("body %d from %s: line %d is numbered %d", i, from, len(got), n)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, want) {
				t.Errorf("body %d from %s (%.20q, %d bytes): %d lines, want %d", i, from, body, len(body), len(got), len(want))
			}
		}
	}
}

// A file over the limit is refused by every reader, whatever it starts with, and one of just that size is not.
func TestAFileOverTheLimitIsRefused(t *testing.T) {
	was := maxFile
	t.Cleanup(func() { maxFile = was })
	doc := `{"origin":"o","proofs":[{"seq":1}],"root":"r","schema":"s","tree_size":2}`
	for _, tc := range []struct{ name, body string }{
		{"good", doc},
		{"good, then space", doc + strings.Repeat(" ", 100)},
		{"data after", doc + " x" + strings.Repeat(" ", 100)},
		{"not JSON", "x" + strings.Repeat("\n", 100)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			size := int64(len(tc.body))
			readers := map[string]func() error{
				"read":   func() error { _, err := writePacketFile(t, fileRecords, tc.body).read(fileRecords); return err },
				"digest": func() error { _, err := writePacketFile(t, fileRecords, tc.body).digest(fileRecords); return err },
				"lines": func() error {
					return writePacketFile(t, fileRecords, tc.body).eachLine(fileRecords, func(int, []byte) {})
				},
				"proofs": func() error {
					_, err, _ := writePacketFile(t, fileProofs, tc.body).proofs(func() {}, func(*proofEntry) {})
					return err
				},
				"packet.json": func() error { _, err, _ := writePacketFile(t, filePacket, tc.body).decodePacket(); return err },
			}
			for what, read := range readers {
				maxFile = size
				if err := read(); err != nil {
					t.Errorf("%s: a file of the limit's size: %v", what, err)
				}
				maxFile = size - 1
				if err := read(); err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf(" is larger than %d bytes", size-1)) {
					t.Errorf("%s: a file over the limit: %v", what, err)
				}
			}
		})
	}
}

// A document of the usual form is read once and never whole; any other is read again from its start.
func TestProofsAreReadOnceWhenTheDocumentIsPlain(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		starts     int
		seqs       []int64
		bad        bool
	}{
		{"plain", `{"origin":"o","proofs":[{"seq":1},{"seq":2}],"root":"r","schema":"s","tree_size":2}` + "\n", 1, []int64{1, 2}, false},
		{"other order", `{"tree_size":2,"proofs":[{"seq":1}],"origin":"o"}`, 1, []int64{1}, false},
		{"added key", `{"added":1,"proofs":[{"seq":1},{"seq":2}]}`, 2, []int64{1, 2}, false},
		{"twice", `{"proofs":[{"seq":1},{"seq":2}],"proofs":[{"seq":3}]}`, 2, []int64{3}, false},
		{"cut", `{"proofs":[{"seq":1},{"seq":2}`, 1, nil, true},
		{"data after", `{"proofs":[{"seq":1},{"seq":2}]}{`, 1, nil, true},
	} {
		starts := 0
		var seqs []int64
		_, err, decErr := writePacketFile(t, fileProofs, tc.body).proofs(func() { starts++; seqs = nil }, func(e *proofEntry) { seqs = append(seqs, e.Seq) })
		if err != nil || (decErr != nil) != tc.bad || starts != tc.starts || (!tc.bad && !slices.Equal(seqs, tc.seqs)) {
			t.Errorf("%s: %d starts, %v, %v, %v", tc.name, starts, seqs, err, decErr)
		}
	}
}

// When the records are read a second time, they must be the ones whose hashes were checked.
func TestRecordsReadAgainMustBeTheOnesChecked(t *testing.T) {
	line := func(seq int, scope string) string {
		body := fmt.Sprintf(`{"scope":%q,"seq":%d,"tool":"observation"}`, scope, seq)
		return fmt.Sprintf(`{"hash":%q,%s`, canon.SHA256Hex([]byte(body)), body[1:]) + "\n"
	}
	was := line(0, "a") + line(1, "b")
	for name, now := range map[string]string{"the same": was, "one altered": line(0, "a") + line(1, "c"),
		"one fewer": line(0, "a"), "one more": was + line(2, "a")} {
		t.Run(name, func(t *testing.T) {
			c := writePacketFile(t, fileRecords, was)
			c.recordsCheck()
			if len(c.recs) != 2 {
				t.Fatalf("%+v", c.rep.Checks)
			}
			c.pk = &packetDoc{}
			if err := json.Unmarshal([]byte(`{"coverage_statement":{"observation_health":[{"scope":"a"}]}}`), c.pk); err != nil || len(c.pk.statedScopes()) != 1 {
				t.Fatal(err, c.pk.statedScopes())
			}
			if err := os.WriteFile(filepath.Join(c.dir, filepath.FromSlash(fileRecords)), []byte(now), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := c.scopeInputs(); (err == nil) != (name == "the same") {
				t.Fatalf("error %v", err)
			}
		})
	}
}
