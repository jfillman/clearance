package packet_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/verify"
)

// chainOf is a chain of sealed records, for what a sender may write and this install's own store may not.
type chainOf struct {
	store.Reader
	recs []store.Record
}

func (c chainOf) Records(context.Context, int64, int) ([]store.Record, error) { return c.recs, nil }

func sealed(t *testing.T, evs ...map[string]any) chainOf {
	t.Helper()
	var c chainOf
	head := evidence.Start
	for i, ev := range evs {
		rec, _, err := evidence.Seal(head, ev, evidence.Core("test"))
		if err != nil {
			t.Fatal(err)
		}
		c.recs = append(c.recs, rec)
		head = evidence.Checkpoint{Count: int64(i) + 1, Head: rec["hash"].(string)}
	}
	return c
}

// header.chain.stream.last_record_ts is the last record's time as the sender wrote it: absent only when no record is held,
// and empty when there is no text to give or too much of it. The sentence keeps the whole text.
func TestStreamPacketGivesTheTimeOfTheLastRecord(t *testing.T) {
	str := func(s string) *string { return &s }
	long := strings.Repeat("é", 65)
	for name, c := range map[string]struct {
		ts   any
		want *string
		held string // what the sentence says
	}{
		"a time":                {"2026-11-02T10:00:00Z", str("2026-11-02T10:00:00Z"), "2026-11-02T10:00:00Z"},
		"no time":               {"yesterday\nstream_diverged", str("yesterday\nstream_diverged"), "yesterday\nstream_diverged"},
		"64 characters":         {long[2:], str(long[2:]), long[2:]},
		"65 characters":         {long, str(""), long},
		"an empty text":         {"", str(""), ""},
		"a number":              {json.Number("5"), str(""), ""},
		"missing":               {nil, str(""), ""},
		"a stream of no record": {},
	} {
		t.Run(name, func(t *testing.T) {
			st := memory.New()
			t.Cleanup(st.Close)
			if c.want == nil {
				register(t, st, store.SyncStream{ID: "site-a", Origin: senderOrigin, VKeys: []string{otherKey(t, senderOrigin)}})
			} else {
				last := map[string]any{"tool": "session.open", "boundary": "runtime"}
				if c.ts != nil {
					last["ts"] = c.ts
				}
				snd := newSender(t, sealed(t, map[string]any{"ts": "2026-11-01T10:00:00Z", "tool": "session.open", "boundary": "runtime"}, last))
				st = snd.receiver(2, 2)
			}
			res := buildStream(t, st, params(t))
			got := res.Packet.Header.Chain.Stream.LastRecordTS
			if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
				t.Fatalf("%s, want %s", jsonOf(t, got), jsonOf(t, c.want))
			}
			if c.want != nil && !strings.Contains(res.Packet.Coverage.Text, "dated "+c.held+"; ") {
				t.Errorf("the sentence: %s", res.Packet.Coverage.Text)
			}
			dir := written(t, res)
			raw, err := os.ReadFile(filepath.Join(dir, "packet.json"))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Header struct {
					Chain struct {
						Stream map[string]any `json:"stream"`
					} `json:"chain"`
				} `json:"header"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if v, has := doc.Header.Chain.Stream["last_record_ts"]; has != (c.want != nil) || has && v != *c.want {
				t.Fatalf("packet.json: %v, present %v", v, has)
			}
			if c.want == nil {
				return // clearance verify refuses a packet of no records
			}
			with := verify.Verify(dir, verify.Options{})
			withoutField(t, dir)
			without := verify.Verify(dir, verify.Options{})
			for _, r := range []*verify.Report{with, without} {
				if r.ExitCode() != 2 || strings.Contains(render(r), "[FAIL]") { // 2: no witnessed ledger
					t.Errorf("verify: %d\n%s", r.ExitCode(), render(r))
				}
			}
		})
	}
}

// withoutField makes the packet in dir one of a release that does not write last_record_ts.
func withoutField(t *testing.T, dir string) {
	t.Helper()
	path, man := filepath.Join(dir, "packet.json"), filepath.Join(dir, "MANIFEST.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := os.ReadFile(man)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	bare := regexp.MustCompile(`"last_record_ts":"(\\.|[^"\\])*",`).ReplaceAll(raw, nil)
	if len(bare) == len(raw) || strings.Contains(string(bare), "last_record_ts") {
		t.Fatal("the field was not taken out")
	}
	if err := os.WriteFile(path, bare, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(man, []byte(strings.Replace(string(m), sum(raw), sum(bare), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// otherKey is the public key of a new log.
func otherKey(t *testing.T, name string) string {
	t.Helper()
	_, vkey, _, err := ledger.GenerateKey(name)
	if err != nil {
		t.Fatal(err)
	}
	return vkey
}
