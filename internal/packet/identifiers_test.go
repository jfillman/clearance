package packet_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/verify"
)

// A decision from before the identifier caps goes into a packet whole, and the packet verifies.
func TestAPacketHoldsAnOldDecisionOverTheCaps(t *testing.T) {
	st := memory.New()
	t.Cleanup(st.Close)
	l := &labber{t: t, st: st}
	l.add(coreW, store.Event{"ts": "2026-10-10T08:00:00Z", "tool": "old.tool", "boundary": "runtime", "principal": "old-principal", "agent": nil,
		"session": nil, "task_id": nil, "decision": "deny", "tier": nil, "rule": nil, "target": nil, "args_sha256": hexOf('1'), "result": "refused",
		"policy": map[string]any{"ref": "core", "version": "1"}})
	rec := allRecords(t, st)[0]
	delete(rec, "hash")
	body, err := canon.Canonical(rec)
	if err != nil {
		t.Fatal(err)
	}
	tool, principal := strings.Repeat("t", 1<<20), strings.Repeat("p", 1<<20)
	body = bytes.ReplaceAll(bytes.ReplaceAll(body, []byte("old.tool"), []byte(tool)), []byte("old-principal"), []byte(principal))
	v, err := canon.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	old := v.(map[string]any)
	old["hash"] = canon.SHA256Hex(body)
	loaded, err := memory.Load([]store.Record{old})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(loaded.Close)
	res, err := packet.Build(bg, loaded, params(t))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(bg, dir, res, nil, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "evidence", "records.jsonl"))
	if err != nil || !bytes.Contains(raw, []byte(tool)) || !bytes.Contains(raw, []byte(principal)) {
		t.Fatalf("the packet does not hold the record whole (%v, %d bytes)", err, len(raw))
	}
	if rep := verify.Verify(dir, verify.Options{}); rep.Failed() {
		t.Fatalf("the packet does not verify: %.2000s", fmt.Sprintf("%+v", rep.Checks))
	}
}
