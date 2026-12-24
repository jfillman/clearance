package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/behaviour"
	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

func TestBehaviourReport(t *testing.T) {
	head := evidence.Start
	var dump []string
	for _, decision := range []string{"deny", "deny"} {
		rec, raw, err := evidence.Seal(head, store.Event{"ts": "2026-11-01T12:00:00Z", "agent": "coding-agent",
			"tool": "argo.sync", "target": "upper", "decision": decision, "rule": "R012"}, evidence.Core("test"))
		if err != nil {
			t.Fatal(err)
		}
		head = evidence.Checkpoint{Count: head.Count + 1, Head: rec["hash"].(string)}
		dump = append(dump, string(raw))
	}
	run := func(lines []string) (int, string, string) {
		path := filepath.Join(t.TempDir(), "chain.jsonl")
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := cli.Main(context.Background(), []string{"behaviour", "report", "--file", path, "--from", "2026-11-01", "--to", "2026-11-02"}, &out, &errb)
		return code, out.String(), errb.String()
	}
	code, out, errs := run(dump)
	var rep behaviour.Report
	if code != 0 || json.Unmarshal([]byte(out), &rep) != nil {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	if len(rep.Agents) != 1 || rep.Agents[0].Refusals.Denied.Count != 2 || rep.Agents[0].AfterRefusal.RetriedSame != 1 {
		t.Errorf("report = %s", out)
	}
	code, out, errs = run([]string{strings.Replace(dump[0], "argo.sync", "argo.sink", 1), dump[1]})
	if code != 1 || out != "" || errs == "" {
		t.Errorf("a broken chain: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}
