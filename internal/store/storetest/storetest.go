// Package storetest is the conformance suite every store.Store implementation passes (store/memory always,
// store/pg when CLEARANCE_TEST_DSN is set), so the in-memory test core behaves as the durable one does.
package storetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Writer seals the conformance suite's records: a fixture provider, the default verified set (the evidence tests' goWriter, so go-extended.jsonl is the same chain).
var Writer = evidence.Writer{Provider: evidence.Provider{Name: "clearance", Version: "0.0.0-test"}}

// Opener returns a fresh, empty store holding seed (an already valid chain) as its first records.
type Opener func(t *testing.T, seed []store.Record) store.Store

// Run runs the suite.
func Run(t *testing.T, open Opener) {
	for _, c := range []struct {
		name string
		fn   func(*testing.T, Opener)
	}{
		{"EmptyHead", testEmptyHead},
		{"AppendAndRead", testAppendAndRead},
		{"TxIsolation", testTxIsolation},
		{"Rollback", testRollback},
		{"Panic", testPanic},
		{"TxAfterDone", testTxAfterDone},
		{"Rejects", testRejects},
		{"Receipts", testReceipts},
		{"Assurance", testAssurance},
		{"EventRecord", testEventRecord},
		{"LatestHealth", testLatestHealth},
		{"LatestConfig", testLatestConfig},
		{"LatestModel", testLatestModel},
		{"LatestModelWindow", testLatestModelWindow},
		{"LatestModelRan", testLatestModelRan},
		{"HasOutcome", testHasOutcome},
		{"HasCoreStatement", testHasCoreStatement},
		{"LedgerCheckpoints", testLedgerCheckpoints},
		{"Changes", testChanges},
		{"ChangesApplied", testChangesApplied},
		{"LastApplied", testLastApplied},
		{"CommitChanges", testCommitChanges},
		{"GrantUses", testGrantUses},
		{"HoldingLinkedTo", testHoldingLinkedTo},
		{"DeploymentRequests", testDeploymentRequests},
		{"Definitions", testDefinitions},
		{"Targets", testTargets},
		{"Protection", testProtection},
		{"Tokens", testTokens},
		{"SigningKeys", testSigningKeys},
		{"LedgerKeys", testLedgerKeys},
		{"LedgerKeyRotation", testLedgerKeyRotation},
		{"LedgerKeyLimit", testLedgerKeyLimit},
		{"LedgerKeySupersede", testLedgerKeySupersede},
		{"Feeds", testFeeds},
		{"Attestations", testAttestations},
		{"Packets", testPackets},
		{"Breakglass", testBreakglass},
		{"TreePeople", testTreePeople},
		{"Written", testWritten},
		{"Measured", testMeasured},
		{"Concurrent", testConcurrent},
		{"CancelledContext", testCancelled},
		{"CancelDuringWrite", testCancelDuringWrite},
		{"PythonChainExtended", testPythonChainExtended},
	} {
		t.Run(c.name, func(t *testing.T) { c.fn(t, open) })
	}
}

var bg = context.Background()

// testWritten: a record is counted under its kind and the provider that wrote it once its transaction commits, and a
// transaction that fails counts nothing.
func testWritten(t *testing.T, open Opener) {
	s := open(t, nil)
	defer s.Close()
	prov := evidence.Writer{Provider: evidence.Provider{Name: "observe-k8s", Version: "1"}}
	add := func(fail error, w evidence.Writer, evs ...store.Event) {
		t.Helper()
		err := s.Atomic(bg, func(tx store.Tx) error {
			for _, ev := range evs {
				if _, err := tx.Append(bg, ev, w); err != nil {
					return err
				}
			}
			return fail
		})
		if !errors.Is(err, fail) {
			t.Fatal(err)
		}
	}
	exc := store.Event{"tool": "deploy.exception", "boundary": "deployment", "source": map[string]any{"name": "from-the-body"}}
	add(nil, prov, exc, exc)
	add(nil, Writer, store.Event{"tool": "session.open"}, store.Event{"tool": "a-tool-name-a-caller-chose"})
	add(nil, Writer, store.Event{"tool": "deploy.exception"}) // a decision on a call naming a tool so: not an exception
	add(errors.New("rolled back"), prov, exc)
	var b strings.Builder
	if err := s.(store.WrittenCounter).Written().WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if strings.HasPrefix(l, "clearance_records_written_total{") {
			got = append(got, l)
		}
	}
	want := []string{`clearance_records_written_total{kind="deploy.exception",source="observe-k8s"} 2`,
		`clearance_records_written_total{kind="session.open",source="core"} 1`,
		`clearance_records_written_total{kind="tool.call",source="core"} 2`}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// testMeasured (CF-49): the size measured is the size of the sealed record, in the group of who began the transaction, and
// of each change row; a transaction that fails measures nothing.
func testMeasured(t *testing.T, open Opener) {
	s := open(t, nil)
	defer s.Close()
	caller := authn.WithPrincipal(store.FromRequest(bg), authn.Principal{ID: "ops/a"})
	change := store.Change{ID: "ch-0000000000000001", App: "a", Env: "e", State: "holding", Repo: "o/r", PR: 1, Head: "h", ExpiresAt: time.Now().Add(time.Hour),
		Record: json.RawMessage(`{"description":"` + strings.Repeat("x", 3000) + `"}`)}
	size := map[string]int{}
	write := func(ctx context.Context, group string, fail error) {
		t.Helper()
		if err := s.Atomic(ctx, func(tx store.Tx) error {
			rec, err := tx.Append(bg, store.Event{"tool": "session.open", "note": strings.Repeat("y", 2000)}, Writer) // the transaction's context counts, not this one
			if err != nil {
				return err
			}
			if err := tx.PutChange(bg, change); err != nil {
				return err
			}
			if fail == nil {
				b, err := canon.Canonical(rec)
				if err != nil {
					return err
				}
				size[group] += len(b)
			}
			return fail
		}); !errors.Is(err, fail) {
			t.Fatal(err)
		}
	}
	write(bg, store.SenderCore, nil)
	write(store.FromRequest(bg), store.SenderNoSignIn, nil)
	write(caller, store.SenderCaller, nil)
	write(caller, store.SenderCaller, nil)
	write(caller, store.SenderCaller, errors.New("rolled back"))
	var b strings.Builder
	if err := s.(store.WrittenCounter).Written().WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	want := []string{fmt.Sprintf("clearance_change_size_bytes_sum %d", 4*len(change.Record)), "clearance_change_size_bytes_count 4"}
	for g, n := range map[string]int{store.SenderCore: 1, store.SenderNoSignIn: 1, store.SenderCaller: 2} {
		want = append(want, fmt.Sprintf("clearance_record_size_bytes_count{sender=%q} %d", g, n), fmt.Sprintf("clearance_record_size_bytes_sum{sender=%q} %d", g, size[g]))
	}
	for _, l := range want {
		if !strings.Contains(b.String(), l+"\n") {
			t.Errorf("no %q in\n%s", l, b.String())
		}
	}
}

func appendOne(t *testing.T, s store.Store, ev store.Event) store.Record {
	t.Helper()
	var rec store.Record
	if err := s.Atomic(bg, func(tx store.Tx) error {
		var err error
		rec, err = tx.Append(bg, ev, Writer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return rec
}

func head(t *testing.T, r store.Reader) (int64, string) {
	t.Helper()
	seq, h, err := r.Head(bg)
	if err != nil {
		t.Fatal(err)
	}
	return seq, h
}

func all(t *testing.T, r store.Reader) []store.Record {
	t.Helper()
	recs, err := r.Records(bg, 0, 100000)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func verifies(t *testing.T, r store.Reader, n int) {
	t.Helper()
	recs := all(t, r)
	if ok, bad := evidence.Verify(recs); !ok {
		t.Fatalf("chain broken at %d", bad)
	}
	if len(recs) != n {
		t.Fatalf("%d records, want %d", len(recs), n)
	}
}

func testEmptyHead(t *testing.T, open Opener) {
	s := open(t, nil)
	if seq, h := head(t, s); seq != -1 || h != store.Genesis {
		t.Fatalf("empty head = %d %s", seq, h)
	}
	if recs := all(t, s); len(recs) != 0 {
		t.Fatalf("records on an empty store: %v", recs)
	}
}

func testAppendAndRead(t *testing.T, open Opener) {
	s := open(t, nil)
	ev := store.Event{"ts": "2026-11-02T00:00:00Z", "tool": "model.call", "spend": map[string]any{"usd": 0.25},
		"ratio": 1e-05, "n": 3, "note": "café   \U0001f600 <&>\x7f", "list": []string{"b", "a"}, "f": 2.0}
	r0 := appendOne(t, s, ev)
	if r0["seq"] != json.Number("0") || r0["prev_hash"] != store.Genesis || r0["schema"] != evidence.Schema {
		t.Fatalf("record 0 envelope: %v", r0)
	}
	r1 := appendOne(t, s, store.Event{"tool": "x"})
	if r1["prev_hash"] != r0["hash"] || r1["seq"] != json.Number("1") {
		t.Fatalf("record 1 does not link: %v", r1)
	}
	if seq, h := head(t, s); seq != 1 || h != r1["hash"] {
		t.Fatalf("head %d %s", seq, h)
	}
	recs := all(t, s)
	verifies(t, s, 2)
	a, _ := canon.Canonical(recs[0])
	b, _ := canon.Canonical(r0)
	if !bytes.Equal(a, b) {
		t.Fatalf("stored record differs from the appended one:\n%s\n%s", a, b)
	}
	page, err := s.Records(bg, 1, 5)
	if err != nil || len(page) != 1 || page[0]["hash"] != r1["hash"] {
		t.Fatalf("Records(1, 5) = %v, %v", page, err)
	}
	if page, err := s.Records(bg, 0, 1); err != nil || len(page) != 1 {
		t.Fatalf("Records(0, 1) = %d, %v", len(page), err)
	}
	if _, err := s.Records(bg, 0, 0); err == nil {
		t.Fatal("Records with limit 0: want an error")
	}
}

func testTxIsolation(t *testing.T, open Opener) {
	s := open(t, nil)
	appendOne(t, s, store.Event{"tool": "a"})
	err := s.Atomic(bg, func(tx store.Tx) error {
		r, err := tx.Append(bg, store.Event{"tool": "b"}, Writer)
		if err != nil {
			return err
		}
		if seq, h := head(t, tx); seq != 1 || h != r["hash"] {
			return fmt.Errorf("tx head %d %s", seq, h)
		}
		if n := len(all(t, tx)); n != 2 {
			return fmt.Errorf("tx sees %d records, want 2", n)
		}
		if seq, _ := head(t, s); seq != 0 {
			return fmt.Errorf("outside the tx the head moved to %d before commit", seq)
		}
		if n := len(all(t, s)); n != 1 {
			return fmt.Errorf("outside the tx %d records are visible before commit", n)
		}
		if err := tx.PutChange(bg, change("c1", "app", "holding", "r", 1, "h1", "2026-01-01")); err != nil {
			return err
		}
		if _, err := tx.Change(bg, "c1"); err != nil {
			return fmt.Errorf("tx does not see its change: %v", err)
		}
		if _, err := s.Change(bg, "c1"); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("uncommitted change visible outside: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verifies(t, s, 2)
	if _, err := s.Change(bg, "c1"); err != nil {
		t.Fatal(err)
	}
}

func change(id, app, state, repo string, pr int, head, created string, extra ...string) store.Change {
	rec := fmt.Sprintf(`{"id":%q,"created_at":%q%s}`, id, created, joinExtra(extra))
	return store.Change{ID: id, App: app, Env: "prod", State: state, Repo: repo, PR: pr, Head: head,
		ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Record: json.RawMessage(rec)}
}

func joinExtra(extra []string) string {
	var b bytes.Buffer
	for _, e := range extra {
		b.WriteByte(',')
		b.WriteString(e)
	}
	return b.String()
}

var errBoom = errors.New("boom")

func testRollback(t *testing.T, open Opener) {
	s := open(t, nil)
	r0 := appendOne(t, s, store.Event{"tool": "a"})
	setDefs(t, s, store.Definition{Name: "d", State: "active", Record: json.RawMessage(`{"v":1}`)})
	err := s.Atomic(bg, func(tx store.Tx) error {
		for i := 0; i < 2; i++ {
			if _, err := tx.Append(bg, store.Event{"tool": "doomed", "i": i}, Writer); err != nil {
				return err
			}
		}
		if err := tx.PutChange(bg, change("c", "app", "holding", "r", 1, "h", "x")); err != nil {
			return err
		}
		if err := tx.ReplaceDefinitions(bg, nil); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("Atomic = %v, want fn's error", err)
	}
	if seq, h := head(t, s); seq != 0 || h != r0["hash"] {
		t.Fatalf("head not restored: %d %s", seq, h)
	}
	verifies(t, s, 1)
	if _, err := s.Change(bg, "c"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rolled-back change visible: %v", err)
	}
	if defs, _ := s.Definitions(bg); len(defs) != 1 {
		t.Fatalf("rolled-back definitions replace visible: %v", defs)
	}
	r1 := appendOne(t, s, store.Event{"tool": "after"})
	if r1["seq"] != json.Number("1") || r1["prev_hash"] != r0["hash"] {
		t.Fatalf("append after rollback: %v", r1)
	}
	verifies(t, s, 2)
}

func testPanic(t *testing.T, open Opener) {
	s := open(t, nil)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic swallowed")
			}
		}()
		_ = s.Atomic(bg, func(tx store.Tx) error {
			if _, err := tx.Append(bg, store.Event{"tool": "a"}, Writer); err != nil {
				return err
			}
			panic("in fn")
		})
	}()
	if seq, _ := head(t, s); seq != -1 {
		t.Fatalf("panicked tx committed: head %d", seq)
	}
	appendOne(t, s, store.Event{"tool": "b"})
	verifies(t, s, 1)
}

func testTxAfterDone(t *testing.T, open Opener) {
	s := open(t, nil)
	var kept store.Tx
	if err := s.Atomic(bg, func(tx store.Tx) error { kept = tx; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := kept.Append(bg, store.Event{"tool": "late"}, Writer); err == nil {
		t.Fatal("Append on a finished tx: want an error")
	}
	if _, _, err := kept.Head(bg); err == nil {
		t.Fatal("Head on a finished tx: want an error")
	}
	verifies(t, s, 0)
}

func testRejects(t *testing.T, open Opener) {
	s := open(t, nil)
	err := s.Atomic(bg, func(tx store.Tx) error {
		if _, err := tx.Append(bg, store.Event{"seq": 5}, Writer); !errors.Is(err, evidence.ErrEnvelopeField) {
			return fmt.Errorf("envelope field: %v", err)
		}
		for _, ev := range []store.Event{{"x": 1e16}, {"x": math.Copysign(0, -1)}, {"x": math.NaN()}, {"x": "\x00"}} {
			if _, err := tx.Append(bg, ev, Writer); !errors.Is(err, evidence.ErrNotStorable) {
				return fmt.Errorf("%v: %v", ev, err)
			}
		}
		// A refused event leaves the transaction usable.
		_, err := tx.Append(bg, store.Event{"tool": "ok", "coverage": "observed-not-attributed", "boundary": "deployment"}, Writer)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	verifies(t, s, 1)
}

func testReceipts(t *testing.T, open Opener) {
	s := open(t, nil)
	tools := []string{"repo.pr.open", "repo.pr.update"}
	var want []string
	for _, ev := range []store.Event{
		{"tool": "repo.pr.open", "effect": map[string]any{"repo": "o/r", "pr": 7}},     // yes
		{"tool": "repo.pr.open", "effect": map[string]any{"repo": "o/r", "pr": 8}},     // other pr
		{"tool": "repo.file.put", "effect": map[string]any{"repo": "o/r", "pr": 7}},    // other tool
		{"tool": "repo.pr.update", "effect": map[string]any{"repo": "o/r", "pr": "7"}}, // yes: ->> compares text
		{"tool": "repo.pr.open", "effect": map[string]any{"repo": "o/x", "pr": 7}},     // other repo
		{"tool": "repo.pr.open"},                    // no effect
		{"tool": "repo.pr.open", "effect": nil},     // null effect
		{"tool": "repo.pr.open", "effect": "o/r#7"}, // not an object
		{"tool": "repo.pr.update", "effect": map[string]any{"repo": "o/r", "pr": 7, "url": "u"}}, // yes
	} {
		r := appendOne(t, s, ev)
		if eff, ok := ev["effect"].(map[string]any); ok && eff["repo"] == "o/r" && fmt.Sprint(eff["pr"]) == "7" && ev["tool"] != "repo.file.put" {
			want = append(want, r["hash"].(string))
		}
	}
	got, err := s.Receipts(bg, "o/r", 7, tools)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d receipts, want %d: %v", len(got), len(want), got)
	}
	for i := range got {
		if got[i]["hash"] != want[i] {
			t.Fatalf("receipt %d out of order or wrong", i)
		}
	}
	if got, _ := s.Receipts(bg, "o/r", 7, nil); len(got) != 0 {
		t.Fatalf("no tools should match nothing: %v", got)
	}
}

// testEventRecord: a provider's own event is found by provider, kind, source and event id, in a transaction too.
func testEventRecord(t *testing.T, open Opener) {
	s := open(t, nil)
	ev := func(tool, src, id string) store.Event {
		e := store.Event{"tool": tool, "source": map[string]any{"event_id": id}}
		if src != "" {
			e["source"] = map[string]any{"name": src, "event_id": id}
		}
		return e
	}
	a := appendOne(t, s, ev("observation", "cloudtrail", "e-1"))
	appendOne(t, s, ev("observation", "cloudtrail", "e-2"))
	appendOne(t, s, ev("observation", "", "e-1"))
	appendOne(t, s, ev("run.launch", "cloudtrail", "e-1"))
	appendOne(t, s, store.Event{"tool": "observation", "source": map[string]any{"name": "cloudtrail"}}) // no event id
	prov := Writer.Provider.Name
	for name, c := range map[string]struct {
		prov, kind, src, id string
		want                string
	}{
		"found":          {prov, "observation", "cloudtrail", "e-1", a["hash"].(string)},
		"no source":      {prov, "observation", "", "e-1", ""},
		"another source": {prov, "observation", "audit-webhook", "e-1", "-"},
		"another kind":   {prov, "deploy.outcome", "cloudtrail", "e-1", "-"},
		"another id":     {prov, "observation", "cloudtrail", "e-9", "-"},
		"another prov":   {"someone-else", "observation", "cloudtrail", "e-1", "-"},
	} {
		got, err := s.EventRecord(bg, c.prov, c.kind, c.src, c.id, false)
		switch {
		case c.want == "-" && !errors.Is(err, store.ErrNotFound):
			t.Errorf("%s: %v, %v", name, got, err)
		case c.want == "-":
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && got["hash"] != c.want:
			t.Errorf("%s: found seq %v", name, got["seq"])
		}
	}
	// A report from outside its cluster and the real one with the same event id never stand in for each other, whichever came first;
	// a report that is unattached for another reason is one that counts here.
	report := func(id, unattached string) store.Event {
		e := ev("deploy.outcome", "agent", id)
		if unattached != "" {
			e["unattached"] = unattached
		}
		return e
	}
	const outside = evidence.NotTheSendersCluster + "recorded, not acted on"
	for name, order := range map[string][]string{"outside first": {outside, ""}, "real first": {"", outside},
		"other reason": {outside, "no such change: the outcome is recorded, not attached"}} {
		id := strings.ReplaceAll(name, " ", "-")
		var want [2]any // the real one's hash, the outside one's
		for _, why := range order {
			rec := appendOne(t, s, report(id, why))
			appendOne(t, s, report(id, why)) // a later one with the same reason is not the answer
			if why == outside {
				want[1] = rec["hash"]
			} else {
				want[0] = rec["hash"]
			}
		}
		for i, from := range []bool{false, true} {
			if got, err := s.EventRecord(bg, prov, "deploy.outcome", "agent", id, from); err != nil || got["hash"] != want[i] {
				t.Errorf("%s, outside %v: seq %v, %v", name, from, got["seq"], err)
			}
		}
	}
	appendOne(t, s, report("alone", outside))
	if got, err := s.EventRecord(bg, prov, "deploy.outcome", "agent", "alone", false); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a report from outside its cluster answers for the real one: %v, %v", got["seq"], err)
	}
	// inside a transaction, its own writes are seen
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if _, err := tx.EventRecord(bg, prov, "observation", "cloudtrail", "e-3", false); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("before: %v", err)
		}
		if _, err := tx.Append(bg, ev("observation", "cloudtrail", "e-3"), Writer); err != nil {
			return err
		}
		if _, err := tx.EventRecord(bg, prov, "observation", "cloudtrail", "e-3", false); err != nil {
			t.Errorf("after: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// testLatestHealth: the newest observation.health of a scope and source, whoever wrote it.
func testLatestHealth(t *testing.T, open Opener) {
	s := open(t, nil)
	h := func(scope, src, state string) store.Event {
		return store.Event{"tool": "observation.health", "scope": scope, "source": map[string]any{"name": src},
			"health": map[string]any{"state": state}}
	}
	appendOne(t, s, h("a", "trail", "healthy"))
	appendOne(t, s, h("b", "trail", "blind"))
	appendOne(t, s, store.Event{"tool": "observation", "scope": "a", "source": map[string]any{"name": "trail"}})
	last := appendOne(t, s, h("a", "trail", "degraded"))
	appendOne(t, s, h("a", "recorder", "healthy"))
	got, err := s.LatestHealth(bg, "a", "trail")
	if err != nil || got["hash"] != last["hash"] {
		t.Fatalf("%v, %v", got, err)
	}
	if _, err := s.LatestHealth(bg, "a", "nobody"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// testLatestConfig: the newest deploy.config record of a principal.
func testLatestConfig(t *testing.T, open Opener) {
	s := open(t, nil)
	c := func(who, mode string) store.Event {
		return store.Event{"tool": "deploy.config", "principal": who, "enforcement": mode}
	}
	appendOne(t, s, c("a", "record-only"))
	appendOne(t, s, c("b", "record-only"))
	last := appendOne(t, s, c("a", "enforce"))
	got, err := s.LatestConfig(bg, "a")
	if err != nil || got["hash"] != last["hash"] {
		t.Fatalf("%v, %v", got, err)
	}
	if _, err := s.LatestConfig(bg, "nobody"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// testLatestModel (CF-43): the newest admitted registration record of a pushed commit of a target whose serving_models
// names the object, from either registration kind, across API versions of its group. Never one of another target,
// one naming another object (a newer one does not hide an older match), one without serving_models, another kind of
// record, a pull request's check, a denied registration or a record of the change excepted.
func testLatestModel(t *testing.T, open Opener) {
	s := open(t, nil)
	type opt struct {
		api, name, state, target string
		none                     bool
	}
	reg := func(tool, id, app, env, cluster string, o opt) store.Event {
		if o.api == "" {
			o.api = "serving.kserve.io/v1beta1"
		}
		if o.name == "" {
			o.name = "llm"
		}
		if o.state == "" {
			o.state = "holding"
		}
		if o.target == "" {
			o.target = "org/repo@abcdef0"
		}
		e := store.Event{"tool": tool, "target": o.target, "change": map[string]any{"id": id, "app": app, "env": env, "cluster": cluster, "state": o.state}}
		if !o.none {
			e["serving_models"] = []any{map[string]any{"apiVersion": o.api, "kind": "InferenceService", "namespace": "ns", "name": o.name,
				"values": []any{map[string]any{"field": "/spec/predictor/model/storageUri", "value": id}}}}
		}
		return e
	}
	llm := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "llm"}
	appendOne(t, s, reg("deploy.request", "ch-1", "a", "prod", "c1", opt{}))
	recorded := appendOne(t, s, reg("deploy.recorded", "ch-2", "a", "prod", "c1", opt{api: "serving.kserve.io/v1", state: "record-only"}))
	appendOne(t, s, reg("deploy.request", "ch-3", "a", "prod", "c1", opt{none: true}))                // no serving_models
	appendOne(t, s, reg("deploy.clear", "ch-4", "a", "prod", "c1", opt{}))                            // not a registration
	appendOne(t, s, reg("deploy.request", "ch-5", "a", "prod", "c2", opt{}))                          // another cluster
	appendOne(t, s, reg("deploy.request", "ch-6", "a", "dev", "c1", opt{}))                           // another env
	appendOne(t, s, reg("deploy.request", "ch-7", "b", "prod", "c1", opt{}))                          // another app
	appendOne(t, s, reg("deploy.request", "ch-8", "a", "prod", "c1", opt{name: "other"}))             // another object
	putStates(t, s, "ch-8", store.StateCleared)                                                       // ran (CF-45)
	appendOne(t, s, reg("deploy.request", "ch-9", "a", "prod", "c1", opt{api: "other.example/v1"}))   // another group
	appendOne(t, s, reg("deploy.request", "ch-10", "a", "prod", "c1", opt{target: "org/repo#7@abc"})) // a pull request's check
	appendOne(t, s, reg("deploy.request", "ch-11", "a", "prod", "c1", opt{state: "denied"}))          // denied
	got, err := s.LatestModel(bg, "a", "prod", "c1", llm, "")
	if err != nil || got["hash"] != recorded["hash"] {
		t.Fatalf("%v, %v", got, err)
	}
	other := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "other"}
	if got, err := s.LatestModel(bg, "a", "prod", "c1", other, ""); err != nil || got["change"].(map[string]any)["id"] != "ch-8" {
		t.Fatalf("other: %v, %v", got, err)
	}
	last := appendOne(t, s, reg("deploy.request", "ch-12", "a", "prod", "c1", opt{state: "cleared"}))
	putStates(t, s, "ch-12", store.StateCleared)
	appendOne(t, s, reg("deploy.recorded", "ch-13", "a", "prod", "c1", opt{state: "record-only"}))
	if got, err := s.LatestModel(bg, "a", "prod", "c1", llm, "ch-13"); err != nil || got["hash"] != last["hash"] {
		t.Fatalf("except ch-13: %v, %v", got, err)
	}
	if _, err := s.LatestModel(bg, "nobody", "prod", "c1", llm, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.LatestModel(bg, "a", "prod", "c1", store.ServingObject{Kind: "InferenceService", Namespace: "ns", Name: "nobody"}, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	// in a transaction too
	if err := s.Atomic(bg, func(tx store.Tx) error {
		got, err := tx.LatestModel(bg, "a", "prod", "c1", llm, "ch-13")
		if err != nil || got["hash"] != last["hash"] {
			t.Fatalf("tx: %v, %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// testLatestModelWindow (CF-43): LatestModel looks at the target's newest store.LatestModelWindow registration records
// with serving_models only. An object whose only naming record is the window's oldest is still found; once one more
// record of the target is appended (naming another object) it is past the window and reads as ErrNotFound, while the
// newest within the window is still found. Records outside the window's terms (another target, no serving_models,
// another kind of record) do not use it up; a pull request's check, a denied one and the change excepted do.
func testLatestModelWindow(t *testing.T, open Opener) {
	s := open(t, nil)
	reg := func(tool, id, cluster, name, target, state string, models bool) store.Event {
		e := store.Event{"tool": tool, "target": target, "change": map[string]any{"id": id, "app": "a", "env": "prod", "cluster": cluster, "state": state}}
		if models {
			e["serving_models"] = []any{map[string]any{"apiVersion": "serving.kserve.io/v1beta1", "kind": "InferenceService", "namespace": "ns", "name": name,
				"values": []any{map[string]any{"field": "/spec/predictor/model/storageUri", "value": id}}}}
		}
		return e
	}
	llm := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "llm"}
	other := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "other"}
	old := appendOne(t, s, reg("deploy.request", "ch-old", "c1", "llm", "org/repo@abcdef0", "cleared", true))
	putStates(t, s, "ch-old", store.StateCleared)
	// window members that are never the answer: a pull request's check, a denied registration, the change excepted
	appendOne(t, s, reg("deploy.request", "ch-pr", "c1", "other", "org/repo#7@abc", "holding", true))
	appendOne(t, s, reg("deploy.request", "ch-denied", "c1", "other", "org/repo@abcdef0", "denied", true))
	appendOne(t, s, reg("deploy.recorded", "ch-self", "c1", "other", "org/repo@abcdef0", "record-only", true))
	for i := 4; i < store.LatestModelWindow; i++ {
		appendOne(t, s, reg("deploy.request", fmt.Sprintf("ch-%d", i), "c1", "other", "org/repo@abcdef0", "cleared", true))
	}
	// not in the window: another cluster, no serving_models, another kind of record
	appendOne(t, s, reg("deploy.request", "ch-c2", "c2", "other", "org/repo@abcdef0", "cleared", true))
	appendOne(t, s, reg("deploy.request", "ch-none", "c1", "", "org/repo@abcdef0", "cleared", false))
	appendOne(t, s, reg("deploy.clear", "ch-clear", "c1", "other", "org/repo@abcdef0", "cleared", true))
	if got, err := s.LatestModel(bg, "a", "prod", "c1", llm, "ch-self"); err != nil || got["hash"] != old["hash"] {
		t.Fatalf("at the window's edge: %v, %v", got, err)
	}
	newest := appendOne(t, s, reg("deploy.request", "ch-new", "c1", "other", "org/repo@abcdef0", "cleared", true))
	putStates(t, s, "ch-new", store.StateCleared)
	if got, err := s.LatestModel(bg, "a", "prod", "c1", llm, "ch-self"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("past the window: %v, %v", got, err)
	}
	if got, err := s.LatestModel(bg, "a", "prod", "c1", other, ""); err != nil || got["hash"] != newest["hash"] {
		t.Fatalf("other: %v, %v", got, err)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if got, err := tx.LatestModel(bg, "a", "prod", "c1", llm, ""); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("tx past the window: %v, %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// putStates writes change id in each state in turn, one transaction each, as the gate moves it (CF-45).
func putStates(t *testing.T, s store.Store, id string, states ...string) {
	t.Helper()
	for _, st := range states {
		if err := s.Atomic(bg, func(tx store.Tx) error {
			return tx.PutChange(bg, change(id, "a", st, "org/repo", 0, id, "2026-01-01"))
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// testLatestModelRan (CF-45): LatestModel names only a model that ran. A registration whose change was held and then
// denied, expired or superseded is skipped; one whose change was cleared, whatever followed, counts, and so does a
// record-only one. A change with no row answers from the chain: a deploy.clear that left it cleared counts, one by one
// of several people (the change still holding) does not.
func testLatestModelRan(t *testing.T, open Opener) {
	s := open(t, nil)
	reg := func(id, cluster, model string) store.Record {
		return appendOne(t, s, store.Event{"tool": "deploy.request", "target": "org/repo@" + id,
			"change": map[string]any{"id": id, "app": "a", "env": "prod", "cluster": cluster, "state": "holding"},
			"serving_models": []any{map[string]any{"apiVersion": "serving.kserve.io/v1beta1", "kind": "InferenceService", "namespace": "ns", "name": "llm",
				"values": []any{map[string]any{"field": "/spec/predictor/model/storageUri", "value": model}}}}})
	}
	llm := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "llm"}
	from := func(cluster, except string) string {
		t.Helper()
		got, err := s.LatestModel(bg, "a", "prod", cluster, llm, except)
		if errors.Is(err, store.ErrNotFound) {
			return "none"
		}
		if err != nil {
			t.Fatal(err)
		}
		return got["serving_models"].([]any)[0].(map[string]any)["values"].([]any)[0].(map[string]any)["value"].(string)
	}
	// held-then-denied v4 after a cleared v2: from v2
	reg("d-v2", "denied", "v2")
	putStates(t, s, "d-v2", "holding", store.StateCleared)
	reg("d-v4", "denied", "v4")
	putStates(t, s, "d-v2", "superseded")
	putStates(t, s, "d-v4", "holding", "denied")
	if got := from("denied", ""); got != "v2" {
		t.Fatalf("held then denied v4: from %s, want v2", got)
	}
	// held-then-superseded v4 (by v5, the registration reading): from v2
	reg("s-v2", "superseded", "v2")
	putStates(t, s, "s-v2", store.StateCleared)
	reg("s-v4", "superseded", "v4")
	putStates(t, s, "s-v2", "superseded")
	putStates(t, s, "s-v4", "holding")
	reg("s-v5", "superseded", "v5")
	putStates(t, s, "s-v4", "superseded")
	putStates(t, s, "s-v5", "holding")
	if got := from("superseded", "s-v5"); got != "v2" {
		t.Fatalf("held then superseded v4: from %s, want v2", got)
	}
	// held-then-expired is the same
	reg("e-v2", "expired", "v2")
	putStates(t, s, "e-v2", store.StateCleared)
	reg("e-v4", "expired", "v4")
	putStates(t, s, "e-v4", "holding", "expired")
	if got := from("expired", ""); got != "v2" {
		t.Fatalf("held then expired v4: from %s, want v2", got)
	}
	// cleared-then-superseded v3 counts
	reg("c-v2", "cleared", "v2")
	putStates(t, s, "c-v2", store.StateCleared)
	reg("c-v3", "cleared", "v3")
	putStates(t, s, "c-v2", "superseded")
	putStates(t, s, "c-v3", "holding", store.StateCleared)
	reg("c-v4", "cleared", "v4")
	putStates(t, s, "c-v3", "superseded")
	putStates(t, s, "c-v4", "holding")
	if got := from("cleared", "c-v4"); got != "v3" {
		t.Fatalf("cleared then superseded v3: from %s, want v3", got)
	}
	// a change cleared and then excepted (it landed out of band) ran too
	putStates(t, s, "c-v3", "exception")
	if got := from("cleared", "c-v4"); got != "v3" {
		t.Fatalf("cleared then exception v3: from %s, want v3", got)
	}
	// a record-only registration counts with no change row
	appendOne(t, s, store.Event{"tool": "deploy.recorded", "target": "org/repo@r-v6", "change": map[string]any{"id": "r-v6", "app": "a", "env": "prod", "cluster": "cleared", "state": "record-only"},
		"serving_models": []any{map[string]any{"apiVersion": "serving.kserve.io/v1beta1", "kind": "InferenceService", "namespace": "ns", "name": "llm",
			"values": []any{map[string]any{"field": "/spec/predictor/model/storageUri", "value": "v6"}}}}})
	if got := from("cleared", "c-v4"); got != "v6" {
		t.Fatalf("record-only v6: from %s, want v6", got)
	}
	// no change row: the chain answers
	reg("n-v2", "chain", "v2")
	appendOne(t, s, store.Event{"tool": "deploy.clear", "change": map[string]any{"id": "n-v2", "app": "a", "env": "prod", "cluster": "chain", "state": store.StateCleared}})
	reg("n-v3", "chain", "v3")
	appendOne(t, s, store.Event{"tool": "deploy.clear", "change": map[string]any{"id": "n-v3", "app": "a", "env": "prod", "cluster": "chain", "state": "holding"}})
	if got := from("chain", ""); got != "v2" {
		t.Fatalf("no row: from %s, want v2", got)
	}
	// a change that clears in the transaction that reads counts there
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutChange(bg, change("d-v4", "a", store.StateCleared, "org/repo", 0, "d-v4", "2026-01-01")); err != nil {
			return err
		}
		got, err := tx.LatestModel(bg, "a", "prod", "denied", llm, "")
		if err != nil || got["change"].(map[string]any)["id"] != "d-v4" {
			t.Fatalf("tx: %v, %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// testHasOutcome: a decision has an outcome once a record names its seq in outcome_of, in the transaction that appends it and
// after, and a decision nobody names has none.
func testHasOutcome(t *testing.T, open Opener) {
	s := open(t, nil)
	appendOne(t, s, store.Event{"tool": "a"})
	appendOne(t, s, store.Event{"tool": "b"})
	for _, seq := range []int64{0, 1, 7} {
		if has, err := s.HasOutcome(bg, seq); err != nil || has {
			t.Fatalf("HasOutcome(%d) before any outcome = %v, %v", seq, has, err)
		}
	}
	err := s.Atomic(bg, func(tx store.Tx) error {
		if _, err := tx.Append(bg, store.Event{"tool": "a", "outcome_of": map[string]any{"seq": json.Number("1"), "hash": "x"}}, Writer); err != nil {
			return err
		}
		// Visible inside the transaction that wrote it.
		if has, err := tx.HasOutcome(bg, 1); err != nil || !has {
			t.Errorf("HasOutcome(1) in the transaction = %v, %v", has, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for seq, want := range map[int64]bool{0: false, 1: true, 2: false, 7: false, 11: false} {
		if has, err := s.HasOutcome(bg, seq); err != nil || has != want {
			t.Errorf("HasOutcome(%d) = %v, %v; want %v", seq, has, err, want)
		}
	}
	// 1 is not 11 or 10: the match is the whole number.
	appendOne(t, s, store.Event{"tool": "a", "outcome_of": map[string]any{"seq": json.Number("10"), "hash": "x"}})
	if has, _ := s.HasOutcome(bg, 1); !has {
		t.Error("seq 1 lost")
	}
	if has, _ := s.HasOutcome(bg, 100); has {
		t.Error("seq 100 matched 10")
	}
}

// testHasCoreStatement: only a statement.issue the core wrote itself counts: the core's provider, the deployment boundary,
// and tool and statement among the fields it verified.
func testHasCoreStatement(t *testing.T, open Opener) {
	s := open(t, nil)
	has := func() bool {
		t.Helper()
		v, err := s.HasCoreStatement(bg)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	ev := func() store.Event {
		return store.Event{"tool": "statement.issue", "boundary": "deployment", "statement": map[string]any{"id": "s1"}}
	}
	core := func(verified ...string) evidence.Writer {
		w := evidence.Writer{Provider: Writer.Provider, Verified: map[string]bool{"provider": true}}
		for _, v := range verified {
			w.Verified[v] = true
		}
		return w
	}
	put := func(e store.Event, w evidence.Writer) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error { _, err := tx.Append(bg, e, w); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if has() {
		t.Fatal("an empty chain has a statement")
	}
	put(store.Event{"tool": "statement.revoke", "boundary": "deployment"}, core("tool", "statement"))
	other := core("tool", "statement")
	other.Provider = evidence.Provider{Name: "someone-else", Version: "1"}
	put(ev(), other)             // not the core's provider
	put(ev(), core("tool"))      // statement not verified
	put(ev(), core("statement")) // tool not verified
	e := ev()
	e["boundary"] = "runtime"
	put(e, core("tool", "statement")) // not the deployment boundary
	if has() {
		t.Fatal("a record that is not a core statement counted")
	}
	put(ev(), core("tool", "statement"))
	if !has() {
		t.Fatal("a core statement did not count")
	}
}

func testAssurance(t *testing.T, open Opener) {
	s := open(t, nil)
	appendOne(t, s, store.Event{"tool": "a"})
	if a, err := s.Assurance(bg, 0); err != nil || a != "recorded-not-checkpointed" {
		t.Fatalf("Assurance(0) = %q, %v", a, err)
	}
	if _, err := s.Assurance(bg, 9); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Assurance(9) = %v", err)
	}
}

func put(t *testing.T, s store.Store, cs ...store.Change) {
	t.Helper()
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, c := range cs {
			if err := tx.PutChange(bg, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func ids(cs []store.Change, err error) string {
	if err != nil {
		return err.Error()
	}
	var b bytes.Buffer
	for _, c := range cs {
		b.WriteString(c.ID + " ")
	}
	return b.String()
}

func count(n int, err error) string {
	if err != nil {
		return err.Error()
	}
	return strconv.Itoa(n)
}

// testChangesApplied is SDK-11's read (D-12): a target's changes whose outcome says applied, in the outcome's time
// window [since, until), in outcome seq order (not creation order), cut at limit.
func testChangesApplied(t *testing.T, open Opener) {
	s := open(t, nil)
	oc := func(seq int, applied bool, at string) string {
		return fmt.Sprintf(`"cluster":"db-main","outcome":{"seq":%d,"applied":%t,"matched":true,"at":%q}`, seq, applied, at)
	}
	other := change("a6", "app", "cleared", "o/r", 6, "h6", "2026-01-06", `"cluster":"db-other","outcome":{"seq":11,"applied":true,"at":"2026-02-01T10:30:00Z"}`)
	dev := change("a7", "app", "cleared", "o/r", 7, "h7", "2026-01-07", oc(12, true, "2026-02-01T10:30:00Z"))
	dev.Env = "dev"
	put(t, s,
		change("a1", "app", "cleared", "o/r", 1, "h1", "2026-01-01", oc(40, true, "2026-02-01T10:20:00Z")), // created first, applied last
		change("a2", "app", "cleared", "o/r", 2, "h2", "2026-01-02", oc(30, true, "2026-02-01T10:10:00Z")),
		change("a3", "app", "cleared", "o/r", 3, "h3", "2026-01-03", oc(35, false, "2026-02-01T10:15:00Z")), // failed: not folded
		change("a4", "app", "cleared", "o/r", 4, "h4", "2026-01-04"),                                        // cleared, no outcome
		change("a5", "app", "cleared", "o/r", 5, "h5", "2026-01-05", oc(20, true, "2026-02-01T09:59:59Z")),  // before the window
		change("a8", "app", "cleared", "o/r", 8, "h8", "2026-01-08", oc(50, true, "2026-02-01T11:00:00Z")),  // at until: outside
		change("a9", "app", "cleared", "o/r", 9, "h9", "2026-01-09", oc(45, true, "2100-01-01T00:00:00Z")),  // a time in the future
		other, dev,
	)
	since, until := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC), time.Date(2026, 2, 1, 11, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, got, want string
	}{
		{"window", ids(s.ChangesApplied(bg, "db-main", "prod", since, until, 100)), "a2 a1 "},
		{"since inclusive", ids(s.ChangesApplied(bg, "db-main", "prod", since.Add(-time.Second), until, 100)), "a5 a2 a1 "},
		{"other scope", ids(s.ChangesApplied(bg, "db-other", "prod", since, until, 100)), "a6 "},
		{"other env", ids(s.ChangesApplied(bg, "db-main", "dev", since, until, 100)), "a7 "},
		{"no end", ids(s.ChangesApplied(bg, "db-main", "prod", since, time.Now().AddDate(100, 0, 0), 100)), "a2 a1 a9 a8 "}, // as a readback asks
		{"none", ids(s.ChangesApplied(bg, "db-none", "prod", since, until, 100)), ""},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	// More rows than the limit: exactly limit of the window's, in outcome order. Which ones is the store's choice.
	for i := range 20 {
		put(t, s, change(fmt.Sprintf("b%02d", i), "app", "cleared", "o/r", 100+i, fmt.Sprintf("hb%d", i), "2026-01-09",
			fmt.Sprintf(`"cluster":"db-many","outcome":{"seq":%d,"applied":true,"at":"2026-02-01T10:%02d:00Z"}`, 200-i, 30+i%7)))
	}
	for limit, want := range map[int]int{1: 1, 7: 7, 20: 20, 21: 20} {
		got, err := s.ChangesApplied(bg, "db-many", "prod", since, until, limit)
		if err != nil || len(got) != want {
			t.Fatalf("limit %d = %d rows, want %d: %v", limit, len(got), want, err)
		}
		for i := 1; i < len(got); i++ {
			if got[i-1].ID <= got[i].ID { // seq falls as the id rises
				t.Fatalf("limit %d: not in outcome order: %s before %s", limit, got[i-1].ID, got[i].ID)
			}
		}
	}
	var inTx string
	if err := s.Atomic(bg, func(tx store.Tx) error {
		inTx = ids(tx.ChangesApplied(bg, "db-main", "prod", since, until, 100))
		return nil
	}); err != nil || inTx != "a2 a1 " {
		t.Fatalf("in a transaction: %q %v", inTx, err)
	}
}

// testCommitChanges: one row per commit, env, app, cluster and target; the last registration's change is the one that stays.
func testCommitChanges(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	row := func(head, env, app, cluster, id string, sec int) store.CommitChange {
		return store.CommitChange{Repo: "o/r", Head: head, Env: env, App: app, Cluster: cluster, Target: "tree", ChangeID: id, At: t0.Add(time.Duration(sec) * time.Second)}
	}
	ids := func(cs []store.CommitChange, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range cs {
			out = append(out, c.Env+"/"+c.App+"/"+c.Cluster+"/"+c.Target+"="+c.ChangeID)
		}
		return strings.Join(out, " ")
	}
	if got := ids(s.CommitChanges(bg, "o/r", "h1")); got != "" {
		t.Fatal(got)
	}
	write := func(fail error, cs ...store.CommitChange) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			for _, c := range cs {
				if err := tx.PutCommitChange(bg, c); err != nil {
					return err
				}
			}
			if got := ids(tx.CommitChanges(bg, "o/r", cs[0].Head)); !strings.Contains(got, cs[0].ChangeID) {
				return fmt.Errorf("in the transaction: %q", got)
			}
			return fail
		}); !errors.Is(err, fail) {
			t.Fatal(err)
		}
	}
	write(nil, row("h1", "prod", "web", "k1", "c1", 1), row("h1", "prod", "api", "k2", "c2", 1), row("h1", "prod", "api", "k1", "c3", 1), row("h1", "dev", "web", "k1", "c4", 1), row("h2", "prod", "web", "k1", "c5", 1))
	write(nil, row("h1", "prod", "web", "k1", "c6", 2))
	plan := row("h1", "prod", "web", "k1", "c8", 2)
	plan.Target = `["terraform-plan","s3","k","default"]`
	write(nil, plan)
	write(errors.New("rolled back"), row("h1", "prod", "web", "k1", "c7", 3))
	if got := ids(s.CommitChanges(bg, "o/r", "h1")); got != "dev/web/k1/tree=c4 prod/api/k1/tree=c3 prod/api/k2/tree=c2 prod/web/k1/["+`"terraform-plan","s3","k","default"`+"]=c8 prod/web/k1/tree=c6" {
		t.Fatal(got)
	}
	if got, _ := s.CommitChanges(bg, "o/r", "h2"); len(got) != 1 || got[0] != row("h2", "prod", "web", "k1", "c5", 1) {
		t.Fatalf("%+v", got)
	}
	if got := ids(s.CommitChanges(bg, "o/other", "h1")); got != "" {
		t.Fatal(got)
	}
}

// testGrantUses: one row per change with every field, read by change, by target and, while it has no answer, by cluster; a delete
// takes it away; whether a cluster's agent answers is a flag of its own.
func testGrantUses(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	at := t0.Add(time.Minute)
	row := func(id, cluster, app string, inUse bool) store.GrantUse {
		return store.GrantUse{ChangeID: id, Cluster: cluster, Env: "prod", App: app, Horizon: t0, InUse: inUse}
	}
	ids := func(us []store.GrantUse, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, u := range us {
			out = append(out, u.ChangeID)
		}
		return strings.Join(out, " ")
	}
	if _, err := s.GrantUse(bg, "c1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if yes, err := s.GrantAnswers(bg, "k1"); err != nil || yes {
		t.Fatal(yes, err)
	}
	full := row("c1", "k1", "web", false)
	full.Waited, full.ReportedAt = 90*time.Second+250*time.Millisecond, &at
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, u := range []store.GrantUse{row("c1", "k1", "web", true), full, row("c3", "k1", "web", true), row("c2", "k1", "web", false), row("c4", "k1", "api", false), row("c5", "k2", "web", false)} {
			if err := tx.PutGrantUse(bg, u); err != nil {
				return err
			}
		}
		if got := ids(tx.GrantUsesOpen(bg, "k1")); got != "c1 c2 c4" {
			return fmt.Errorf("in the transaction: %q", got)
		}
		return tx.PutGrantAnswers(bg, "k1", true)
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GrantUse(bg, "c1"); err != nil || !reflect.DeepEqual(got, full) {
		t.Fatalf("%+v %v", got, err)
	}
	if got := ids(s.GrantUsesOpen(bg, "k1")); got != "c1 c2 c4" {
		t.Fatal(got)
	}
	if got := ids(s.GrantUsesOf(bg, "k1", "prod", "web")); got != "c1 c2 c3" {
		t.Fatal(got)
	}
	if got := ids(s.GrantUsesOf(bg, "k1", "dev", "web")); got != "" {
		t.Fatal(got)
	}
	drop := func(fail error) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			for _, id := range []string{"c1", "none"} {
				if err := tx.DeleteGrantUse(bg, id); err != nil {
					return err
				}
			}
			if _, err := tx.GrantUse(bg, "c1"); !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("deleted in the transaction: %v", err)
			}
			if err := tx.PutGrantAnswers(bg, "k1", false); err != nil {
				return err
			}
			return fail
		}); !errors.Is(err, fail) {
			t.Fatal(err)
		}
	}
	drop(errors.New("rolled back"))
	if yes, err := s.GrantAnswers(bg, "k1"); err != nil || !yes {
		t.Fatal(yes, err)
	}
	if got := ids(s.GrantUsesOpen(bg, "k1")); got != "c1 c2 c4" {
		t.Fatal(got)
	}
	drop(nil)
	if yes, err := s.GrantAnswers(bg, "k1"); err != nil || yes {
		t.Fatal(yes, err)
	}
	if got := ids(s.GrantUsesOpen(bg, "k1")); got != "c2 c4" {
		t.Fatal(got)
	}
}

// testHoldingLinkedTo: the commits linked to a change, in the environments where a change of their own holds.
func testHoldingLinkedTo(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	link := func(head, env, app, id string) store.CommitChange {
		return store.CommitChange{Repo: "o/r", Head: head, Env: env, App: app, Cluster: "k1", Target: "tree", ChangeID: id, At: t0}
	}
	own := func(id, head, env, state string) store.Change {
		return store.Change{ID: id, App: "own", Env: env, State: state, Repo: "o/r", Head: head, ExpiresAt: t0, Record: []byte(`{"id":"` + id + `"}`)}
	}
	read := func(r store.Reader, id, want string) {
		t.Helper()
		got, err := r.HoldingLinkedTo(bg, id)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, k := range got {
			out = append(out, k.Repo+"@"+k.Head+"/"+k.Env)
		}
		if strings.Join(out, " ") != want {
			t.Fatalf("%s: %q, want %q", id, out, want)
		}
	}
	read(s, "c1", "")
	const both = "o/r@h1/prod o/r@h5/dev"
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, l := range []store.CommitChange{link("h1", "prod", "web", "c1"), link("h1", "prod", "api", "c1"), link("h2", "prod", "web", "c1"),
			link("h3", "prod", "web", "c1"), link("h4", "prod", "web", "c2"), link("h5", "dev", "web", "c1"), link("h6", "prod", "web", "c1")} {
			if err := tx.PutCommitChange(bg, l); err != nil {
				return err
			}
		}
		for _, c := range []store.Change{own("o1", "h1", "prod", "holding"), own("o1b", "h1", "prod", "holding"), own("o2", "h2", "prod", "cleared"),
			own("o3", "h3", "dev", "holding"), own("o4", "h4", "prod", "holding"), own("o5", "h5", "dev", "holding")} {
			if err := tx.PutChange(bg, c); err != nil {
				return err
			}
		}
		read(tx, "c1", both)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	read(s, "c1", both)
	read(s, "c2", "o/r@h4/prod")
	read(s, "c3", "")
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.PutChange(bg, own("o1", "h1", "prod", "denied")) }); err != nil {
		t.Fatal(err)
	}
	read(s, "c1", both)
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.PutChange(bg, own("o1b", "h1", "prod", "cleared")) }); err != nil {
		t.Fatal(err)
	}
	read(s, "c1", "o/r@h5/dev")
}

// testDeploymentRequests: one row per request, whose second write moves its entry only, and the requests of one run and environment by age.
func testDeploymentRequests(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	row := func(run int64, env string, dep int64, id string, sec int) store.DeploymentRequest {
		return store.DeploymentRequest{Repo: "o/r", RunID: run, Environment: env, DeploymentID: dep, Head: "h1", ChangeID: id, At: t0.Add(time.Duration(sec) * time.Second)}
	}
	add := func(ds ...store.DeploymentRequest) error {
		return s.Atomic(bg, func(tx store.Tx) error {
			for _, d := range ds {
				if err := tx.PutDeploymentRequest(bg, d); err != nil {
					return err
				}
			}
			got, err := tx.DeploymentRequests(bg, "o/r", ds[0].RunID, ds[0].Environment)
			if err != nil || len(got) == 0 {
				return fmt.Errorf("in the transaction: %v %w", got, err)
			}
			return nil
		})
	}
	if got, err := s.DeploymentRequests(bg, "o/r", 5, "prod"); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	want := []store.DeploymentRequest{row(5, "prod", 9, "c1", 1), row(5, "prod", 7, "c2", 2)}
	if err := add(want[1], want[0], row(5, "dev", 9, "c3", 1), row(6, "prod", 9, "c4", 1)); err != nil {
		t.Fatal(err)
	}
	again := row(5, "prod", 7, "c5", 3)
	again.Head = "h2"
	if err := add(again); err != nil {
		t.Fatal(err)
	}
	want[1].ChangeID = "c5"
	if got, err := s.DeploymentRequests(bg, "o/r", 5, "prod"); err != nil || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("%+v %v", got, err)
	}
}

// testLastApplied: one row per target, replaced as a whole, and the running changes whose token lapsed.
func testLastApplied(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	yes, no := true, false
	row := func(app, id string, seq int64, in *bool) store.LastApplied {
		return store.LastApplied{Cluster: "k1", Env: "prod", App: app, ChangeID: id, Seq: seq, At: t0.Add(time.Duration(seq) * time.Second), InTime: in}
	}
	write := func(ls ...store.LastApplied) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			for _, l := range ls {
				if err := tx.PutLastApplied(bg, l); err != nil {
					return err
				}
				got, err := tx.LastApplied(bg, l.Cluster, l.Env, l.App)
				if err != nil || got.ChangeID != l.ChangeID || got.Seq != l.Seq {
					return fmt.Errorf("in the transaction: %+v %v", got, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.LastApplied(bg, "k1", "prod", "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	write(row("a", "l1", 1, nil), row("b", "l2", 2, &yes))
	write(row("a", "l3", 3, &no))
	got, err := s.LastApplied(bg, "k1", "prod", "a")
	if err != nil || got.ChangeID != "l3" || got.Seq != 3 || !got.At.Equal(t0.Add(3*time.Second)) || got.InTime == nil || *got.InTime {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err = s.LastApplied(bg, "k1", "prod", "b"); err != nil || got.ChangeID != "l2" || got.InTime == nil || !*got.InTime {
		t.Fatalf("%+v %v", got, err)
	}
	for _, other := range [][2]string{{"k2", "prod"}, {"k1", "dev"}} {
		if _, err := s.LastApplied(bg, other[0], other[1], "b"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%v: %v", other, err)
		}
	}

	// Lapsed: in time, still cleared, and the token revoked. The others each miss one of the three.
	at := t0.Add(time.Hour)
	for _, c := range []struct {
		id, state string
		in        *bool
		revoked   bool
	}{{"m1", "cleared", &yes, true}, {"m2", "cleared", &yes, true}, {"m3", "cleared", &yes, false}, {"m4", "cleared", &no, true},
		{"m5", "cleared", nil, true}, {"m6", "superseded", &yes, true}, {"m7", "exception", &yes, true}} {
		put(t, s, change(c.id, c.id, c.state, "o/r", 1, "h-"+c.id, "2026-01-01"))
		tk := store.Token{ChangeID: c.id, Cluster: "k1", Nonce: "n", KeyID: "k", IssuedAt: t0, ExpiresAt: t0.Add(time.Minute), Envelope: json.RawMessage(`{}`), JWT: "a.b.c"}
		if c.revoked {
			tk.RevokedAt = &at
		}
		putToken(t, s, tk)
		write(row(c.id, c.id, 10, c.in))
	}
	for limit, want := range map[int]string{10: "m1 m2", 1: "m1"} {
		if ids, err := s.LapsedRunning(bg, limit); err != nil || strings.Join(ids, " ") != want {
			t.Fatalf("limit %d: %v %v, want %s", limit, ids, err, want)
		}
	}
}

func testChanges(t *testing.T, open Opener) {
	s := open(t, nil)
	put(t, s,
		change("c3", "app", "holding", "o/r", 1, "h1", "2026-01-03"),
		change("c1", "app", "holding", "o/r", 1, "h1", "2026-01-01", `"cluster":"k1"`),
		change("c2", "app", "cleared", "o/r", 2, "h2", "2026-01-02",
			`"deployments":[{"answer":"approved","delivered":false}]`),
		change("c4", "app", "cleared", "o/r", 2, "h2", "2026-01-04",
			`"deployments":[{"answer":null,"delivered":false}]`), // contained, but no answer yet
		change("c5", "app", "cleared", "o/r", 3, "h3", "2026-01-05",
			`"deployments":[{"answer":"approved","delivered":true},{"answer":"approved"}]`), // no delivered:false
		change("c6", "app", "cleared", "o/r", 3, "h3", "2026-01-06",
			`"deployments":[{"answer":"rejected","delivered":true},{"answer":"","delivered":false},{"answer":"approved"}]`),
	)
	for _, c := range []struct {
		name string
		got  string
		want string
	}{
		{"ForPR", ids(s.ChangesForPR(bg, "o/r", 1)), "c1 c3 "},
		{"ForHead", ids(s.ChangesForHead(bg, "o/r", "h2")), "c2 c4 "},
		{"Holding", ids(s.ChangesHolding(bg)), "c1 c3 "},
		{"CountHolding k1", count(s.CountHolding(bg, "k1")), "1"},
		{"CountHolding other", count(s.CountHolding(bg, "k2")), "0"},
		{"Cleared", ids(s.ChangesCleared(bg, "app", "prod")), "c2 c4 c5 c6 "},
		{"Cleared other env", ids(s.ChangesCleared(bg, "app", "dev")), ""},
		{"Undelivered", ids(s.ChangesUndelivered(bg)), "c2 c6 "},
		{"ForPR none", ids(s.ChangesForPR(bg, "o/x", 1)), ""},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	// The upsert moves state, expiry and record, and keeps app, env, repo, pr and head (pg.py).
	moved := change("c1", "other", "cleared", "o/other", 99, "h9", "2026-01-01", `"v":2`)
	moved.ExpiresAt = time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	put(t, s, moved)
	c, err := s.Change(bg, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if c.App != "app" || c.Repo != "o/r" || c.PR != 1 || c.Head != "h1" || c.Env != "prod" || c.State != "cleared" ||
		!c.ExpiresAt.Equal(moved.ExpiresAt) {
		t.Fatalf("upsert: %+v", c)
	}
	var rec map[string]any
	if err := json.Unmarshal(c.Record, &rec); err != nil || rec["v"] != 2.0 {
		t.Fatalf("upsert record: %s", c.Record)
	}
	if _, err := s.Change(bg, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Change(nope) = %v", err)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		return tx.PutChange(bg, store.Change{ID: "bad", Record: json.RawMessage(`{`)})
	}); err == nil {
		t.Fatal("a change whose record is not JSON: want an error")
	}
}

func setDefs(t *testing.T, s store.Store, defs ...store.Definition) {
	t.Helper()
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.ReplaceDefinitions(bg, defs) }); err != nil {
		t.Fatal(err)
	}
}

func testDefinitions(t *testing.T, open Opener) {
	s := open(t, nil)
	def := func(name, state string) store.Definition {
		return store.Definition{Name: name, State: state, Record: json.RawMessage(fmt.Sprintf(`{"name":%q}`, name))}
	}
	setDefs(t, s, def("b", "active"), def("a", "pending"), def("a", "active"), def("B", "active"))
	got, err := s.Definitions(bg)
	if err != nil {
		t.Fatal(err)
	}
	var order string
	for _, d := range got {
		order += d.State + "/" + d.Name + " "
	}
	if order != "active/B active/a active/b pending/a " {
		t.Fatalf("order %q", order)
	}
	setDefs(t, s, def("z", "active"))
	if got, _ := s.Definitions(bg); len(got) != 1 || got[0].Name != "z" {
		t.Fatalf("replace is not whole: %v", got)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		return tx.ReplaceDefinitions(bg, []store.Definition{def("x", "a"), def("x", "a")})
	}); err == nil {
		t.Fatal("duplicate (name, state): want an error")
	}
	if got, _ := s.Definitions(bg); len(got) != 1 || got[0].Name != "z" {
		t.Fatalf("failed replace changed definitions: %v", got)
	}
}

func testTargets(t *testing.T, open Opener) {
	s := open(t, nil)
	set := func(source, digest, doc string) store.TargetSet {
		return store.TargetSet{Source: source, Digest: digest, Doc: json.RawMessage(doc)}
	}
	put := func(sets ...store.TargetSet) error {
		return s.Atomic(bg, func(tx store.Tx) error {
			for _, x := range sets {
				if err := tx.PutTargets(bg, x); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if got, err := s.Targets(bg); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v %v", got, err)
	}
	if err := put(set("b", "d2", `[{"id":"y"}]`), set("a", "d1", `[{"id":"x"}]`)); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Targets(bg)
	if len(got) != 2 || got[0].Source != "a" || got[1].Source != "b" || got[0].Digest != "d1" || got[0].UpdatedAt.IsZero() {
		t.Fatalf("by source: %+v", got)
	}
	if err := put(set("a", "d3", `[]`)); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Targets(bg)
	if len(got) != 2 || got[0].Digest != "d3" || string(got[0].Doc) != "[]" || got[1].Digest != "d2" {
		t.Fatalf("replace is per source: %+v", got)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutTargets(bg, set("c", "d4", `[]`)); err != nil {
			return err
		}
		if in, _ := tx.Targets(bg); len(in) != 3 {
			t.Errorf("a transaction reads its own write: %v", in)
		}
		return errors.New("roll back")
	}); err == nil {
		t.Fatal("want the rollback error")
	}
	if got, _ := s.Targets(bg); len(got) != 2 {
		t.Fatalf("a rolled-back publish is not kept: %v", got)
	}
	if err := put(set("z", "d", `{`)); err == nil {
		t.Fatal("a doc that is not JSON: want an error")
	}
}

func testProtection(t *testing.T, open Opener) {
	s := open(t, nil)
	set := func(cluster, digest, doc string) store.ProtectionSet {
		return store.ProtectionSet{Cluster: cluster, Digest: digest, Doc: json.RawMessage(doc)}
	}
	put := func(sets ...store.ProtectionSet) error {
		return s.Atomic(bg, func(tx store.Tx) error {
			for _, x := range sets {
				if err := tx.PutProtection(bg, x); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if got, err := s.Protections(bg); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v %v", got, err)
	}
	if err := put(set("b", "d2", `[{"app":"y","env":"prod"}]`), set("a", "d1", `[{"app":"x","env":"prod"}]`)); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Protections(bg)
	if len(got) != 2 || got[0].Cluster != "a" || got[1].Cluster != "b" || got[0].Digest != "d1" || got[0].ReportedAt.IsZero() || got[0].ChangedAt.IsZero() {
		t.Fatalf("by cluster: %+v", got)
	}
	// The same digest again: reported_at moves, changed_at stays; a different digest moves both.
	first := got[0]
	time.Sleep(20 * time.Millisecond)
	if err := put(set("a", "d1", `[{"app":"x","env":"prod"}]`)); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Protections(bg)
	if !got[0].ReportedAt.After(first.ReportedAt) || !got[0].ChangedAt.Equal(first.ChangedAt) {
		t.Fatalf("an unchanged report moves reported_at only: %+v then %+v", first, got[0])
	}
	time.Sleep(20 * time.Millisecond)
	if err := put(set("a", "d3", `[]`)); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Protections(bg)
	if got[0].Digest != "d3" || string(got[0].Doc) != "[]" || !got[0].ChangedAt.After(first.ChangedAt) || got[1].Digest != "d2" {
		t.Fatalf("replace is per cluster: %+v", got)
	}
	// The sequence number and the recording window are the caller's and are kept as given.
	ws := time.Now().UTC().Truncate(time.Second)
	withSeq := set("a", "d3", `[]`)
	withSeq.Seq, withSeq.WindowStart, withSeq.WindowCount, withSeq.AddCount = 9, ws, 4, 7
	if err := put(withSeq); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Protections(bg)
	if got[0].Seq != 9 || got[0].WindowCount != 4 || got[0].AddCount != 7 || !got[0].WindowStart.Equal(ws) {
		t.Fatalf("seq and window: %+v", got[0])
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutProtection(bg, set("c", "d4", `[]`)); err != nil {
			return err
		}
		if in, _ := tx.Protections(bg); len(in) != 3 {
			t.Errorf("a transaction reads its own write: %v", in)
		}
		return errors.New("roll back")
	}); err == nil {
		t.Fatal("want the rollback error")
	}
	if got, _ := s.Protections(bg); len(got) != 2 {
		t.Fatalf("a rolled-back report is not kept: %v", got)
	}
	if err := put(set("z", "d", `{`)); err == nil {
		t.Fatal("a doc that is not JSON: want an error")
	}
}

func testConcurrent(t *testing.T, open Opener) {
	s := open(t, nil)
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.Atomic(bg, func(tx store.Tx) error {
				_, err := tx.Append(bg, store.Event{"tool": "c", "i": i}, Writer)
				if err == nil && i%5 == 0 {
					return errBoom // some roll back, interleaved with commits
				}
				return err
			})
			_, _, _ = s.Head(bg)
			_, _ = s.Records(bg, 0, 10)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil && !errors.Is(err, errBoom) {
			t.Fatal(err)
		}
	}
	verifies(t, s, n-n/5)
}

func testCancelled(t *testing.T, open Opener) {
	s := open(t, nil)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if err := s.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.Append(ctx, store.Event{"tool": "x"}, Writer)
		return err
	}); err == nil {
		t.Fatal("Atomic on a cancelled context: want an error")
	}
	verifies(t, s, 0)
	appendOne(t, s, store.Event{"tool": "y"})
	verifies(t, s, 1)
}

// testCancelDuringWrite: a caller that gives up once its write has started (an HTTP client's timeout) does not abort
// it: the record is committed, the writer keeps working (for pg: the same connection and lock, no reconnect), and the
// chain is intact.
func testCancelDuringWrite(t *testing.T, open Opener) {
	s := open(t, nil)
	appendOne(t, s, store.Event{"tool": "before"})
	ctx, cancel := context.WithCancel(bg)
	var rec store.Record
	if err := s.Atomic(ctx, func(tx store.Tx) error {
		cancel() // the client has gone; the write is under way
		var err error
		rec, err = tx.Append(ctx, store.Event{"tool": "decided"}, Writer)
		return err
	}); err != nil {
		t.Fatalf("a cancel during the write must not abort it: %v", err)
	}
	if rec == nil {
		t.Fatal("no record returned")
	}
	verifies(t, s, 2)
	appendOne(t, s, store.Event{"tool": "after"})
	verifies(t, s, 3)
}

// GoEvents are the events Go appends to the Python fixture chain (internal/evidence/testdata); the result must
// be byte for byte go-extended.jsonl, which Python's audit.verify accepted (python_chain.py verify).
// internal/evidence's TestExtendPythonChain holds the same list and writes the file with -update.
var GoEvents = []store.Event{
	{"ts": "2026-11-02T11:00:00Z", "tool": "session.open", "agent": "go", "decision": "allow", "rule": nil,
		"args_sha256": mustDigest(map[string]any{"b": 1, "a": []any{1.0, 2}})},
	{"ts": "2026-11-02T11:00:01Z", "tool": "model.call", "spend": map[string]any{"usd": 0.0123, "tokens": 1500},
		"ratio": 1e-05, "big": json.Number("123456789012345678901234567890"), "note": "café   \U0001f600 <&> \x7f \t\n\"\\"},
	{"ts": "2026-11-02T11:00:02Z", "tool": "repo.pr.open", "effect": map[string]any{"repo": "jfillman/x", "pr": 8},
		"coverage": "observed-not-attributed", "labels": []string{"b", "a"}, "env": map[string]string{"￿": "1", "\U00010000": "2"}},
	{"ts": "2026-11-02T11:00:03Z", "tool": "deploy.clear", "boundary": "deployment",
		"floats": []any{0.1, 1.5, 100.0, 1e-7, 2.5e-300, 9999999999999998.0, json.Number("1.50"), json.Number("1E2")}},
}

func mustDigest(v any) string {
	d, err := canon.ArgsDigest(v)
	if err != nil {
		panic(err)
	}
	return d
}

// EvidenceTestdata is the path of a file in internal/evidence/testdata.
func EvidenceTestdata(name string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "evidence", "testdata", name)
}

// ReadJSONL reads one record per line ("\n" only: canonical JSON writes U+2028 raw).
func ReadJSONL(t testing.TB, path string) []store.Record {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Record
	for _, l := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		v, err := canon.Parse(l)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v.(map[string]any))
	}
	return out
}

func testPythonChainExtended(t *testing.T, open Opener) {
	py := ReadJSONL(t, EvidenceTestdata("python-chain.jsonl"))
	s := open(t, py)
	if seq, h := head(t, s); seq != int64(len(py)-1) || h != py[len(py)-1]["hash"] {
		t.Fatalf("seeded head %d %s", seq, h)
	}
	for _, e := range GoEvents {
		appendOne(t, s, e)
	}
	var got bytes.Buffer
	for _, r := range all(t, s) {
		c, err := canon.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		got.Write(c)
		got.WriteByte('\n')
	}
	want, err := os.ReadFile(EvidenceTestdata("go-extended.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("the extended chain differs from go-extended.jsonl (which Python's audit.verify accepted):\n%s", got.String())
	}
}

func putToken(t *testing.T, s store.Store, tks ...store.Token) {
	t.Helper()
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, tk := range tks {
			if err := tx.PutToken(bg, tk); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func tokenIDs(tks []store.Token, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	out := ""
	for _, tk := range tks {
		out += tk.ChangeID + " "
	}
	return out
}

func testTokens(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	tok := func(id, kid string, exp time.Duration) store.Token {
		return store.Token{ChangeID: id, Cluster: "prod-1", Nonce: "n-" + id, KeyID: kid, IssuedAt: t0,
			ExpiresAt: t0.Add(exp), Envelope: json.RawMessage(`{"payloadType":"x","payload":"e30=","signatures":[]}`),
			JWT: "a.b.c"}
	}
	revoked := tok("t4", "k1", time.Minute)
	at := t0.Add(time.Second)
	revoked.RevokedAt = &at
	putToken(t, s, tok("t1", "k1", 10*time.Minute), tok("t2", "k1", time.Minute), tok("t3", "k0", time.Hour), revoked)
	got, err := s.Token(bg, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Cluster != "prod-1" || got.Nonce != "n-t1" || !got.ExpiresAt.Equal(t0.Add(10*time.Minute)) || got.RevokedAt != nil ||
		got.JWT != "a.b.c" || !json.Valid(got.Envelope) {
		t.Fatalf("Token = %+v", got)
	}
	r, _ := s.Token(bg, "t4")
	if r.RevokedAt == nil || !r.RevokedAt.Equal(at) {
		t.Fatalf("revoked_at %v", r.RevokedAt)
	}
	if _, err := s.Token(bg, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	// Due: not revoked, and expiring before due or signed by another key; soonest first.
	for _, c := range []struct{ name, got, want string }{
		{"due soon", tokenIDs(s.TokensDue(bg, t0.Add(5*time.Minute), "k1", 10)), "t2 t3 "},
		{"due later", tokenIDs(s.TokensDue(bg, t0.Add(30*time.Minute), "k1", 10)), "t2 t1 t3 "},
		{"limit", tokenIDs(s.TokensDue(bg, t0.Add(30*time.Minute), "k1", 1)), "t2 "},
		{"other key", tokenIDs(s.TokensDue(bg, t0, "k0", 10)), "t2 t1 "},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	// The upsert replaces the row; a rolled-back write leaves it.
	moved := tok("t1", "k2", 20*time.Minute)
	moved.Nonce = "n2"
	putToken(t, s, moved)
	if got, _ := s.Token(bg, "t1"); got.Nonce != "n2" || got.KeyID != "k2" {
		t.Fatalf("upsert: %+v", got)
	}
	boom := errors.New("boom")
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutToken(bg, tok("t1", "k9", time.Hour)); err != nil {
			return err
		}
		if in, _ := tx.Token(bg, "t1"); in.KeyID != "k9" {
			t.Errorf("a transaction does not see its own token write: %+v", in)
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if got, _ := s.Token(bg, "t1"); got.KeyID != "k2" {
		t.Fatalf("rollback: %+v", got)
	}
}

func testSigningKeys(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	use := func(kid string, at time.Time) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			return tx.UseSigningKey(bg, store.SigningKey{KeyID: kid, JWK: json.RawMessage(`{"kid":"` + kid + `"}`)}, at)
		}); err != nil {
			t.Fatal(err)
		}
	}
	names := func(ks []store.SigningKey, err error) string {
		if err != nil {
			return err.Error()
		}
		out := ""
		for _, k := range ks {
			r := "-"
			if k.RetiredAt != nil {
				r = k.RetiredAt.Sub(t0).String()
			}
			out += k.KeyID + "@" + r + " "
		}
		return out
	}
	use("k1", t0)
	use("k1", t0.Add(time.Hour)) // a restart with the same key changes nothing
	use("k2", t0.Add(2*time.Hour))
	if got := names(s.SigningKeys(bg, t0)); got != "k2@- k1@2h0m0s " {
		t.Fatalf("after rotation: %q", got)
	}
	if got := names(s.SigningKeys(bg, t0.Add(3*time.Hour))); got != "k2@- " {
		t.Fatalf("retired before since: %q", got)
	}
	use("k1", t0.Add(4*time.Hour)) // rolled back to the old key
	if got := names(s.SigningKeys(bg, t0.Add(3*time.Hour))); got != "k2@4h0m0s k1@- " {
		t.Fatalf("roll back: %q", got)
	}
	// Revocation: only a retired key; the key in use is refused; repeating changes nothing; a revoked key is never used again.
	revoke := func(kid string, at time.Time) (store.SigningKey, bool, error) {
		var k store.SigningKey
		var changed bool
		err := s.Atomic(bg, func(tx store.Tx) (err error) {
			k, changed, err = tx.RevokeSigningKey(bg, kid, at)
			return err
		})
		return k, changed, err
	}
	if _, _, err := revoke("k1", t0.Add(5*time.Hour)); !errors.Is(err, store.ErrKeyInUse) {
		t.Fatalf("revoking the key in use: %v", err)
	}
	if _, _, err := revoke("nope", t0.Add(5*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoking an unknown key: %v", err)
	}
	k, changed, err := revoke("k2", t0.Add(5*time.Hour))
	if err != nil || !changed || k.RevokedAt == nil || !k.RevokedAt.Equal(t0.Add(5*time.Hour)) {
		t.Fatalf("revoke k2: %+v %v %v", k, changed, err)
	}
	k, changed, err = revoke("k2", t0.Add(6*time.Hour))
	if err != nil || changed || k.RevokedAt == nil || !k.RevokedAt.Equal(t0.Add(5*time.Hour)) {
		t.Fatalf("revoking again must change nothing: %+v %v %v", k, changed, err)
	}
	var revoked []string
	ks, err := s.SigningKeys(bg, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range ks {
		if k.RevokedAt != nil {
			revoked = append(revoked, k.KeyID)
		}
	}
	if len(revoked) != 1 || revoked[0] != "k2" {
		t.Fatalf("SigningKeys must report the revoked row (statement keys read it): %v", revoked)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		return tx.UseSigningKey(bg, store.SigningKey{KeyID: "k2", JWK: json.RawMessage(`{"kid":"k2"}`)}, t0.Add(7*time.Hour))
	}); !errors.Is(err, store.ErrKeyRevoked) {
		t.Fatalf("using a revoked key: %v", err)
	}
	if got := names(s.SigningKeys(bg, t0.Add(3*time.Hour))); got != "k2@4h0m0s k1@- " {
		t.Fatalf("a refused use changed the keys: %q", got)
	}
}

func testFeeds(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	tok := func(id, cluster string, exp time.Duration) store.Token {
		return store.Token{ChangeID: id, Cluster: cluster, Nonce: "n-" + id, KeyID: "k1", IssuedAt: t0,
			ExpiresAt: t0.Add(exp), Envelope: json.RawMessage(`{"payloadType":"x","payload":"e30=","signatures":[]}`),
			JWT: "a.b.c"}
	}
	revoked := tok("t4", "prod-1", time.Hour)
	at := t0
	revoked.RevokedAt = &at
	putToken(t, s, tok("t2", "prod-1", time.Hour), tok("t1", "prod-1", time.Hour), tok("t3", "prod-1", -time.Second),
		revoked, tok("t5", "prod-2", time.Hour), tok("t6", "", time.Hour))
	// Live: this cluster's, not revoked, not expired; by change id.
	if got := tokenIDs(s.LiveTokens(bg, "prod-1", t0, 0)); got != "t1 t2 " {
		t.Errorf("LiveTokens = %s", got)
	}
	if got := tokenIDs(s.LiveTokens(bg, "prod-1", t0, 1)); got != "t1 " {
		t.Errorf("LiveTokens limit = %s", got)
	}
	if _, err := s.Feed(bg, "prod-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Feed before any: %v", err)
	}
	f := store.Feed{Cluster: "prod-3", Seq: 1, KeyID: "k1", IssuedAt: t0, ExpiresAt: t0.Add(5 * time.Minute),
		Envelope: json.RawMessage(`{"payloadType":"f","payload":"e30=","signatures":[]}`), Tokens: json.RawMessage(`[]`)}
	put := func(f store.Feed) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			if err := tx.PutFeed(bg, f); err != nil {
				return err
			}
			got, err := tx.Feed(bg, f.Cluster) // a transaction reads its own write
			if err != nil || got.Seq != f.Seq {
				t.Errorf("tx.Feed = %+v, %v", got, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(f)
	f.Seq, f.Tokens = 2, json.RawMessage(`[{"change_id":"t1"}]`)
	put(f)
	got, err := s.Feed(bg, "prod-3")
	if err != nil || got.Seq != 2 || got.KeyID != "k1" || !got.ExpiresAt.Equal(t0.Add(5*time.Minute)) ||
		!json.Valid(got.Envelope) || !strings.Contains(string(got.Tokens), "t1") {
		t.Fatalf("Feed = %+v, %v", got, err)
	}
	cs, err := s.FeedClusters(bg)
	if err != nil || strings.Join(cs, ",") != "prod-1,prod-2,prod-3" {
		t.Fatalf("FeedClusters = %v, %v", cs, err)
	}
}

func testAttestations(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	if _, err := s.Attestation(bg, "c1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Attestation before any: %v", err)
	}
	idx := int64(41)
	a := store.Attestation{ChangeID: "c1", Digest: "sha256:aa", Backend: "keyless", RekorLogIndex: &idx, RekorUUID: "u1",
		OutcomeSeq: 7, RecordSeq: 8, CreatedAt: t0, Bundle: json.RawMessage(`{"mediaType":"x"}`)}
	// A rolled-back transaction leaves nothing; a committed one is read back, inside the transaction too.
	_ = s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutAttestation(bg, a); err != nil {
			t.Fatal(err)
		}
		return errors.New("roll back")
	})
	if _, err := s.Attestation(bg, "c1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a rolled-back attestation: %v", err)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutAttestation(bg, a); err != nil {
			return err
		}
		got, err := tx.Attestation(bg, "c1")
		if err != nil || got.Digest != "sha256:aa" {
			t.Errorf("tx.Attestation = %+v, %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Attestation(bg, "c1")
	if err != nil || got.Digest != "sha256:aa" || got.Backend != "keyless" || got.RekorLogIndex == nil || *got.RekorLogIndex != 41 ||
		got.RekorUUID != "u1" || got.OutcomeSeq != 7 || got.RecordSeq != 8 || !got.CreatedAt.Equal(t0) || !strings.Contains(string(got.Bundle), "mediaType") {
		t.Fatalf("Attestation = %+v, %v", got, err)
	}
	// No Rekor entry: a nil index reads back nil.
	b := store.Attestation{ChangeID: "c2", Digest: "sha256:bb", Backend: "static", KeyID: "k", OutcomeSeq: 1, RecordSeq: 2,
		CreatedAt: t0, Bundle: json.RawMessage(`{}`)}
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.PutAttestation(bg, b) }); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Attestation(bg, "c2"); err != nil || got.RekorLogIndex != nil || got.KeyID != "k" {
		t.Fatalf("Attestation c2 = %+v, %v", got, err)
	}
}

func testBreakglass(t *testing.T, open Opener) {
	s := open(t, nil)
	t0 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	win := func(id, state string, exp time.Duration) store.Breakglass {
		return store.Breakglass{ID: id, Cluster: "prod-1", Env: "prod", State: state, ExpiresAt: t0.Add(exp),
			Record: json.RawMessage(`{"id":"` + id + `"}`)}
	}
	put := func(bs ...store.Breakglass) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			for _, b := range bs {
				if err := tx.PutBreakglass(bg, b); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	names := func(bs []store.Breakglass, err error) string {
		if err != nil {
			return err.Error()
		}
		out := ""
		for _, b := range bs {
			out += b.ID + " "
		}
		return out
	}
	put(win("bg-2", "open", 2*time.Hour), win("bg-1", "open", time.Hour), win("bg-0", "closed", 0))
	if got := names(s.BreakglassOpen(bg)); got != "bg-1 bg-2 " {
		t.Fatalf("open = %q", got)
	}
	got, err := s.Breakglass(bg, "bg-0")
	if err != nil || got.State != "closed" || got.Cluster != "prod-1" || !got.ExpiresAt.Equal(t0) || !json.Valid(got.Record) {
		t.Fatalf("Breakglass = %+v %v", got, err)
	}
	if _, err := s.Breakglass(bg, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	// closing is an upsert; a rolled-back close leaves the window open
	boom := errors.New("boom")
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutBreakglass(bg, win("bg-1", "closed", time.Hour)); err != nil {
			return err
		}
		if in := names(tx.BreakglassOpen(bg)); in != "bg-2 " {
			t.Errorf("a transaction does not see its own close: %q", in)
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if got := names(s.BreakglassOpen(bg)); got != "bg-1 bg-2 " {
		t.Fatalf("rollback: %q", got)
	}
	put(win("bg-1", "closed", time.Hour))
	if got := names(s.BreakglassOpen(bg)); got != "bg-2 " {
		t.Fatalf("after close: %q", got)
	}
}

// testLedgerCheckpoints: a witnessed checkpoint, once its records are marked, moves the records under it to
// checkpointed and nothing else; one that would shrink or fork the held checkpoint, or that covers records the chain
// lacks, is refused (C-3).
func testLedgerCheckpoints(t *testing.T, open Opener) {
	s := open(t, nil)
	defer s.Close()
	led, ok := s.(store.Ledger)
	if !ok {
		t.Fatal("the store does not implement store.Ledger")
	}
	if _, err := led.LedgerCheckpoint(bg); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a fresh store holds a checkpoint: %v", err)
	}
	for i := 0; i < 5; i++ {
		appendOne(t, s, store.Event{"tool": "t", "i": i})
	}
	root := func(c string) string { return strings.Repeat(c, 64) }
	cp := func(size int64, r string) store.LedgerCheckpoint {
		return store.LedgerCheckpoint{Origin: "o", Size: size, Root: root(r), Note: []byte("note " + r), At: time.Unix(1700000000, 0).UTC()}
	}
	if err := led.PutLedgerCheckpoint(bg, cp(6, "a")); err == nil {
		t.Fatal("a checkpoint over records the chain lacks was accepted")
	}
	// mark drains the records under a checkpoint of size below, two at a time, as the ledger does.
	mark := func(below int64) {
		t.Helper()
		for i := 0; ; i++ {
			n, err := led.MarkCheckpointed(bg, below, 2)
			if err != nil {
				t.Fatal(err)
			}
			if n < 2 {
				return
			}
			if i > 10 {
				t.Fatal("marking does not end")
			}
		}
	}
	if err := led.PutLedgerCheckpoint(bg, cp(3, "a")); err != nil {
		t.Fatal(err)
	}
	mark(3)
	want := []string{store.AssuranceCheckpointed, store.AssuranceCheckpointed, store.AssuranceCheckpointed, store.AssuranceRecorded, store.AssuranceRecorded}
	for i, w := range want {
		if got, err := s.Assurance(bg, int64(i)); err != nil || got != w {
			t.Fatalf("record %d: %q %v, want %q", i, got, err, w)
		}
	}
	held, err := led.LedgerCheckpoint(bg)
	if err != nil || held.Size != 3 || held.Root != root("a") || string(held.Note) != "note a" || held.Origin != "o" || !held.At.Equal(time.Unix(1700000000, 0)) {
		t.Fatalf("%+v %v", held, err)
	}
	if err := led.PutLedgerCheckpoint(bg, cp(2, "b")); !errors.Is(err, store.ErrLedgerRegress) {
		t.Fatalf("a smaller checkpoint: %v", err)
	}
	if err := led.PutLedgerCheckpoint(bg, cp(3, "b")); !errors.Is(err, store.ErrLedgerRegress) {
		t.Fatalf("a forked checkpoint: %v", err)
	}
	if err := led.PutLedgerCheckpoint(bg, cp(3, "a")); err != nil {
		t.Fatalf("the same checkpoint again: %v", err)
	}
	if err := led.PutLedgerCheckpoint(bg, cp(5, "c")); err != nil {
		t.Fatal(err)
	}
	mark(5)
	if n, err := led.MarkCheckpointed(bg, 5, 2); err != nil || n != 0 {
		t.Fatalf("marking again: %d %v, want nothing marked twice", n, err)
	}
	if got, _ := s.Assurance(bg, 4); got != store.AssuranceCheckpointed {
		t.Fatalf("record 4: %q", got)
	}
	// A record written after the checkpoint is recorded-not-checkpointed.
	appendOne(t, s, store.Event{"tool": "t", "i": 5})
	if got, _ := s.Assurance(bg, 5); got != store.AssuranceRecorded {
		t.Fatalf("a new record: %q", got)
	}
	if held, _ := led.LedgerCheckpoint(bg); held.Size != 5 || held.Root != root("c") {
		t.Fatalf("%+v", held)
	}
}

func testPackets(t *testing.T, open Opener) {
	s := open(t, nil)
	if _, err := s.Packet(bg, "pk-none"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no packet: %v", err)
	}
	pk := store.Packet{ID: "pk-0123456789abcdef0123456789abcdef", Digest: strings.Repeat("ab", 32), Meta: json.RawMessage(`{"view":"packet"}`), Bundle: []byte(`{"schema":"x"}`)}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutPacket(bg, pk); err != nil {
			return err
		}
		got, err := tx.Packet(bg, pk.ID)
		if err != nil || string(got.Bundle) != string(pk.Bundle) {
			t.Errorf("a transaction reads its own write: %v %v", got, err)
		}
		return errors.New("roll back")
	}); err == nil {
		t.Fatal("want the rollback error")
	}
	if _, err := s.Packet(bg, pk.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a rolled-back packet is not kept: %v", err)
	}
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.PutPacket(bg, pk) }); err != nil {
		t.Fatal(err)
	}
	got, err := s.Packet(bg, pk.ID)
	if err != nil || got.Digest != pk.Digest || got.Size != int64(len(pk.Bundle)) || string(got.Bundle) != string(pk.Bundle) || got.CreatedAt.IsZero() {
		t.Fatalf("packet: %+v %v", got, err)
	}
	if strings.ReplaceAll(string(got.Meta), " ", "") != `{"view":"packet"}` {
		t.Fatalf("meta: %s", got.Meta)
	}
	// The id is the content's address: a second put leaves the first row.
	other := pk
	other.Bundle = []byte(`{"schema":"y"}`)
	if err := s.Atomic(bg, func(tx store.Tx) error { return tx.PutPacket(bg, other) }); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Packet(bg, pk.ID); string(got.Bundle) != string(pk.Bundle) {
		t.Fatalf("a packet is immutable: %s", got.Bundle)
	}
}

func testTreePeople(t *testing.T, open Opener) {
	s := open(t, nil)
	if _, err := s.TreePeople(bg, "a|b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	put := func(raw string) error {
		return s.Atomic(bg, func(tx store.Tx) error {
			return tx.PutTreePeople(bg, store.TreePeople{Key: "a|b", Record: json.RawMessage(raw)})
		})
	}
	if err := put(`{"proposers":["user:a"]}`); err != nil {
		t.Fatal(err)
	}
	if err := put(`{"proposers":["user:a","user:b"]}`); err != nil { // an upsert
		t.Fatal(err)
	}
	got, err := s.TreePeople(bg, "a|b")
	if err != nil || got.Key != "a|b" || !strings.Contains(string(got.Record), "user:b") {
		t.Fatal(got, err)
	}
	// a rolled-back write leaves the row as it was, and a bad record is refused
	err = s.Atomic(bg, func(tx store.Tx) error {
		if err := tx.PutTreePeople(bg, store.TreePeople{Key: "a|b", Record: json.RawMessage(`{"proposers":[]}`)}); err != nil {
			return err
		}
		return errors.New("roll back")
	})
	if err == nil {
		t.Fatal("no error")
	}
	if got, _ := s.TreePeople(bg, "a|b"); !strings.Contains(string(got.Record), "user:b") {
		t.Fatal("rollback did not hold:", string(got.Record))
	}
	if err := put(`not json`); err == nil {
		t.Fatal("a record that is not JSON was kept")
	}
	// the target's recent records, newest first, cut at the limit, by (target, updated_at)
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for i, k := range []string{"t|1", "t|2", "t|3", "u|1", "t|4"} {
			tg := "t"
			if k == "u|1" {
				tg = "u"
			}
			if err := tx.PutTreePeople(bg, store.TreePeople{Key: k, Target: tg, UpdatedAt: base.Add(time.Duration(i) * time.Hour), HasSource: k != "t|4", Record: json.RawMessage(`{}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keys := func(since time.Time, limit int) string {
		rs, err := s.TreePeopleForTarget(bg, "t", since, limit)
		if err != nil {
			t.Fatal(err)
		}
		var ks []string
		for _, r := range rs {
			ks = append(ks, r.Key)
		}
		return strings.Join(ks, ",")
	}
	if got := keys(base, 10); got != "t|3,t|2,t|1" {
		t.Fatal(got)
	}
	if got := keys(base.Add(time.Hour), 10); got != "t|3,t|2" {
		t.Fatal("since:", got)
	}
	if got := keys(base, 2); got != "t|3,t|2" {
		t.Fatal("limit:", got)
	}
}
