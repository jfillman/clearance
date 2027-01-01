package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/server"
)

// A core signs a statement over a packet only when the packet is what its own chain gives. The packets here are
// genuine ones, as made or edited.

func readJSON(t *testing.T, p string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func writeJSON(t *testing.T, p string, m map[string]any) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// edited publishes the lab's packet with its packet.json changed.
func (l *p3lab) edited(t *testing.T, fn func(m map[string]any)) string {
	t.Helper()
	return l.doctored(t, func(dir string) {
		p := filepath.Join(dir, "packet.json")
		m := readJSON(t, p)
		fn(m)
		writeJSON(t, p, m)
	})
}

// packetOf builds a packet of these scopes from the core's chain and makes it the lab's.
func (l *p3lab) packetOf(t *testing.T, mod func(p *packet.Params)) {
	t.Helper()
	now := time.Date(2026, 11, 9, 6, 0, 0, 0, time.UTC)
	p := packet.Params{From: time.Date(2026, 10, 9, 9, 0, 0, 0, time.UTC), To: now.Add(-6 * time.Hour), Now: now, Version: "test",
		LogKeys: []string{l.vkey}, WitnessPolicy: l.policy}
	mod(&p)
	res, err := packet.Build(context.Background(), l.f.core.Store, p)
	if err != nil {
		t.Fatal(err)
	}
	l.dir = filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(context.Background(), l.dir, res, []string{"json"}, nil); err != nil {
		t.Fatal(err)
	}
	if l.bundle, err = packet.PackDir(l.dir); err != nil {
		t.Fatal(err)
	}
	l.pid = l.bundle.ID
	l.f.do("POST", "/v1/packets", "user:admin", l.bundle.JSON).want(t, 200, "")
}

func (l *p3lab) refusedForTheChain(t *testing.T, pid, want string) {
	t.Helper()
	before := len(l.f.toolRecords(server.ToolStatementIssue))
	a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": pid}))
	if msg := fmt.Sprint(a.body["error"]); a.status != 422 || !strings.Contains(msg, "not the one this core's chain gives") || !strings.Contains(msg, want) {
		t.Errorf("%d %v (want 422 for the chain, with %q)", a.status, a.body, want)
	}
	if n := len(l.f.toolRecords(server.ToolStatementIssue)); n != before {
		t.Errorf("%d statement(s) signed over it", n-before)
	}
}

func noExceptions(m map[string]any) {
	ex := m["exceptions"].(map[string]any)
	ex["rows"] = []any{}
	for _, e := range ex["by_class"].([]any) {
		e.(map[string]any)["count"] = 0
	}
}

func TestNoStatementOverAPacketWhoseExceptionsWereEmptied(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	l.refusedForTheChain(t, l.edited(t, noExceptions), "its exceptions are not what the chain's records give")
	l.issue(t, l.req()) // the genuine one is signed
}

// The period's last records are taken out with all that was counted of them: no seq is missing between the first and the last, and the
// chain is what tells.
func TestNoStatementOverAPacketWhoseLastRecordsWereRemoved(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	pid := l.doctored(t, func(dir string) {
		rp := filepath.Join(dir, "evidence", "records.jsonl")
		raw, err := os.ReadFile(rp)
		if err != nil {
			t.Fatal(err)
		}
		gone, seqs, last := map[string]float64{}, map[float64]bool{}, 0.0
		var keep []string
		for _, ln := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			var r map[string]any
			if err := json.Unmarshal([]byte(ln), &r); err != nil {
				t.Fatal(err)
			}
			if r["tool"] == "observation" || r["tool"] == "assessment" {
				seqs[r["seq"].(float64)] = true
				gone[r["coverage"].(string)]++
				continue
			}
			keep, last = append(keep, ln), r["seq"].(float64)
		}
		n := float64(len(seqs))
		if n != 2 {
			t.Fatalf("%v records to remove", n)
		}
		if err := os.WriteFile(rp, []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		pp := filepath.Join(dir, "evidence", "proofs.json")
		pd, ps := readJSON(t, pp), []any{}
		for _, p := range pd["proofs"].([]any) {
			if !seqs[p.(map[string]any)["seq"].(float64)] {
				ps = append(ps, p)
			}
		}
		pd["proofs"] = ps
		writeJSON(t, pp, pd)

		pk := filepath.Join(dir, "packet.json")
		m := readJSON(t, pk)
		sub := func(o map[string]any, k string, by float64) { o[k] = o[k].(float64) - by }
		ch := m["header"].(map[string]any)["chain"].(map[string]any)
		ch["last_seq"] = last
		sub(ch, "records_carried", n)
		sub(ch, "records_in_window", n)
		cv := m["coverage_statement"].(map[string]any)
		sub(cv, "total_records", n)
		for _, e := range cv["by_coverage"].([]any) {
			em := e.(map[string]any)
			sub(em, "count", gone[em["state"].(string)])
		}
		for _, e := range cv["by_assurance"].([]any) {
			if em := e.(map[string]any); em["state"] == "checkpointed" {
				sub(em, "count", n)
			}
		}
		for _, e := range cv["coverage_by_assurance"].([]any) {
			em := e.(map[string]any)
			sub(em, "checkpointed", gone[em["coverage"].(string)])
			sub(em, "total", gone[em["coverage"].(string)])
		}
		for _, e := range cv["observation_health"].([]any) {
			s := e.(map[string]any)["statement"].(map[string]any)
			s["seen_not_cleared"].(map[string]any)["count"] = 0
			in := s["source_integrity"].(map[string]any)
			for _, k := range []string{"observations", "verified", "verified_by_record", "verified_later", "unverified"} {
				in[k] = 0
			}
		}
		lg := m["verification"].(map[string]any)["ledger"].(map[string]any)
		sub(lg, "records_checkpointed", n)
		sub(lg, "proofs_carried", n)
		noExceptions(m)
		writeJSON(t, pk, m)
	})
	l.refusedForTheChain(t, pid, "is of the packet's period")
}

func TestNoStatementOverAPacketWithABlindScopeDropped(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	l.packetOf(t, func(p *packet.Params) { p.Scopes = []string{p3Scope, "no-collector"} })
	without := func(list any) []any {
		out := []any{}
		for _, e := range list.([]any) {
			if m, ok := e.(map[string]any); e != "no-collector" && (!ok || m["scope"] != "no-collector") {
				out = append(out, e)
			}
		}
		return out
	}
	pid := l.edited(t, func(m map[string]any) {
		cv, h := m["coverage_statement"].(map[string]any), m["header"].(map[string]any)
		cv["observation_health"], cv["degraded_windows"] = without(cv["observation_health"]), without(cv["degraded_windows"])
		h["observation_scopes"] = without(h["observation_scopes"])
		delete(h, "scopes_named")
	})
	// Nothing in the chain names the scope that was dropped, so what is left is the packet an admin gets who does not ask for
	// it. That one is true, and is signed with the scopes it names.
	a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": pid}))
	if a.status != 200 {
		t.Errorf("the packet is the one the chain gives without the scope: %d %v", a.status, a.body)
	}
	// With the scope still in the header it is not that packet.
	half := l.edited(t, func(m map[string]any) {
		cv := m["coverage_statement"].(map[string]any)
		cv["observation_health"] = without(cv["observation_health"])
	})
	if a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": half})); a.status != 422 || !strings.Contains(fmt.Sprint(a.body["error"]), "6. exceptions and observation health are present and match (FAIL)") {
		t.Errorf("a scope of the header has no statement: %d %v (want 422 by check 6)", a.status, a.body)
	}
	l.issue(t, l.req())
}

// A packet of one app says so in its header.
func TestNoStatementOverAPacketThatHidesItsFilter(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	l.packetOf(t, func(p *packet.Params) { p.App = "another-app" })
	pid := l.edited(t, func(m map[string]any) { m["header"].(map[string]any)["filter"] = map[string]any{} })
	if a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": pid})); a.status != 422 || !strings.Contains(fmt.Sprint(a.body["error"]), "5. the counts recompute from the cited records (FAIL)") {
		t.Errorf("the header does not name the filter: %d %v (want 422 by check 5)", a.status, a.body)
	}
	l.issue(t, l.req())
}

// The chain grows between the packet and the statement: publishing a packet writes a record, and the work goes on.
func TestAStatementIsSignedOverAPacketOfAShorterChain(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	for i := range 40 {
		l.f.p2add(t, p2event(fmt.Sprintf("2026-11-10T10:%02d:00Z", i), "deploy.request", "gate-api", map[string]any{"change": p2change(fmt.Sprintf("ch-%016x", 100+i), "gate-api", 1, "holding")}))
	}
	id := l.issue(t, l.req()).ID
	if code, out := l.offline(t, id, []string{"--independent-witness", l.indep(t)}); code != 0 {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestAnIssueThatOutlastsItsRequestIsAnsweredWhenItIsSentAgain(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	restore := server.SetChainCompareWaitForTest(50 * time.Millisecond)
	release := l.f.core.Server.HoldChainComparesForTest()
	for range 2 {
		a := l.f.do("POST", "/v1/statements", "user:admin", l.req())
		if a.status != 503 || !strings.Contains(fmt.Sprint(a.body["error"]), "send the same request again") {
			t.Errorf("%d %v", a.status, a.body)
		}
	}
	release()
	restore()
	l.issue(t, l.req())
}

// A packet whose turn has not come is kept no longer than its request.
func TestAPacketThatWaitsForAnotherIsNotKeptAfterItsRequest(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	l.issue(t, l.req())
	pid := l.edited(t, func(m map[string]any) { m["title"] = "another" })
	srv := l.f.core.Server
	kept := srv.ChainComparesForTest()
	restore := server.SetChainCompareWaitForTest(50 * time.Millisecond)
	release := srv.HoldChainComparesForTest()
	a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": pid}))
	if a.status != 503 || !strings.Contains(fmt.Sprint(a.body["error"]), "send the same request again") {
		t.Errorf("%d %v", a.status, a.body)
	}
	if n := srv.ChainComparesForTest(); n != kept {
		t.Errorf("%d comparisons are held after the request, %d before it", n, kept)
	}
	release()
	restore()
	l.issue(t, l.req(map[string]any{"packet": pid}))
	if n := srv.ChainComparesForTest(); n != kept+1 {
		t.Errorf("%d comparisons are held after the answer, want %d", n, kept+1)
	}
}

// A chain that cannot be read says nothing of the packet: no statement, no refusal that lasts.
func TestAChainThatCannotBeReadIsNotHeldAgainstThePacket(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	l.f.core.Server.StartStatements()
	l.issue(t, l.req(map[string]any{"scope": "first"})) // the index is warm; this answer is for the packet below's twin
	pid := l.edited(t, func(m map[string]any) { m["title"] = "another" })
	l.f.core.Server.FailRecordsAfterForTest(0)
	if a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": pid})); a.status != 503 {
		t.Errorf("%d %v", a.status, a.body)
	}
	l.f.core.Server.HealReadsForTest()
	l.issue(t, l.req(map[string]any{"packet": pid}))
}

// changeRow is the row of the change id in a packet's packet.json.
func changeRow(t *testing.T, m map[string]any, id string) map[string]any {
	t.Helper()
	for _, c := range m["changes"].([]any) {
		if row := c.(map[string]any); row["id"] == id {
			return row
		}
	}
	t.Fatalf("the packet has no change %s", id)
	return nil
}

// Releases differ in which deploy.request a change's request_seq names when GitHub asked about it after its registration. No
// statement says it, so a packet with either is signed.
func TestAStatementIsSignedWhicheverRequestAChangeNames(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true, asked: true})
	id := fmt.Sprintf("ch-%016x", 5)
	var seqs []int64
	for _, r := range l.f.toolRecords("deploy.request") {
		if c, _ := r["change"].(map[string]any); c["id"] == id {
			n, err := r["seq"].(json.Number).Int64()
			if err != nil {
				t.Fatal(err)
			}
			seqs = append(seqs, n)
		}
	}
	if len(seqs) != 2 {
		t.Fatalf("the change has the requests %v, want its registration and one that GitHub asked", seqs)
	}
	for _, seq := range seqs {
		pid := l.edited(t, func(m map[string]any) { changeRow(t, m, id)["request_seq"] = seq })
		l.issue(t, l.req(map[string]any{"packet": pid}))
	}
}

// Which record cleared a change is part of what a statement counts, so a packet that reads it in another way is not signed.
func TestNoStatementOverAPacketThatReadsAClearanceInAnotherWay(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	pid := l.edited(t, func(m map[string]any) {
		row := changeRow(t, m, fmt.Sprintf("ch-%016x", 5))
		row["clear_seq"] = row["request_seq"]
	})
	l.refusedForTheChain(t, pid, "its changes are not what the chain's records give")
}
