package packet_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/verify"
)

// What a packet carries is complete between its two ends, and the verifier holds it to that. These tests take something out
// of a genuine packet and make the other figures fit, so that the check they are about is the one that fails.

// dropRecords takes records out of records.jsonl and their proofs out of proofs.json.
func dropRecords(t *testing.T, dir string, drop ...int64) {
	t.Helper()
	gone := map[int64]bool{}
	for _, s := range drop {
		gone[s] = true
	}
	var keep []string
	n := 0
	for _, ln := range strings.Split(strings.TrimRight(string(rd(t, dir, packet.FileRecords)), "\n"), "\n") {
		var r struct{ Seq int64 }
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			t.Fatal(err)
		}
		if gone[r.Seq] {
			n++
			continue
		}
		keep = append(keep, ln)
	}
	if n != len(drop) {
		t.Fatalf("%d of the records %v are in the packet", n, drop)
	}
	wr(t, dir, packet.FileRecords, []byte(strings.Join(keep, "\n")+"\n"))
	editJSON(t, dir, packet.FileProofs, func(m map[string]any) {
		ps := []any{}
		for _, p := range m["proofs"].([]any) {
			if s, _ := p.(map[string]any)["seq"].(json.Number).Int64(); !gone[s] {
				ps = append(ps, p)
			}
		}
		m["proofs"] = ps
	})
}

var figure = regexp.MustCompile(`^(.*): the packet says (.*), the records give (.*)$`)

// refit writes into packet.json the figures the verifier says the records give, until it has no more of them to tell.
func refit(t *testing.T, dir string, o verify.Options) *verify.Report {
	t.Helper()
	asJSON := func(s string) any {
		var v any
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			return s
		}
		return v
	}
	count := func(list any, key, name, field string, v any) {
		for _, e := range list.([]any) {
			if m := e.(map[string]any); m[key] == name {
				m[field] = v
			}
		}
	}
	for range 6 {
		rewriteManifest(t, dir)
		rep := verify.Verify(dir, o)
		n := 0
		editJSON(t, dir, "packet.json", func(m map[string]any) {
			ch := m["header"].(map[string]any)["chain"].(map[string]any)
			cv := m["coverage_statement"].(map[string]any)
			lg := m["verification"].(map[string]any)["ledger"].(map[string]any)
			plain := map[string]func(any){}
			for what, at := range map[string][2]any{
				"header: records carried": {ch, "records_carried"}, "header: records in the window": {ch, "records_in_window"},
				"header: first seq in the window": {ch, "first_seq"}, "header: last seq in the window": {ch, "last_seq"},
				"coverage: total records": {cv, "total_records"},
				"window_verified":         {cv, "window_verified"},
				"verification: carried records under the checkpoint": {lg, "records_checkpointed"},
				"verification: carried records after the checkpoint": {lg, "records_not_checkpointed"},
				"verification: proofs carried":                       {lg, "proofs_carried"},
			} {
				plain[what] = func(v any) { at[0].(map[string]any)[at[1].(string)] = v }
			}
			for _, c := range rep.Checks {
				for _, f := range c.Findings {
					x := figure.FindStringSubmatch(f)
					if c.Status != verify.Fail || x == nil {
						continue
					}
					what, v := x[1], asJSON(x[3])
					n++
					if set := plain[what]; set != nil {
						set(v)
						continue
					}
					if s, ok := strings.CutPrefix(what, "coverage: records "); ok {
						count(cv["by_coverage"], "state", s, "count", v)
						count(cv["by_assurance"], "state", s, "count", v)
					}
					if s, ok := strings.CutPrefix(what, "coverage x assurance: "); ok {
						p := strings.Fields(s)
						count(cv["coverage_by_assurance"], "coverage", p[0], strings.ReplaceAll(p[1], "-", "_"), v)
					}
					if s, ok := strings.CutPrefix(what, "scope "); ok {
						scope, what, _ := strings.Cut(s, ", ")
						for _, e := range cv["observation_health"].([]any) {
							if e.(map[string]any)["scope"] != scope {
								continue
							}
							st := e.(map[string]any)["statement"].(map[string]any)
							in := st["source_integrity"].(map[string]any)
							switch what {
							case "clean":
								st["clean"] = v
							case "seen, not cleared":
								st["seen_not_cleared"].(map[string]any)["count"] = v
							case "cleared and verified":
								st["cleared_and_verified"].(map[string]any)["count"] = v
							case "observations counted for source integrity":
								in["observations"] = v
							case "observations with a verified source":
								in["verified"] = v
							case "observations verified by a later record":
								in["verified_later"] = v
							}
						}
					}
				}
			}
		})
		if n == 0 {
			break
		}
	}
	rewriteManifest(t, dir)
	return verify.Verify(dir, o)
}

func packetsChain(t *testing.T, dir string) packet.ChainRef {
	t.Helper()
	var pk struct {
		Header packet.Header `json:"header"`
	}
	if err := json.Unmarshal(rd(t, dir, "packet.json"), &pk); err != nil {
		t.Fatal(err)
	}
	return pk.Header.Chain
}

func TestVerifyARecordTakenOutOfTheWindowIsNamed(t *testing.T) {
	lp := buildLabPacket(t, true)
	o2 := lp.seqs["obs2"]
	for name, tc := range map[string]struct {
		drop []int64
		want string
	}{
		"one":               {[]int64{lp.seqs["untraced"]}, fmt.Sprintf("seq %d is not in the packet", lp.seqs["untraced"])},
		"three in a row":    {[]int64{o2, o2 + 1, o2 + 2}, fmt.Sprintf("seq %d to %d are not in the packet", o2, o2+2)},
		"two in two places": {[]int64{lp.seqs["refused"], o2}, fmt.Sprintf("seq %d is not in the packet", o2)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := copyDir(t, lp.dir)
			dropRecords(t, dir, tc.drop...)
			rep := refit(t, dir, lp.opts(""))
			wantFail(t, rep, "records: hashes and chain links", tc.want)
			for _, c := range rep.Checks {
				if c.Status == verify.Fail && !strings.HasPrefix(c.Name, "records:") {
					t.Errorf("the figures were not made to fit, so this shows nothing: %s %v", c.Name, c.Findings)
				}
			}
		})
	}
}

// A record taken off an end leaves no gap. The verifier cannot see that, and says how much of the chain is not in the packet.
func TestVerifySaysHowManyRecordsLieOutsideTheWindow(t *testing.T) {
	lp := buildLabPacket(t, true)
	c := packetsChain(t, lp.dir)
	says := func(rep *verify.Report, first, last, before, after int64) {
		t.Helper()
		want := fmt.Sprintf("run from seq %d to seq %d. The chain has %d records before the first and %d after the last", first, last, before, after)
		if !strings.Contains(render(rep), want) {
			t.Errorf("no %q in\n%s", want, render(rep))
		}
	}
	says(verify.Verify(lp.dir, lp.opts("")), c.FirstSeq, c.LastSeq, c.FirstSeq, c.Count-1-c.LastSeq)

	dir := copyDir(t, lp.dir)
	dropRecords(t, dir, c.LastSeq)
	rep := refit(t, dir, lp.opts(""))
	says(rep, c.FirstSeq, c.LastSeq-1, c.FirstSeq, c.Count-c.LastSeq)
	if strings.Contains(render(rep), "gap") || rep.ExitCode() != 0 {
		t.Logf("exit %d: a cut end is caught now; the docs say it is not", rep.ExitCode())
	}

	// A chain made shorter to hide the cut is not the one the checkpoint is of.
	editJSON(t, dir, "packet.json", func(m map[string]any) {
		m["header"].(map[string]any)["chain"].(map[string]any)["count"] = json.Number(i64(c.LastSeq))
	})
	rewriteManifest(t, dir)
	wantFail(t, verify.Verify(dir, lp.opts("")), "packet.json agrees with the checkpoint", fmt.Sprintf("the chain had %d records", c.LastSeq))
}

// dropScope takes the scope's statement, and what else names it when all is true, out of packet.json.
func dropScope(m map[string]any, scope string, all bool) {
	without := func(l any, name func(any) any) []any {
		out := []any{}
		for _, e := range l.([]any) {
			if name(e) != scope {
				out = append(out, e)
			}
		}
		return out
	}
	member := func(e any) any { return e.(map[string]any)["scope"] }
	cv := m["coverage_statement"].(map[string]any)
	cv["observation_health"] = without(cv["observation_health"], member)
	if all {
		cv["degraded_windows"] = without(cv["degraded_windows"], member)
		h := m["header"].(map[string]any)
		h["observation_scopes"] = without(h["observation_scopes"], func(e any) any { return e })
	}
}

func TestVerifyAScopeLeftOutIsNamed(t *testing.T) {
	lp := buildLabPacket(t, true)
	const scope, statements = "k8s-prod", "each scope's coverage statement"
	edited := func(fn func(m map[string]any)) *verify.Report {
		dir := copyDir(t, lp.dir)
		editJSON(t, dir, "packet.json", func(m map[string]any) {
			delete(m["header"].(map[string]any), "scopes_named") // the lab's packet is asked for with the names of its scopes
			fn(m)
		})
		rewriteManifest(t, dir)
		return verify.Verify(dir, lp.opts(""))
	}
	wantFail(t, edited(func(m map[string]any) { dropScope(m, scope, false) }), statements, "scope "+scope, "the header lists it")
	wantFail(t, edited(func(m map[string]any) { dropScope(m, scope, true) }), statements, "scope "+scope, "the carried records observe it")
	wantFail(t, edited(func(m map[string]any) {
		h := m["header"].(map[string]any)
		h["observation_scopes"] = []any{"aws-111"}
	}), statements, "scope "+scope, "the header lists it 0 time(s)")
	wantFail(t, edited(func(m map[string]any) {
		m["coverage_statement"].(map[string]any)["window_verified"] = true
	}), statements, "window_verified: the packet says true, the records give false")

	// A packet that was asked for named scopes may leave one out. It says so, and names what its records also observe.
	rep := edited(func(m map[string]any) {
		dropScope(m, scope, true)
		m["header"].(map[string]any)["scopes_named"] = true
	})
	if out := render(rep); !strings.Contains(out, "was asked for named scopes") || !strings.Contains(out, "also observe "+scope) {
		t.Errorf("the scope is left out and the report does not say so:\n%s", out)
	}
}

// Every kind of packet the builder makes passes the same checks.
func TestVerifyGenuinePacketsLeaveNothingOut(t *testing.T) {
	st, _ := labChain(t)
	vkey, policy := witnessedLab(t, st)
	for name, mod := range map[string]func(p *packet.Params){
		"every scope":           func(*packet.Params) {},
		"one scope":             func(p *packet.Params) { p.Scopes = []string{"aws-111"} },
		"a scope asked twice":   func(p *packet.Params) { p.Scopes = []string{"aws-111", "aws-111"} },
		"a scope never seen":    func(p *packet.Params) { p.Scopes = []string{"aws-111", "ghost"} },
		"one app":               func(p *packet.Params) { p.App = "network" },
		"a short window":        func(p *packet.Params) { p.From, p.To = p.From.AddDate(0, 0, 2), p.From.AddDate(0, 0, 12) },
		"a window with nothing": func(p *packet.Params) { p.From, p.To = p.From.AddDate(0, 0, -20), p.From.AddDate(0, 0, -10) },
		"a freeze":              func(p *packet.Params) { p.View = packet.ViewFreeze },
		"an incident":           func(p *packet.Params) { p.View = packet.ViewIncident },
	} {
		t.Run(name, func(t *testing.T) {
			p := params(t)
			p.LogKeys, p.WitnessPolicy = []string{vkey}, policy
			mod(&p)
			res, err := packet.Build(bg, st, p)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir() + "/packet"
			if _, err := packet.Write(bg, dir, res, []string{"json"}, nil); err != nil {
				t.Fatal(err)
			}
			rep := verify.Verify(dir, verify.Options{LogKeys: []byte(vkey + "\n"), WitnessPolicy: policy})
			for _, c := range rep.Checks {
				// A packet with no record has nothing to prove: its records and proofs are reported missing.
				none := name == "a window with nothing" && (strings.HasPrefix(c.Name, "records:") || strings.HasPrefix(c.Name, "ledger: inclusion"))
				if c.Status == verify.Fail && !none {
					t.Errorf("%s: %s %v", c.Name, c.Detail, c.Findings)
				}
			}
		})
	}
}
