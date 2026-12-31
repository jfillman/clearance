package verify_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/sampling"
	"github.com/jfillman/clearance/internal/verify"
)

// sampleLab is a lab packet whose records are clearing records of five changes (four cleared, one not), and a sample of it drawn
// by the public rule, with the packet.sample record the core would have written.
type sampleLab struct {
	*lab
	doc  sampling.Document
	rec  []byte // the packet.sample record, as served
	file string
}

func newSampleLab(t *testing.T, stratify string) *sampleLab {
	return newSampleLabOf(t, stratify, "")
}

// newSampleLabOf is the lab whose clear records say the change is in this state, or say none.
func newSampleLabOf(t *testing.T, stratify, state string) *sampleLab {
	t.Helper()
	l := newLab(t, labOpts{cosign: true,
		mutRecords: func(rs []map[string]any) {
			for i, r := range rs {
				r["tool"] = "deploy.clear"
				r["change"] = map[string]any{"id": "ch-" + string(rune('a'+i)), "app": "web", "env": "prod", "cluster": "c1"}
				if state != "" {
					r["change"].(map[string]any)["state"] = state
				}
			}
		},
		mutPacket: func(p map[string]any) {
			var ch []any
			for i, id := range []string{"ch-a", "ch-b", "ch-c", "ch-d"} {
				ch = append(ch, map[string]any{"id": id, "app": "web", "env": "prod", "tier": 1 + i%2, "state": "cleared", "first_ts": "2026-10-1" + string(rune('0'+i)) + "T08:00:00Z", "clear_seq": i, "clear_verified": true})
			}
			ch = append(ch, map[string]any{"id": "ch-e", "app": "web", "env": "prod", "tier": 1, "state": "open", "first_ts": "2026-10-20T08:00:00Z"})
			p["changes"] = ch
		}})
	s := &sampleLab{lab: l}
	var changes []sampling.Change
	var pk struct {
		Changes []sampling.Change `json:"changes"`
	}
	if err := json.Unmarshal(l.files["packet.json"], &pk); err != nil {
		t.Fatal(err)
	}
	changes = pk.Changes
	rows, err := sampling.Population(changes, func(seq int64) bool { return seq < int64(l.size) })
	if err != nil {
		t.Fatal(err)
	}
	popSHA, _ := sampling.PopulationSHA256(rows)
	all, cleared, eligible := sampling.Counts(rows)
	digest := sha(l.files["MANIFEST.json"])
	const seed, n = "audit-2026", 2
	eff := sampling.EffectiveSeed(digest, seed)
	seqs, strata, err := sampling.Select(rows, eff, n, stratify)
	if err != nil {
		t.Fatal(err)
	}
	var pd struct {
		Proofs []sampling.Proof `json:"proofs"`
	}
	_ = json.Unmarshal(l.files["evidence/proofs.json"], &pd)
	lines := strings.Split(strings.TrimRight(string(l.files["evidence/records.jsonl"]), "\n"), "\n")
	byChange := map[int64]sampling.Row{}
	for _, r := range rows {
		if r.ClearSeq != nil {
			byChange[*r.ClearSeq] = r
		}
	}
	var sel []sampling.Item
	for _, sq := range seqs {
		r := byChange[sq]
		sel = append(sel, sampling.Item{Change: r.Change, Seq: sq, Tier: r.Tier, Month: r.Month, Record: json.RawMessage(lines[sq]), Proof: pd.Proofs[sq]})
	}
	d := sampling.Document{Schema: sampling.Schema, Method: sampling.Method,
		Packet:   sampling.PacketRef{ID: "pk-" + digest[:32], Digest: digest, From: labFrom, To: labTo},
		Delivery: "dl-1", Recipient: "firm", Params: sampling.Params{N: n, Seed: seed, Stratify: stratify}, EffectiveSeed: hex.EncodeToString(eff),
		Checkpoint: sampling.Checkpoint{Origin: labOrigin, Size: int64(l.size), Root: hex.EncodeToString(l.root), Note: string(l.cpRaw), LogKeys: string(l.vkeys), WitnessPolicy: string(l.policy)},
		Population: sampling.PopulationDoc{Count: all, Cleared: cleared, Eligible: eligible, SHA256: popSHA, ClearedExcluded: sampling.ClearedExcluded(rows), Changes: rows},
		Strata:     strata, Selected: sel}
	s.doc = d
	var seqAny []any
	for _, q := range seqs {
		seqAny = append(seqAny, q)
	}
	rec := map[string]any{"seq": int64(len(lines)), "ts": "2026-11-03T00:00:00Z", "tool": "packet.sample", "decision": "allow", "prev_hash": l.hashes[len(l.hashes)-1],
		"packet": map[string]any{"id": d.Packet.ID}, "delivery": map[string]any{"id": d.Delivery, "recipient": d.Recipient},
		"sample": map[string]any{"method": d.Method, "population_sha256": popSHA, "effective_seed": d.EffectiveSeed, "seed": seed, "stratify": stratify, "n": int64(n), "selected": seqAny}}
	cb, err := canon.Canonical(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec["hash"] = sha(cb)
	s.rec, _ = json.Marshal(rec)
	s.doc.Recorded = &sampling.Recorded{Seq: int64(len(lines)), Hash: rec["hash"].(string), Record: s.rec}
	s.file = s.writeDoc(s.doc)
	return s
}

func (s *sampleLab) writeDoc(d sampling.Document) string {
	b, err := json.Marshal(d)
	if err != nil {
		s.t.Fatal(err)
	}
	p := filepath.Join(s.t.TempDir(), "sample.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		s.t.Fatal(err)
	}
	return p
}

func (s *sampleLab) opts2() verify.Options {
	o := s.opts()
	o.SampleRecord, o.SampleRecordSrc = s.rec, "record.json"
	return o
}

func TestSampleVerifiesAgainstThePacketAndTheCoresRecord(t *testing.T) {
	for _, strat := range []string{sampling.StratifyNone, sampling.StratifyTierMonth} {
		t.Run(strat, func(t *testing.T) {
			s := newSampleLab(t, strat)
			rep := verify.VerifySample(s.file, s.dir, s.opts2())
			for _, c := range rep.Checks {
				if c.Status != verify.Pass {
					t.Errorf("%s: %s (%s; %v)", c.Name, c.Status, c.Detail, c.Findings)
				}
			}
			if rep.ExitCode() != 0 || len(rep.Checks) < 8 {
				t.Fatalf("exit %d, %d checks", rep.ExitCode(), len(rep.Checks))
			}
		})
	}
}

// A sampled record that was one approval of a change that still waited is noted, by change, and the sample verifies as it did.
func TestSampleNotesARecordThatWasOneApproval(t *testing.T) {
	for state, want := range map[string]int{"": 0, "cleared": 0, "holding": 2} {
		t.Run("state "+state, func(t *testing.T) {
			s := newSampleLabOf(t, sampling.StratifyNone, state)
			rep := verify.VerifySample(s.file, s.dir, s.opts2())
			wantStatus(t, rep, "sample: the selection", verify.Pass)
			if rep.ExitCode() != 0 {
				t.Errorf("exit %d", rep.ExitCode())
			}
			var out strings.Builder
			rep.Write(&out)
			if n := strings.Count(out.String(), "was one approval of the change"); n != want {
				t.Errorf("%d notes, want %d:\n%s", n, want, out.String())
			}
			if strings.Contains(out.String(), "each the clearing record") != (want == 0) {
				t.Errorf("the check says of the records:\n%s", out.String())
			}
			for _, it := range s.doc.Selected {
				if note := fmt.Sprintf("change %s: record %d was one approval", it.Change, it.Seq); strings.Contains(out.String(), note) != (want > 0) {
					t.Errorf("%q: want it %v", note, want > 0)
				}
			}
		})
	}
}

func TestSampleWithoutThePacketOrTheCoresRecordIsNotAPass(t *testing.T) {
	s := newSampleLab(t, sampling.StratifyNone)
	rep := verify.VerifySample(s.file, "", s.opts())
	wantStatus(t, rep, "sample: against the packet", verify.NotChecked)
	wantStatus(t, rep, "sample: the core's packet.sample record", verify.NotChecked)
	if rep.ExitCode() != 2 || rep.Failed() {
		t.Fatalf("exit %d", rep.ExitCode())
	}
	// With no keys supplied the sample's own copies are used and said to be.
	rep = verify.VerifySample(s.file, s.dir, verify.Options{SampleRecord: s.rec})
	wantStatus(t, rep, "ledger: checkpoint signed by the log", verify.SelfVouched)
	var out strings.Builder
	rep.Write(&out)
	if !strings.Contains(out.String(), "TAKEN FROM THE SAMPLE") {
		t.Fatalf("%s", out.String())
	}
}

func TestSampleRejectsATamperedDocument(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check string
		mut   func(s *sampleLab, d *sampling.Document)
	}{
		{"another schema", "sample: document", func(s *sampleLab, d *sampling.Document) { d.Schema = "x" }},
		{"a packet id not from the digest", "sample: document", func(s *sampleLab, d *sampling.Document) { d.Packet.ID = "pk-" + strings.Repeat("0", 32) }},
		{"no sampling record", "sample: document", func(s *sampleLab, d *sampling.Document) { d.Recorded = nil }},
		{"a sampled record altered", "sample: records hash", func(s *sampleLab, d *sampling.Document) {
			d.Selected[0].Record = json.RawMessage(strings.Replace(string(d.Selected[0].Record), `"allow"`, `"deny"`, 1))
		}},
		{"a record under another seq", "sample: records hash", func(s *sampleLab, d *sampling.Document) { d.Selected[0].Seq = 3 }},
		{"a record sampled twice", "sample: records hash", func(s *sampleLab, d *sampling.Document) { d.Selected[1] = d.Selected[0] }},
		{"a line that is no record", "sample: records hash", func(s *sampleLab, d *sampling.Document) { d.Selected[0].Record = json.RawMessage(`{"seq":1}`) }},
		{"no records", "sample: records hash", func(s *sampleLab, d *sampling.Document) { d.Selected = nil }},
		{"a proof that does not verify", "ledger: inclusion proofs", func(s *sampleLab, d *sampling.Document) {
			d.Selected[0].Proof.Path = []string{strings.Repeat("22", 32)}
		}},
		{"a population count", "sample: the population", func(s *sampleLab, d *sampling.Document) { d.Population.Eligible++ }},
		{"a population digest", "sample: the population", func(s *sampleLab, d *sampling.Document) { d.Population.SHA256 = strings.Repeat("0", 64) }},
		{"excluded counts", "sample: the population", func(s *sampleLab, d *sampling.Document) {
			d.Population.ClearedExcluded = map[string]int{"no-inclusion-proof": 3}
		}},
		{"rows out of order", "sample: the population", func(s *sampleLab, d *sampling.Document) {
			r := d.Population.Changes
			r[0], r[1] = r[1], r[0]
		}},
		{"a row eligible with no month", "sample: the population", func(s *sampleLab, d *sampling.Document) { d.Population.Changes[0].Month = "" }},
		{"a row excluded for no reason", "sample: the population", func(s *sampleLab, d *sampling.Document) { d.Population.Changes[4].Excluded = "because" }},
		{"a row past the checkpoint", "sample: the population", func(s *sampleLab, d *sampling.Document) {
			q := int64(9)
			d.Population.Changes[0].ClearSeq = &q
		}},
		{"a missing seed", "sample: the selection", func(s *sampleLab, d *sampling.Document) { d.Params.Seed = "" }},
		{"an effective seed that is not derived", "sample: the selection", func(s *sampleLab, d *sampling.Document) { d.EffectiveSeed = strings.Repeat("0", 64) }},
		{"an n that is not the records carried", "sample: the selection", func(s *sampleLab, d *sampling.Document) { d.Params.N = 3 }},
		{"a selection the rule does not draw", "sample: the selection", func(s *sampleLab, d *sampling.Document) {
			d.Selected[0], d.Selected[1] = d.Selected[1], d.Selected[0]
		}},
		{"other strata", "sample: the selection", func(s *sampleLab, d *sampling.Document) { d.Strata = []sampling.Stratum{{Tier: nil, Month: "x"}} }},
		{"a different checkpoint than the packet's", "sample: against the packet", func(s *sampleLab, d *sampling.Document) { d.Checkpoint.Size++ }},
		{"a packet digest that is not the packet's", "sample: against the packet", func(s *sampleLab, d *sampling.Document) {
			d.Packet.Digest = strings.Repeat("a", 64)
			d.Packet.ID = "pk-" + strings.Repeat("a", 32)
		}},
		{"a record written before the packet", "sample: against the packet", func(s *sampleLab, d *sampling.Document) { d.Recorded.Seq = 1 }},
		{"a population that is not the packet's", "sample: against the packet", func(s *sampleLab, d *sampling.Document) {
			d.Population.Changes[4].Tier = nil
		}},
		{"a sampling record of another draw", "sample: the core's packet.sample record", func(s *sampleLab, d *sampling.Document) {
			d.Recorded.Record = json.RawMessage(strings.Replace(string(d.Recorded.Record), "audit-2026", "other", 1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSampleLab(t, sampling.StratifyNone)
			d := s.doc
			// Deep copy through JSON so a mutation does not reach the shared slices.
			raw, _ := json.Marshal(d)
			_ = json.Unmarshal(raw, &d)
			tc.mut(s, &d)
			rep := verify.VerifySample(s.writeDoc(d), s.dir, s.opts2())
			c := mustCheck(t, rep, tc.check)
			if c.Status != verify.Fail && !(tc.check == "sample: document") {
				t.Fatalf("%s is %s (%s; %v)", c.Name, c.Status, c.Detail, c.Findings)
			}
			if rep.ExitCode() != 1 {
				t.Fatalf("exit %d", rep.ExitCode())
			}
		})
	}
}

func TestSampleRecordSuppliedByTheUserMustMatch(t *testing.T) {
	s := newSampleLab(t, sampling.StratifyNone)
	o := s.opts2()
	o.SampleRecord = []byte(strings.Replace(string(s.rec), "audit-2026", "other", 1))
	c := wantStatus(t, verify.VerifySample(s.file, s.dir, o), "sample: the core's packet.sample record", verify.Fail)
	if !anyFinding(c, "does not hash") && !anyFinding(c, "supplied is not the record") {
		t.Fatalf("%v", c.Findings)
	}
	o.SampleRecord = []byte("junk")
	wantStatus(t, verify.VerifySample(s.file, s.dir, o), "sample: the core's packet.sample record", verify.Fail)
}

func TestSampleFileFailures(t *testing.T) {
	dir := t.TempDir()
	if rep := verify.VerifySample(filepath.Join(dir, "nope.json"), "", verify.Options{}); rep.ExitCode() != 1 {
		t.Fatalf("exit %d", rep.ExitCode())
	}
	for _, body := range []string{"not json", `{} {}`, `{"schema":"x"}`} {
		p := filepath.Join(dir, "s.json")
		_ = os.WriteFile(p, []byte(body), 0o644)
		rep := verify.VerifySample(p, "", verify.Options{})
		if rep.ExitCode() != 1 || len(rep.Checks) != 1 {
			t.Fatalf("%q: exit %d, %d checks", body, rep.ExitCode(), len(rep.Checks))
		}
	}
	// A packet directory that is not a packet.
	s := newSampleLab(t, sampling.StratifyNone)
	wantStatus(t, verify.VerifySample(s.file, t.TempDir(), s.opts2()), "sample: against the packet", verify.Fail)
}

func TestMainSample(t *testing.T) {
	s := newSampleLab(t, sampling.StratifyNone)
	dir := t.TempDir()
	w := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, b, 0o644)
		return p
	}
	code, out, _ := run("--sample", s.file, "--packet", s.dir, "--log-keys", w("k", s.vkeys), "--witness-policy", w("p", s.policy), "--sample-record", w("r", s.rec))
	if code != 0 || !strings.Contains(out, "VERIFIED") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _, _ = run("--sample", s.file); code != 2 {
		t.Fatalf("a sample alone: exit %d", code)
	}
	for name, args := range map[string][]string{
		"a missing log keys file": {"--sample", s.file, "--log-keys", filepath.Join(dir, "nope")},
		"a packet that is no dir": {"--sample", s.file, "--packet", s.file},
	} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}
