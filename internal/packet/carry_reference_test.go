package packet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/store"
)

// heldChain is a chain held whole, for the tests that need to know every record.
type heldChain struct {
	recs []Record
	cp   *store.LedgerCheckpoint
}

func (c heldChain) Records(_ context.Context, from int64, limit int) ([]store.Record, error) {
	at := min(from, int64(len(c.recs)))
	return c.recs[at:min(at+int64(limit), int64(len(c.recs)))], nil
}

func (heldChain) Attestation(context.Context, string) (store.Attestation, error) {
	return store.Attestation{}, store.ErrNotFound
}

func (c heldChain) LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error) {
	if c.cp == nil {
		return store.LedgerCheckpoint{}, store.ErrNotFound
	}
	return *c.cp, nil
}

var (
	refCore     = evidence.Core("test")
	refProvider = evidence.Writer{Provider: evidence.Provider{Name: "made-up-provider", Version: "1"}, Verified: evidence.ProviderVerified}
	refStart    = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
)

type refStep struct {
	w  evidence.Writer
	ev map[string]any
}

func refEvent(tool string, at time.Time, more map[string]any) map[string]any {
	ev := map[string]any{"ts": evidence.ISO(at), "tool": tool, "boundary": "deployment", "decision": "allow",
		"args_sha256": strings.Repeat("0", 64), "result": tool}
	maps.Copy(ev, more)
	return ev
}

// seal makes the chain, with a checkpoint of all of it.
func seal(t testing.TB, steps []refStep) heldChain {
	t.Helper()
	var c heldChain
	var hashes [][]byte
	head := evidence.Start
	for i, s := range steps {
		r, _, err := evidence.Seal(head, s.ev, s.w)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		head = evidence.Checkpoint{Count: head.Count + 1, Head: str(r, "hash")}
		h, _ := hex.DecodeString(head.Head)
		c.recs, hashes = append(c.recs, r), append(hashes, h)
	}
	root, err := ledger.NewTree(hashes).Root(head.Count)
	if err != nil {
		t.Fatal(err)
	}
	c.cp = &store.LedgerCheckpoint{Origin: "made-up-log", Size: head.Count, Root: hex.EncodeToString(root), Note: []byte("made up\n")}
	return c
}

// randomSteps is a chain of every kind of record whose place in a packet depends on others, with times out of order
// around a window of [refStart, refStart+1h).
func randomSteps(rng *rand.Rand) []refStep {
	var out []refStep
	n := 5 + rng.IntN(90)
	for i := range n {
		at := refStart.Add(time.Duration(i*120/n-30) * time.Minute)
		if rng.IntN(3) == 0 {
			at = at.Add(time.Duration(rng.IntN(120)-60) * time.Minute)
		}
		scope := []string{"scope-a", "scope-a", "scope-b"}[rng.IntN(3)]
		change := map[string]any{"id": fmt.Sprintf("ch-%016x", rng.IntN(3)), "app": "app-one", "env": "prod"}
		about := map[string]any{"seq": json.Number(fmt.Sprint(rng.IntN(n)))}
		if i > 0 && rng.IntN(4) > 0 {
			about["seq"] = json.Number(fmt.Sprint(max(0, i-1-rng.IntN(8))))
		}
		seen := map[string]any{"scope": scope, "coverage": evidence.CoverageObservedNotAttributed}
		add := func(w evidence.Writer, tool string, more ...map[string]any) {
			ev := refEvent(tool, at, nil)
			for _, m := range more {
				maps.Copy(ev, m)
			}
			out = append(out, refStep{w, ev})
		}
		switch k := rng.IntN(20); {
		case k < 8:
			w := refProvider
			if rng.IntN(3) == 0 {
				w = refCore
			}
			h := map[string]any{"state": observe.HealthStates[rng.IntN(3)], "interval_seconds": json.Number("600"), "checks": []any{}}
			add(w, evidence.KindHealth, seen, map[string]any{"source": map[string]any{"name": []string{"trail", "config"}[rng.IntN(2)]}, "health": h})
		case k < 11:
			add(refProvider, evidence.KindObservation, seen, map[string]any{"source": map[string]any{"name": "trail", "event_id": fmt.Sprint(i)},
				"action": map[string]any{"api": "made-up"}, "resource": map[string]any{"kind": "Bucket", "name": "x"}, "actor": map[string]any{"subject": "made-up"}})
		case k < 12:
			add(refProvider, evidence.KindAssessment, seen, map[string]any{"about": about})
		case k < 13:
			add(refProvider, evidence.KindResolution, seen, map[string]any{"about": about, "resolution": map[string]any{"state": "reverted"}})
		case k < 14:
			add(refProvider, evidence.KindVerification, seen, map[string]any{"about": about})
		case k < 15:
			switch i % 3 { // a clear that ended the wait, one of an approval that did not, and one that does not say
			case 0:
				change["state"] = "cleared"
			case 1:
				change["state"] = "holding"
			}
			add(refCore, "deploy.clear", map[string]any{"change": change})
		case k < 16:
			add(refCore, "deploy.revoke", map[string]any{"change": change})
		case k < 18:
			add(refProvider, "deploy.exception", map[string]any{"change": change, "exception": map[string]any{"kind": "drift"}})
		default:
			add(refCore, "repo.pr.open", map[string]any{"boundary": "runtime"})
		}
	}
	return out
}

// refCarried is which records a packet carried when it held the whole chain: the selection as it was written then.
func refCarried(recs []Record, p Params) []int64 {
	from, to := evidence.ISO(p.From), evidence.ISO(p.To)
	ts := func(r Record) string { return str(r, "ts") }
	inWin, seqs, scopeSeen := map[int64]bool{}, map[int64]bool{}, map[string]bool{}
	resolved := map[int64]int64{}
	lo, hi := int64(-1), int64(-1)
	var sel []Record
	for _, r := range recs {
		seq, tool := seqOf(r), str(r, "tool")
		if isObserved(tool) {
			if sc := str(r, "scope"); sc != "" && ts(r) < to {
				scopeSeen[sc] = true
			}
			if a, ok := observe.About(r); ok && tool == evidence.KindResolution {
				resolved[a] = seq
			}
		}
		if ts(r) < from || ts(r) >= to {
			continue
		}
		inWin[seq] = true
		if lo < 0 {
			lo = seq
		}
		hi = seq
		if !isObserved(tool) || p.scopeWanted(str(r, "scope")) {
			sel = append(sel, r)
		}
	}
	if lo >= 0 {
		for s := lo; s <= hi; s++ {
			seqs[s] = true
		}
	}
	for _, r := range sel {
		tool := str(r, "tool")
		if tool != "deploy.exception" && tool != "deploy.revoke" {
			continue
		}
		for _, l := range recs[seqOf(r)+1:] {
			if str(l, "tool") == "deploy.clear" && str(obj(l, "change"), "state") != "holding" && changeKey(l) == changeKey(r) && str(obj(l, "change"), "id") != "" {
				seqs[seqOf(l)] = true
				break
			}
		}
		if s, ok := resolved[seqOf(r)]; ok && tool == "deploy.exception" {
			seqs[s] = true
		}
	}
	lastHealth, previous, health := map[string]int64{}, map[string]int64{}, map[string][]Record{}
	for _, r := range recs {
		tool, seq, sc := str(r, "tool"), seqOf(r), str(r, "scope")
		if !isObserved(tool) || !p.scopeWanted(sc) || len(p.Scopes) == 0 && !scopeSeen[sc] {
			continue
		}
		switch tool {
		case evidence.KindHealth:
			feed := sc + "\x00" + str(obj(r, "source"), "name")
			if ts(r) < to {
				health[feed] = append(health[feed], r)
				if q, ok := previous[feed]; ok && ts(r) >= from && ts(recs[q]) < from {
					seqs[q] = true
				}
				previous[feed] = seq
			}
			if ts(r) < from {
				lastHealth[feed] = seq
			}
		case evidence.KindAssessment, evidence.KindResolution, evidence.KindVerification:
			if a, ok := observe.About(r); ok && inWin[a] {
				seqs[seq] = true
			}
		}
	}
	for _, s := range lastHealth {
		seqs[s] = true
	}
	flips := map[int64]bool{}
	for _, l := range health {
		var held, ends []int64
		taken := 0
		for _, r := range l {
			switch {
			case str(obj(r, "provider"), "name") == evidence.CoreProviderName:
				held = append(held, seqOf(r))
			case len(held) > 0 && str(obj(r, "health"), "state") == observe.Healthy:
				held = nil
				if taken > 0 {
					ends, taken = append(ends, seqOf(r)), 0
				}
			}
			if seqs[seqOf(r)] {
				for _, s := range append(ends, held[taken:]...) {
					flips[s] = true
				}
				ends, taken = nil, len(held)
			}
		}
	}
	maps.Copy(seqs, flips)
	return slices.Sorted(maps.Keys(seqs))
}

// What a packet carries is what it carried when the whole chain was in memory, for any order of times.
func TestCarriedRecordsAgainstTheReference(t *testing.T) {
	before, after, empty := 0, 0, 0
	for seed := range uint64(600) {
		rng := rand.New(rand.NewPCG(seed, 14))
		c := seal(t, randomSteps(rng))
		p := Params{From: refStart, To: refStart.Add(time.Hour), Now: refStart.Add(3 * time.Hour), Version: "test"}
		switch rng.IntN(4) {
		case 0:
			p.Scopes = []string{"scope-a"}
		case 1:
			p.Scopes = []string{"scope-b", "scope-nobody"}
		case 2:
			p.From, p.To = refStart.Add(20*time.Minute), refStart.Add(25*time.Minute)
		}
		res, err := Build(t.Context(), c, p)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		var got []int64
		if err := res.EachRecord(func(raw []byte) error {
			r, err := parseRecord(raw)
			if err != nil {
				return err
			}
			if str(r, "hash") != str(c.recs[seqOf(r)], "hash") {
				t.Errorf("seed %d: record %d is not the chain's", seed, seqOf(r))
			}
			got = append(got, seqOf(r))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		want := refCarried(c.recs, p)
		if !slices.Equal(got, want) {
			t.Fatalf("seed %d: carried %v, want %v", seed, got, want)
		}
		h := res.Packet.Header.Chain
		if h.Carried != len(want) || res.Packet.Verification.Ledger.ProofsCarried != len(want) {
			t.Fatalf("seed %d: the packet says %d carried and %d proofs, want %d", seed, h.Carried, res.Packet.Verification.Ledger.ProofsCarried, len(want))
		}
		for _, s := range want {
			switch {
			case h.FirstSeq < 0:
				empty++
			case s < h.FirstSeq:
				before++
			case s > h.LastSeq:
				after++
			}
		}
		if err := res.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if before == 0 || after == 0 || empty == 0 {
		t.Fatalf("%d records carried from before the range, %d from after it, %d with nothing in the window: not all was compared", before, after, empty)
	}
}

// A section prints a number as the source gave it, and records.jsonl holds the canonical form. Postgres gives another
// form than the canonical one for a small or a scaled float.
func TestNumbersArePrintedAsTheSourceGivesThem(t *testing.T) {
	at := refStart.Add(time.Minute)
	c := seal(t, []refStep{
		{refProvider, refEvent("deploy.exception", at, map[string]any{"exception": map[string]any{"kind": "drift", "expected": json.Number("1e-05"), "observed": json.Number("1.5")}})},
		{refCore, refEvent("repo.pr.open", at, nil)},
	})
	x := obj(c.recs[0], "exception")
	x["expected"], x["observed"] = json.Number("0.00001"), json.Number("1.50") // the same values, as jsonb gives them
	res, err := Build(t.Context(), c, Params{From: refStart, To: refStart.Add(time.Hour), Now: refStart.Add(time.Hour), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	if d := res.Packet.Exceptions.Rows[0].Diff; d != "expected 0.00001; observed 1.50" {
		t.Errorf("printed %q", d)
	}
	n := 0
	if err := res.EachRecord(func(raw []byte) error {
		if n++; n == 1 && !strings.Contains(string(raw), `"expected":1e-05`) {
			t.Errorf("not canonical: %s", raw)
		}
		return nil
	}); err != nil || n != 2 {
		t.Fatalf("%d records, %v", n, err)
	}
}

// proofChain is a chain whose records are all carried, under a checkpoint of all of it.
func proofChain(t *testing.T) (heldChain, Params) {
	var steps []refStep
	for range 40 {
		steps = append(steps, refStep{refCore, refEvent("repo.pr.open", refStart.Add(time.Minute), nil)})
	}
	return seal(t, steps), Params{From: refStart, To: refStart.Add(time.Hour), Now: refStart.Add(time.Hour), Version: "test"}
}

// A proof that does not verify cannot come from outside: the proofs and the root come from the same hashes. Here a hash
// changes in memory, before the packet is built and before it is written.
func TestABadProofMakesNoPacket(t *testing.T) {
	const want = "an inclusion proof does not verify: record 5"
	c, p := proofChain(t)
	if err := p.normalize(); err != nil {
		t.Fatal(err)
	}
	ch, err := readChain(t.Context(), c, p)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := readLedger(t.Context(), c, ch, p)
	if err != nil {
		t.Fatal(err)
	}
	ch.hashes[5*32] ^= 1
	res, err := (&builder{p: p, c: ch, ls: ls, r: c}).build(t.Context(), nil)
	if err == nil || res != nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("built: %v", err)
	}
	if ch.lines.f != nil || ch.aside.f != nil || ch.early.f != nil {
		t.Error("a temporary file is still open")
	}

	if res, err = Build(t.Context(), c, p); err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	res.c.hashes[5*32] ^= 1
	parent := t.TempDir()
	if _, err := Write(t.Context(), filepath.Join(parent, "p"), res, nil, nil); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("written: %v", err)
	}
	if ents, err := os.ReadDir(parent); err != nil || len(ents) > 0 {
		t.Fatalf("left %v, %v", ents, err)
	}
	res.c.hashes[5*32] ^= 1
	if _, err := Write(t.Context(), filepath.Join(parent, "p"), res, nil, nil); err != nil {
		t.Fatalf("the same result, whole again: %v", err)
	}
}
