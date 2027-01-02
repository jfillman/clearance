package verify

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jfillman/clearance/internal/evidence"
)

// The assurance states a record has as the packet counts them.
const (
	assCheckpointed = "checkpointed"
	assRecorded     = "recorded-not-checkpointed"
)

// figuresCheck recounts the packet's figures from the carried records: the coverage statement's totals, its counts by
// coverage and by assurance state and their cross, and the header's and verification section's counts. A figure that
// no longer recomputes is named. The tables and sentences of the packet (changes, assertions, exceptions) are not
// recomputed; they are presentation of the records, which the checks above bind.
func (c *ctx) figuresCheck() {
	chk := Check{Name: "packet.json: counted figures recompute from the records"}
	p := c.pk
	if p == nil {
		return // loadPacket reported it
	}
	if len(c.recs) == 0 {
		chk.Status, chk.Detail = NotChecked, "no records to recount from"
		c.rep.add(chk)
		return
	}
	var bad []string
	h := p.Header
	cpSize := int64(-1)
	if c.cp != nil {
		cpSize = c.cp.size
	}
	ass := func(seq int64) string {
		if cpSize >= 0 && seq < cpSize {
			return assCheckpointed
		}
		return assRecorded
	}

	eq := func(what string, stated, got any) {
		if stated != got {
			bad = append(bad, fmt.Sprintf("%s: the packet says %v, the records give %v", what, stated, got))
		}
	}
	eq("header: records carried", h.Chain.Carried, len(c.recs))
	eq("header: records in the window", h.Chain.Window, c.facts.inWindow)
	eq("header: first seq in the window", h.Chain.FirstSeq, c.facts.first)
	eq("header: last seq in the window", h.Chain.LastSeq, c.facts.last)

	cv := p.Coverage
	eq("coverage: total records", cv.Total, c.facts.selected)
	byCov, byAss := map[string]int{}, map[string]int{}
	type cell struct{ ck, rec int }
	mx := map[string]*cell{}
	for _, r := range c.recs {
		if r.coverage < 0 {
			continue
		}
		cov := c.facts.coverages[r.coverage]
		a := ass(r.seq)
		byCov[cov]++
		byAss[a]++
		if mx[cov] == nil {
			mx[cov] = &cell{}
		}
		if a == assCheckpointed {
			mx[cov].ck++
		} else {
			mx[cov].rec++
		}
	}
	listed := map[string]bool{}
	sumCov := 0
	for _, e := range cv.ByCoverage {
		listed[e.State] = true
		sumCov += e.Count
		eq("coverage: records "+e.State, e.Count, byCov[e.State])
	}
	for s, n := range byCov {
		if !listed[s] {
			bad = append(bad, fmt.Sprintf("coverage: the state %s is not listed, and %d record(s) have it", s, n))
		}
	}
	eq("coverage: the by-coverage counts add up to the total", sumCov, cv.Total)
	listedA := map[string]bool{}
	sumAss := 0
	for _, e := range cv.ByAssurance {
		listedA[e.State] = true
		sumAss += e.Count
		eq("coverage: records "+e.State, e.Count, byAss[e.State])
	}
	for s, n := range byAss {
		if !listedA[s] {
			bad = append(bad, fmt.Sprintf("coverage: the assurance state %s is not listed, and %d record(s) have it", s, n))
		}
	}
	// A packet lists the states its release knew, so one made before a state was added does not list it. A state left out
	// reads as none, and that is so when no record has it: the report names it.
	var none []string
	for _, s := range evidence.Coverage {
		if !listed[s] && byCov[s] == 0 {
			none = append(none, s)
		}
	}
	for _, s := range evidence.Assurance {
		if !listedA[s] && byAss[s] == 0 {
			none = append(none, s)
		}
	}
	eq("coverage: the by-assurance counts add up to the total", sumAss, cv.Total)
	for _, m := range cv.Matrix {
		x := mx[m.Coverage]
		if x == nil {
			x = &cell{}
		}
		eq("coverage x assurance: "+m.Coverage+" checkpointed", m.Checkpoint, x.ck)
		eq("coverage x assurance: "+m.Coverage+" recorded-not-checkpointed", m.Recorded, x.rec)
		eq("coverage x assurance: "+m.Coverage+" total", m.Total, x.ck+x.rec)
		eq("coverage x assurance: "+m.Coverage+" not-recorded", m.NotRecorded, 0)
	}

	l := p.Verification.Ledger
	if c.cp != nil || l.State == "checkpointed" {
		ck, after := 0, 0
		for _, r := range c.recs {
			if ass(r.seq) == assCheckpointed {
				ck++
			} else {
				after++
			}
		}
		eq("verification: carried records under the checkpoint", l.Checkpointed, ck)
		eq("verification: carried records after the checkpoint", l.NotCheckpointed, after)
		eq("verification: proofs carried", l.ProofsCarried, ck)
	}
	nb := 0
	for _, ch := range p.Changes {
		if ch.Attestation != nil && ch.Attestation.Bundle != "" {
			nb++
		}
	}
	eq("verification: attestations carried", p.Verification.Attestations, nb)

	sort.Strings(bad)
	chk.Findings = bad
	if len(bad) > 0 {
		chk.Status, chk.Detail = Fail, fmt.Sprintf("%d figure(s) no longer recompute", len(bad))
	} else {
		chk.Status, chk.Detail = Pass, fmt.Sprintf("totals, coverage and assurance counts, their cross and the header and verification counts all recompute (%d records in the counts)", c.facts.selected)
	}
	if len(none) > 0 {
		chk.Detail += "; the packet does not list " + strings.Join(none, ", ") + ", and no record has it"
	}
	c.rep.add(chk)
}

// gateMatch is the view's app, env and cluster scoping of a gate record (the packet's rule, restated: the verifier
// does not import the packet builder).
func gateMatch(r map[string]any, app, env, cluster string) bool {
	if app == "" && env == "" && cluster == "" {
		return true
	}
	cl, en := place(r)
	a := str(r, "app")
	if a == "" {
		a = str(obj(r, "change"), "app")
	}
	return (app == "" || a == app) && (env == "" || en == env) && (cluster == "" || cl == cluster)
}

func place(r map[string]any) (cluster, env string) {
	d := obj(r, "destination")
	if w := obj(d, "workspace"); w != nil {
		return str(w, "backend") + "/" + str(w, "key") + "#" + str(w, "name"), str(w, "name")
	}
	cluster, env = str(d, "cluster"), str(d, "environment")
	if ch := obj(r, "change"); ch != nil {
		if cluster == "" {
			cluster = str(ch, "cluster")
		}
		if env == "" {
			env = str(ch, "env")
		}
	}
	if bg := obj(r, "breakglass"); bg != nil {
		if cluster == "" {
			cluster = str(bg, "cluster")
		}
		if env == "" {
			env = str(bg, "env")
		}
	}
	return
}

func str(m map[string]any, k string) string { v, _ := m[k].(string); return v }

func obj(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
