package verify

import (
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe"
)

// facts is what the checks after recordsCheck need of the records besides their seqs and hashes. It takes each record
// once, as it is read, and packet.json says beforehand what will be asked. With no packet.json nothing is.
type facts struct {
	pk *packetDoc

	// For figuresCheck: which records the packet counts, and how.
	inWindow    int
	first, last int64 // the first and the last seq in the window, -1 for none
	selected    int
	coverages   []string // the coverage states met; carried.coverage is a place in it
	coverageAt  map[string]int32
	scopes      map[string]bool // the header's
	observed    map[string]bool // the kinds a scope selects, not the gate's filter

	// health makes the statements statementsCheck compares; nil when it cannot (statementsCheck then says or finds out why).
	health *observe.Accumulator
	stated map[string]bool // the scopes with a statement
	// seenScopes are the scopes the packet must or may speak for: those of the observed records dated before the window's end.
	seenScopes map[string]bool

	// receipts are, in the order of the records, the ones acceptancesCheck reads: those the section names, and every
	// revocation of a key. Of the body only receiptFields are kept.
	receipts []rec
	named    map[int64]bool

	// attested is, by change, the digest the last deploy.attestation record about it names, for attestationsCheck.
	attested map[string]string
	bundled  map[string]bool // the changes the packet carries a bundle of
}

// receiptFields are the fields acceptancesCheck reads of a record.
var receiptFields = []string{"ts", "tool", "decision", "provider", "boundary", "verified", "revocation", "receipt", "packet"}

const toolKeyRevoke = "assurance.key.revoke"

func (c *ctx) newFacts() facts {
	f := facts{pk: c.pk, first: -1, last: -1}
	p := c.pk
	if p == nil {
		return f
	}
	f.coverageAt, f.scopes, f.observed = map[string]int32{}, map[string]bool{}, map[string]bool{}
	f.seenScopes = map[string]bool{}
	for _, s := range p.Header.Scopes {
		f.scopes[s] = true
	}
	for _, k := range evidence.ObservedKinds {
		f.observed[k] = true
	}
	// The accumulator compares a record's time with the window's as records write them. A header that writes them
	// another way selects other records, and is held to that.
	if w, now, ok := p.window(); ok && p.Header.From == evidence.ISO(w.From) && p.Header.To == evidence.ISO(w.To) {
		f.health, f.stated = observe.NewAccumulator(w, now), p.statedScopes()
	}
	if len(p.Acceptances.Receipts) > 0 {
		f.named = map[int64]bool{}
		for _, r := range p.Acceptances.Receipts {
			f.named[r.Seq] = true
		}
		for _, r := range p.Acceptances.KeyRevocations {
			f.named[r.Seq] = true
		}
	}
	f.attested, f.bundled = map[string]string{}, map[string]bool{}
	for _, ch := range p.Changes {
		if ch.Attestation != nil && ch.Attestation.Bundle != "" {
			f.bundled[ch.ID] = true
		}
	}
	return f
}

// take takes the next record, and gives the place of its coverage state when the figures count it, else -1. It keeps no
// reference to the record's body.
func (f *facts) take(r rec) int32 {
	if f.pk == nil {
		return -1
	}
	tool := str(r.m, "tool")
	if sc := str(r.m, "scope"); sc != "" && f.observed[tool] && str(r.m, "ts") < f.pk.Header.To {
		f.seenScopes[sc] = true
	}
	if f.health != nil && f.stated[str(r.m, "scope")] {
		if f.health.Add(r.m) != nil { // out of order: what it holds is of no use
			f.health = nil
		}
	}
	if f.named != nil && (f.named[r.seq] || tool == toolKeyRevoke) {
		k := r
		k.m = make(map[string]any, len(receiptFields))
		for _, n := range receiptFields {
			if v, ok := r.m[n]; ok {
				k.m[n] = v
			}
		}
		f.receipts = append(f.receipts, k)
	}
	if tool == "deploy.attestation" {
		if id := str(obj(r.m, "change"), "id"); f.bundled[id] && id != "" {
			f.attested[id] = str(obj(r.m, "attestation"), "digest")
		}
	}
	return f.count(r, tool)
}

// count is the packet's own selection, restated (the verifier does not import the packet builder).
func (f *facts) count(r rec, tool string) int32 {
	h := &f.pk.Header
	if ts := str(r.m, "ts"); !(ts >= h.From && ts < h.To) {
		return -1
	}
	f.inWindow++
	if f.first < 0 {
		f.first = r.seq
	}
	f.last = r.seq
	if f.observed[tool] {
		// The builder's scopeWanted: with scopes named, only those; a record with no scope is then out.
		sc := str(r.m, "scope")
		if (sc != "" && !f.scopes[sc]) || (sc == "" && h.Named) {
			return -1
		}
	} else if !gateMatch(r.m, h.Filter.App, h.Filter.Env, h.Filter.Cluster) {
		return -1
	}
	f.selected++
	cov := str(r.m, "coverage")
	if cov == "" {
		cov = evidence.CoverageAuthorizedAndVerified
	}
	at, ok := f.coverageAt[cov]
	if !ok {
		at = int32(len(f.coverages))
		f.coverages, f.coverageAt[cov] = append(f.coverages, cov), at
	}
	return at
}
