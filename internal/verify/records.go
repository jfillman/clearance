package verify

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/jfillman/clearance/internal/canon"
)

// rec is one record as read: the line it is on, its seq, the hash it states and the hash it recomputes to.
type rec struct {
	line     int
	seq      int64
	stated   string
	computed string
	prev     string
	m        map[string]any
}

// carried is what is held of every carried record: its seq, the hash it recomputes to, and how the figures count it.
type carried struct {
	seq      int64
	hash     [32]byte
	coverage int32 // the place in facts.coverages of its coverage state, -1 for a record the figures leave out
}

func (r carried) hex() string { return hex.EncodeToString(r.hash[:]) }

// carry is r without its body.
func (r rec) carry() carried {
	out := carried{seq: r.seq, coverage: -1}
	_, _ = hex.Decode(out.hash[:], []byte(r.computed)) // it is a SHA-256 in hex
	return out
}

// find is the place in c.recs of the carried record with this seq: the last one when several have it.
func (c *ctx) find(seq int64) (int, bool) {
	if c.bySeq == nil {
		c.bySeq = make(map[int64]int, len(c.recs))
		for i, r := range c.recs {
			c.bySeq[r.seq] = i
		}
	}
	i, ok := c.bySeq[seq]
	return i, ok
}

// recordsCheck recomputes every carried record's hash from its original (drop "hash", canonicalize, SHA-256) and
// checks the prev_hash links where seqs are adjacent. A line whose hash does not recompute is named; so is the
// record on either side of a broken link. The records are read one at a time: what a later check needs of one is taken
// from it here (carried, facts), and its body is let go.
func (c *ctx) recordsCheck() {
	chk := Check{Name: "records: hashes and chain links"}
	var recs []carried
	var bad, links []string // the links are told after the lines
	var a rec               // the record before, without its body
	known := c.newFacts()
	err := c.eachLine(fileRecords, func(n int, ln []byte) {
		if n%1000 == 0 {
			c.probe("records")
		}
		b, problem := parseRecordLine(n, ln)
		if problem != "" {
			bad = append(bad, problem)
			if b.line == 0 {
				return
			}
		}
		if len(recs) > 0 {
			switch {
			case b.seq <= a.seq:
				links = append(links, fmt.Sprintf("line %d (seq %d) does not come after seq %d: records are out of order or repeated", b.line, b.seq, a.seq))
			case b.seq == a.seq+1 && b.prev != a.computed:
				links = append(links, fmt.Sprintf("seq %d (line %d): its prev_hash is not the hash of seq %d (line %d): seq %d or seq %d was altered or replaced", b.seq, b.line, a.seq, a.line, a.seq, b.seq))
			}
		}
		r := b.carry()
		r.coverage = known.take(b)
		recs = append(recs, r)
		a, a.m = b, nil
	})
	if err != nil {
		chk.Status, chk.Detail = Fail, fileRecords+" cannot be read: "+err.Error()
		c.rep.add(chk)
		return
	}
	c.recs, c.facts = recs, known
	bad = append(bad, links...)
	bad = append(bad, c.missingFromWindow()...)
	if p := c.pk; p != nil && len(recs) > 0 {
		if p.Header.Chain.Count > 0 && a.seq == p.Header.Chain.Count-1 && a.computed != p.Header.Chain.Head {
			bad = append(bad, fmt.Sprintf("seq %d is the last record of the chain and does not hash to the head the packet states (%s)", a.seq, short8(p.Header.Chain.Head)))
		}
	}
	if len(recs) == 0 && len(bad) == 0 {
		bad = append(bad, "the packet carries no records")
	}
	chk.Findings = bad
	if len(bad) > 0 {
		chk.Status, chk.Detail = Fail, fmt.Sprintf("%d problem(s) in %d records", len(bad), len(recs))
	} else {
		chk.Status, chk.Detail = Pass, fmt.Sprintf("%d records, every hash recomputes from the original, adjacent seqs are linked", len(recs))
		if known.first >= 0 {
			chk.Detail += fmt.Sprintf(", and no seq is left out from %d, the first of the window, to %d, the last", known.first, known.last)
		}
	}
	c.rep.add(chk)
}

// missingFromWindow names the seqs that are not carried between the first and the last record of the window. The packet
// carries that range whole, the records of it that are dated outside the window too (docs/packet.md), and every release
// has written it so. A seq that is not there was taken out.
func (c *ctx) missingFromWindow() []string {
	var out []string
	next := c.facts.first
	if next < 0 {
		return nil
	}
	gap := func(to int64) { // next..to-1 are missing
		switch {
		case to-next == 1:
			out = append(out, fmt.Sprintf("seq %d is not in the packet: it carries every record from the first of its window (seq %d) to the last (seq %d), so this one was taken out", next, c.facts.first, c.facts.last))
		case to > next:
			out = append(out, fmt.Sprintf("seq %d to %d are not in the packet: it carries every record from the first of its window (seq %d) to the last (seq %d), so these %d were taken out", next, to-1, c.facts.first, c.facts.last, to-next))
		}
	}
	for _, r := range c.recs {
		if r.seq < next || r.seq > c.facts.last {
			continue // context from outside the range, or a seq that is out of order or repeated, which is told already
		}
		gap(r.seq)
		next = r.seq + 1
	}
	return out
}

// beyondWindow says what the packet cannot show by itself: that no record of the period is missing before its first one or
// after its last one. Those records are in the chain and not in the packet, so the reader is told how many there are. The
// chain is as long as the packet says, or as the checkpoint says when that is more.
func (c *ctx) beyondWindow() {
	if c.pk == nil || len(c.recs) == 0 {
		return
	}
	count := c.pk.Header.Chain.Count
	if c.cp != nil {
		count = max(count, c.cp.size)
	}
	const settle = "To settle that, ask the install for its records of the period, or for the packet by its id."
	first, last := c.facts.first, c.facts.last
	if first < 0 {
		c.rep.note("The packet carries no record of the period. The chain it was read from has %d records, and the packet does not show that none of them is of the period. "+settle, count)
		return
	}
	if before, after := first, max(count-1-last, 0); before > 0 || after > 0 {
		c.rep.note("The packet's records of the period run from seq %d to seq %d. The chain has %d records before the first and %d after the last, "+
			"and the packet does not show that none of those is of the period. "+settle, first, last, before, after)
	}
}

// parseRecordLine reads one carried record and recomputes its hash. A line that is not a record gives a zero rec and the
// problem; a record whose hash does not recompute gives the rec (so its seq is still known) and the problem.
func parseRecordLine(n int, ln []byte) (rec, string) {
	v, err := canon.Parse(ln)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return rec{}, fmt.Sprintf("line %d: not a record (%v)", n, errOr(err, "not an object"))
	}
	seq, ok := intOf(m["seq"])
	stated, _ := m["hash"].(string)
	prev, _ := m["prev_hash"].(string)
	if !ok || len(stated) != 64 {
		return rec{}, fmt.Sprintf("line %d: no seq or no 64-hex hash", n)
	}
	delete(m, "hash")
	cb, err := canon.Canonical(m)
	if err != nil {
		return rec{}, fmt.Sprintf("line %d (seq %d): cannot be canonicalized: %v", n, seq, err)
	}
	r := rec{line: n, seq: seq, stated: stated, computed: canon.SHA256Hex(cb), prev: prev, m: m}
	if r.computed != r.stated {
		return r, fmt.Sprintf("line %d (seq %d): ALTERED. It states hash %s and its content hashes to %s", n, seq, short8(stated), short8(r.computed))
	}
	return r, ""
}

func errOr(err error, s string) string {
	if err != nil {
		return err.Error()
	}
	return s
}

func intOf(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case int64:
		return n, true
	}
	return 0, false
}

func unhex32(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == 32
}
