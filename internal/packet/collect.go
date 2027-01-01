package packet

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/store"
)

const pageSize = 500

// recordReader is what reading a chain needs: a store, a dump, or a mirrored stream's records.
type recordReader interface {
	Records(ctx context.Context, from int64, limit int) ([]store.Record, error)
}

// What the pass knows of a record from the window's first on.
const (
	flagWindow = 1 << iota // dated in the window
	flagSelect             // in the window and the filter: the sections speak for it
	flagLook               // read again once the whole chain is known (settle)
)

// chain is the evidence chain after one pass over its source, verified from genesis. The source is read once, so it
// cannot change between two reads. What is kept, and what bounds it:
//
//   - of every record: its hash (32 bytes), for the ledger's tree and the proofs. A build that is compared with a packet makes
//     no proofs and keeps none of them (carriedRecords). Of every change: its state (state). Nothing else grows with the chain.
//   - of every record from the window's first on, in seq order and so with the ones written after the window: its
//     canonical bytes in a temporary file (lines), and 9 bytes in memory (index, flags).
//   - of the records before that, which are read before it is known where the window starts, only what the packet may
//     need, as listed below. A record can be dated in the window and come before one dated earlier, and the other way
//     round: "before" here is always by seq.
//
// What the packet reads from outside the window's range:
//
//   - each feed's last health record dated before the window, the record directly before one of the window's, and the
//     flips in force at a carried record with the record that ended them (feed): bounded by the feeds, and by the flips
//     in force, which the packet carries.
//   - the assessments, resolutions and verifications of the window's records: the seq of the newest or earliest one
//     for each such record, and the seqs of those the packet carries. One about a record that comes after it, which the
//     core never writes, is put aside on disk (early, flagLook) until that record is known.
//   - the first clearance after each exception and revoked token of the window: a seq for each.
//   - receipts, all of them: the packet prints them. The revocation of a key and the close of a break-glass window are
//     put aside on disk, since what they are about may come later, and settle keeps those about a printed receipt's
//     key or a window's break-glass.
type chain struct {
	p        Params
	from, to string // ISO bounds, compared with a record's ts as text, as the api does

	v      *evidence.Verifier
	head   evidence.Checkpoint
	hashes []byte // by seq, 32 bytes each; none when p.against is set
	lastTS string // the last record's time

	lo, hi int64 // the first and last record of the window, -1 for none
	window int   // how many are in it

	lines *tempFile // the canonical records from lo on, one a line, no gaps
	index []int64   // where each starts
	flags []byte

	// aside holds single records: the ones before lo that are carried or read again (kept), and the records of which the
	// source gave a number in a form that is not the canonical one (asRead), which the sections print as it was given.
	aside  *tempFile
	kept   map[int64]span
	asRead map[int64]span
	early  *tempFile // the records before lo that settle looks at, as they were read, one a line

	health   *observe.Accumulator
	feeds    map[string]*feed // by scope and source
	scopes   map[string]bool  // seen in the chain before the window's end
	mirrored mirrorFold

	assessed, resolved, verified map[int64]int64    // the record of the window it is about -> newest, newest, earliest seq
	verdicts                     map[string][]int64 // by scope: the seqs of such records after hi, or before lo
	waiting                      map[string][]int64 // by change: exceptions and revocations of the window with no later clearance yet
	recleared                    map[int64]int64    // the exception or revocation -> the first clearance after it
	state                        map[[16]byte]byte  // by change: its state so far, an index in rowStates
	start                        map[string]string  // by change of the window: its state before the window's first record of it
	opens                        map[string]bool    // the break-glass windows opened in the window, by id
	closes                       map[string]breakglassClose
	receipts                     []Receipt
	receiptSeen                  map[string]bool // by payload
	revocations                  []KeyRevocation

	extra map[int64]bool // records outside lo..hi the sections read
}

// breakglassClose is what a break-glass row says of the record that closed the window.
type breakglassClose struct {
	seq      int64
	by       string
	reported any
}

// held is a health record that may be carried. raw is its canonical bytes when it came before the window's first.
type held struct {
	seq int64
	raw []byte
}

type heldMark struct {
	*held
	before bool // dated before the window
	read   bool // the statement reads it, and flips is its mark
	flips  observe.FlipMark[*held]
}

// feed follows the health records of one scope and source, those dated before the window's end, for the ones the
// packet carries: the last one dated before the window, and the one directly before a record of the window when that is
// dated before it. A state holds up to the time of the next record by seq, which is not always the next by time: the one
// before a record of the window is read from the window's start even when a later one is dated before it. Records dated
// before the window need no such rule: up to the last of them the span they cover lies before the window, and no
// statement reads it.
//
// A flip the core wrote holds until the collector reports healthy, however many records come in between, so the flips
// in force at a carried record are carried too. The records of one feed in lo..hi are all carried: the flips they need
// from outside are in force at the first or the last of them, so the marks of those two stand for all.
type feed struct {
	trail         observe.FlipTrail[*held]
	prev          *heldMark // the newest the statement reads
	last          *heldMark // the newest dated before the window
	direct        *heldMark // the one before lo that a record of the window directly follows
	first, within *heldMark // the first from lo on, and the newest known to be in lo..hi
}

func newChain(p Params) (*chain, error) {
	c := &chain{p: p, from: evidence.ISO(p.From), to: evidence.ISO(p.To), v: evidence.NewVerifier(), lo: -1, hi: -1,
		kept: map[int64]span{}, asRead: map[int64]span{},
		health: observe.NewAccumulator(observe.Window{From: p.From, To: p.To}, p.Now), feeds: map[string]*feed{}, scopes: map[string]bool{},
		assessed: map[int64]int64{}, resolved: map[int64]int64{}, verified: map[int64]int64{}, verdicts: map[string][]int64{},
		waiting: map[string][]int64{}, recleared: map[int64]int64{}, state: map[[16]byte]byte{}, start: map[string]string{}, opens: map[string]bool{}, closes: map[string]breakglassClose{},
		receiptSeen: map[string]bool{}, extra: map[int64]bool{}}
	for _, t := range []**tempFile{&c.lines, &c.aside, &c.early} {
		if p.against != nil {
			*t = newMemTempFile()
			continue
		}
		f, err := newTempFile()
		if err != nil {
			return nil, errors.Join(err, c.close())
		}
		*t = f
	}
	return c, nil
}

func (c *chain) close() error {
	return errors.Join(c.lines.close(), c.aside.close(), c.early.close())
}

// readChain reads r to its end. The caller closes the chain.
func readChain(ctx context.Context, r recordReader, p Params) (*chain, error) {
	c, err := newChain(p)
	if err != nil {
		return nil, err
	}
	if err := c.read(ctx, r); err != nil {
		return nil, errors.Join(err, c.close())
	}
	return c, nil
}

func (c *chain) read(ctx context.Context, r recordReader) error {
	for from := int64(0); ; {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("packet: reading the chain: %w", err)
		}
		recs, err := r.Records(ctx, from, pageSize)
		if err != nil {
			return fmt.Errorf("packet: reading the chain: %w", err)
		}
		for _, rec := range recs {
			if err := c.take(rec); err != nil {
				return err
			}
		}
		probe(ctx, "page")
		from += int64(len(recs))
		if len(recs) < pageSize {
			break
		}
	}
	c.head = c.v.Checkpoint()
	if err := c.settle(); err != nil {
		return err
	}
	probe(ctx, "chain-read")
	return nil
}

func (c *chain) inWindow(ts string) bool { return ts >= c.from && ts < c.to }

func (c *chain) isWindow(seq int64) bool {
	return c.lo >= 0 && seq >= c.lo && seq-c.lo < int64(len(c.flags)) && c.flags[seq-c.lo]&flagWindow != 0
}

// spoken says whether the coverage statement may speak for the scope: it is named, or none is and it is a scope.
func (c *chain) spoken(scope string) bool {
	return c.p.scopeWanted(scope) && (len(c.p.Scopes) > 0 || scope != "")
}

// take verifies the chain's next record and keeps what the packet may need of it.
func (c *chain) take(r Record) error {
	if err := c.v.Add(r); err != nil {
		return recordError{fmt.Errorf("packet: the chain does not verify: %w", err)}
	}
	seq := c.v.Checkpoint().Count - 1
	h, err := hex.DecodeString(str(r, "hash"))
	if err != nil || len(h) != 32 {
		return recordError{fmt.Errorf("packet: record %d has no 32-byte hash", seq)}
	}
	if c.p.against == nil {
		c.hashes = append(c.hashes, h...)
	}
	tool, ts := str(r, "tool"), str(r, "ts")
	c.lastTS = ts
	c.mirrored.add(r)

	raw, err := canon.Canonical(r)
	if err != nil {
		return recordError{fmt.Errorf("packet: record %d: %w", seq, err)}
	}
	// Of the records after the last one the compared packet has of its window, only those the packet needs are kept: need.
	tail, need := false, false
	if a := c.p.against; a != nil {
		if err := a.take(seq, h, c.inWindow(ts), c.lo >= 0); err != nil {
			return err
		}
		tail = seq > a.last
	}
	var flags byte
	if c.inWindow(ts) {
		flags |= flagWindow
		if c.p.selects(r) {
			flags |= flagSelect
		}
		if c.lo < 0 {
			c.lo = seq
		}
		c.hi = seq
		c.window++
		clear(c.verdicts) // those read so far are in lo..hi now
	}

	if isObserved(tool) {
		sc := str(r, "scope")
		if sc != "" && ts < c.to {
			c.scopes[sc] = true
		}
		if c.spoken(sc) {
			if err := c.health.Add(r); err != nil {
				return recordError{fmt.Errorf("packet: %w", err)}
			}
			if tool == evidence.KindHealth && ts < c.to {
				c.healthRecord(r, seq, ts, raw)
				need = true
			}
		}
	}

	c.states(r)
	look := false
	switch tool {
	case evidence.KindAssessment, evidence.KindResolution, evidence.KindVerification:
		if about, ok := observe.About(r); ok && about >= seq {
			look = true
		} else if ok && c.isWindow(about) {
			c.verdict(r, seq, about)
			need = true
		}
	case "deploy.clear":
		if evidence.ClearEndedWait(r) && str(obj(r, "change"), "id") != "" {
			key := changeKey(r)
			for _, s := range c.waiting[key] {
				c.recleared[s] = seq
				need = true
			}
			delete(c.waiting, key)
		}
	case gate.ToolBreakglassClose:
		look = true
	case ToolKeyRevoke:
		look = str(r, "decision") == "allow" && coreRevocation(r)
	case ToolReceipt:
		if rc, ok := receiptOf(r); ok && !c.receiptSeen[rc.PayloadSHA256] {
			c.receiptSeen[rc.PayloadSHA256] = true
			c.receipts = append(c.receipts, rc)
			c.extra[seq], need = true, true
			if c.lo < 0 {
				if err := c.keep(seq, raw, nil); err != nil {
					return err
				}
			}
		}
	}
	if flags&flagSelect != 0 && evidence.StandingOf(r) == evidence.ReportCounts {
		switch tool {
		case gate.KindException:
			if str(obj(r, "exception"), "kind") != gate.KindGateExemption && str(obj(r, "breakglass"), "id") == "" {
				c.await(r, seq)
			}
		case "deploy.revoke":
			c.await(r, seq)
		case gate.ToolBreakglassOpen:
			c.opens[str(obj(r, "breakglass"), "id")] = true
		}
	}

	if c.lo < 0 {
		if !look {
			return nil
		}
		given, err := asGiven(r, raw)
		if err != nil {
			return err
		}
		_, err = c.early.put(given)
		return err
	}
	if look {
		flags |= flagLook
	}
	if tail && !need && !look {
		// An empty line in its place, so that the index has no gap.
		s, err := c.lines.put(nil)
		c.index, c.flags = append(c.index, s.off), append(c.flags, 0)
		return err
	}
	s, err := c.lines.put(raw)
	if err != nil {
		return err
	}
	c.index, c.flags = append(c.index, s.off), append(c.flags, flags)
	if flags&(flagSelect|flagLook) != 0 || c.verdictTool(tool) {
		return c.keepAsRead(seq, r, raw)
	}
	return nil
}

// verdictTool: the records the sections read by the record they are about, wherever they stand.
func (c *chain) verdictTool(tool string) bool {
	return tool == evidence.KindAssessment || tool == evidence.KindResolution || tool == evidence.KindVerification
}

func (c *chain) await(r Record, seq int64) {
	key := changeKey(r)
	c.waiting[key] = append(c.waiting[key], seq)
}

// states follows what the gate made of each change, from the chain's start, and keeps it for a change that the window names, as it was before
// the first record that does: its row starts there.
func (c *chain) states(r Record) {
	id := str(obj(r, "change"), "id")
	if id == "" || str(r, "boundary") != "deployment" || evidence.StandingOf(r) != evidence.ReportCounts {
		return
	}
	h := sha256.Sum256([]byte(id))
	k := [16]byte(h[:16]) // a chain can have very many changes, so an entry is small
	was := c.state[k]
	if _, seen := c.start[id]; !seen && c.inWindow(str(r, "ts")) {
		c.start[id] = rowStates[was]
	}
	c.state[k] = byte(slices.Index(rowStates, stateAfter(orDefault(rowStates[was], gate.StateHolding), r)))
}

// rowStates are the words that stateAfter gives, "" for a change with no record yet.
var rowStates = []string{"", gate.StateHolding, gate.StateCleared, gate.StateDenied, gate.StateExpired, "revoked", gate.StateException, gate.StateDegraded}

// stateAfter is the state of a change's row after a record that is no outcome, as the gate has it: only a change that waits or is cleared
// moves, and one that is applied, by an exception.
func stateAfter(state string, r Record) string {
	open := state == gate.StateHolding || state == gate.StateCleared
	switch str(r, "tool") {
	case "deploy.request":
		if str(r, "decision") == "deny" {
			return gate.StateDenied
		}
	case "deploy.clear":
		if evidence.ClearEndedWait(r) {
			return gate.StateCleared
		}
	case "deploy.deny":
		return gate.StateDenied
	case "deploy.expire":
		if open { // a token that lapsed after the change was applied does not undo what the outcome says
			return gate.StateExpired
		}
	case "deploy.revoke":
		if open {
			return "revoked"
		}
	case gate.KindException: // nothing landed after a refused attempt
		landed := state == "applied" || state == "failed" || state == "rolled-back"
		if (open || landed) && str(obj(r, "exception"), "kind") != gate.KindAttemptedRefused {
			return gate.StateException
		}
	case gate.KindDegraded:
		if state == gate.StateHolding && str(r, "decision") == "allow" {
			return gate.StateDegraded
		}
	}
	return state
}

// verdict notes an assessment, resolution or verification of a record of the window.
func (c *chain) verdict(r Record, seq, about int64) {
	switch str(r, "tool") {
	case evidence.KindAssessment:
		if old, have := c.assessed[about]; !have || old < seq {
			c.assessed[about] = seq
		}
	case evidence.KindResolution:
		if old, have := c.resolved[about]; !have || old < seq {
			c.resolved[about] = seq
		}
	case evidence.KindVerification:
		if old, have := c.verified[about]; !have || seq < old {
			c.verified[about] = seq
		}
	}
	if sc := str(r, "scope"); c.p.scopeWanted(sc) && (seq < c.lo || seq > c.hi) {
		c.verdicts[sc] = append(c.verdicts[sc], seq)
	}
}

func (c *chain) healthRecord(r Record, seq int64, ts string, raw []byte) {
	key := str(r, "scope") + "\x00" + str(obj(r, "source"), "name")
	f := c.feeds[key]
	if f == nil {
		f = &feed{}
		c.feeds[key] = f
	}
	h := &held{seq: seq}
	if c.lo < 0 {
		h.raw = raw
	}
	m := &heldMark{held: h, before: ts < c.from}
	if m.flips, m.read = f.trail.Next(r, h); m.read {
		if p := f.prev; p != nil {
			if !m.before && p.before && p.seq < c.lo {
				f.direct = p
			}
			if c.lo >= 0 && p.seq >= c.lo && p.seq <= c.hi {
				f.within = p
			}
		}
		if f.first == nil && c.lo >= 0 {
			f.first = m
		}
		f.prev = m
	}
	if m.before {
		f.last = m
	}
}

// settle decides what was left open until the whole chain was read.
func (c *chain) settle() error {
	c.waiting, c.state = nil, nil
	used := map[string]bool{} // the keys the receipts were signed with
	for _, r := range c.receipts {
		used[r.Recipient+"\x00"+r.KeyID] = true
	}
	revoked := map[string]bool{}
	look := func(r Record) error {
		seq, use := seqOf(r), false
		switch tool := str(r, "tool"); tool {
		case gate.ToolBreakglassClose: // the last one of a window counts
			bg := obj(r, "breakglass")
			if id := str(bg, "id"); c.opens[id] {
				c.closes[id] = breakglassClose{seq: seq, by: str(bg, "closed_by"), reported: r["reported"]}
			}
		case ToolKeyRevoke:
			if rv, ok := keyRevocation(r); ok {
				k := rv.Recipient + "\x00" + rv.KeyID
				if use = used[k] && !revoked[k]; use {
					revoked[k] = true
					c.revocations = append(c.revocations, rv)
					c.extra[seq] = true
				}
			}
		default:
			if about, ok := observe.About(r); ok && c.isWindow(about) {
				c.verdict(r, seq, about)
				use = true
			}
		}
		if !use || c.lo >= 0 && seq >= c.lo {
			return nil
		}
		raw, err := canon.Canonical(r)
		if err != nil {
			return err
		}
		return c.keep(seq, raw, r)
	}
	if err := c.early.each(look); err != nil {
		return err
	}
	if err := c.each(flagLook, look); err != nil {
		return err
	}
	if err := c.early.close(); err != nil {
		return err
	}

	// The seqs carried beside lo..hi.
	for _, s := range c.recleared {
		c.extra[s] = true
	}
	for sc, seqs := range c.verdicts {
		if len(c.p.Scopes) == 0 && !c.scopes[sc] {
			continue
		}
		for _, s := range seqs {
			c.extra[s] = true
		}
	}
	for _, f := range c.feeds {
		if err := c.settleFeed(f); err != nil {
			return err
		}
	}
	c.feeds, c.verdicts = nil, nil
	return nil
}

func (c *chain) settleFeed(f *feed) error {
	if f.prev != nil && c.lo >= 0 && f.prev.seq >= c.lo && f.prev.seq <= c.hi {
		f.within = f.prev
	}
	if f.first != nil && f.first.seq > c.hi {
		f.first = nil
	}
	var carried []*held
	var marks []observe.FlipMark[*held]
	for _, m := range []*heldMark{f.last, f.direct, f.first, f.within} {
		if m == nil {
			continue
		}
		carried = append(carried, m.held)
		if m.read {
			marks = append(marks, m.flips)
		}
	}
	for _, h := range append(carried, observe.FlipsKept(marks)...) {
		c.extra[h.seq] = true
		if h.raw != nil {
			if err := c.keep(h.seq, h.raw, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// release drops what only the building needed: what is left is the hashes and the files.
func (c *chain) release() {
	c.health, c.index, c.flags, c.kept, c.asRead, c.extra = nil, nil, nil, nil, nil, nil
	c.assessed, c.resolved, c.verified, c.recleared, c.closes = nil, nil, nil, nil, nil
}

// keep puts a record from before lo aside. r is given when a section may read it.
func (c *chain) keep(seq int64, raw []byte, r Record) error {
	if _, have := c.kept[seq]; have {
		return nil
	}
	s, err := c.aside.put(raw)
	if err != nil {
		return err
	}
	c.kept[seq] = s
	if r == nil {
		return nil
	}
	return c.keepAsRead(seq, r, raw)
}

func (c *chain) keepAsRead(seq int64, r Record, raw []byte) error {
	given, err := asGiven(r, raw)
	if err != nil || len(given) == len(raw) && &given[0] == &raw[0] {
		return err
	}
	c.asRead[seq], err = c.aside.put(given)
	return err
}

// asGiven is JSON that parses back to r exactly. That is raw, r's canonical bytes, unless the source wrote a number in
// another form: Postgres keeps 1e-05 as 0.00001. A section that prints such a value prints it as the source gave it.
func asGiven(r Record, raw []byte) ([]byte, error) {
	if canonicalNumbers(r) {
		return raw, nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("packet: record %d: %w", seqOf(r), err)
	}
	return b, nil
}

func canonicalNumbers(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			if !canonicalNumbers(e) {
				return false
			}
		}
	case []any:
		for _, e := range x {
			if !canonicalNumbers(e) {
				return false
			}
		}
	case json.Number:
		if x == "-0" {
			return false
		}
		if canon.IsFloatLiteral(string(x)) {
			b, err := canon.Canonical(x)
			return err == nil && string(b) == string(x)
		}
	}
	return true
}

// span is where the record from lo on is in lines.
func (c *chain) span(seq int64) span {
	i := seq - c.lo
	end := c.lines.n
	if i+1 < int64(len(c.index)) {
		end = c.index[i+1]
	}
	return span{c.index[i], end - c.index[i]}
}

// record reads a record from the temporary files, with the values the source gave.
func (c *chain) record(seq int64) (Record, error) {
	f, s := c.aside, span{}
	if given, ok := c.asRead[seq]; ok {
		s = given
	} else if c.lo >= 0 && seq >= c.lo && seq < c.head.Count {
		f, s = c.lines, c.span(seq)
	} else if s, ok = c.kept[seq]; !ok {
		return nil, fmt.Errorf("packet: record %d was not kept", seq)
	}
	raw, err := f.line(s)
	if err != nil {
		return nil, err
	}
	return parseRecord(raw)
}

// each reads the records from lo on that have flag, in seq order.
func (c *chain) each(flag byte, fn func(Record) error) error {
	if len(c.index) == 0 {
		return nil
	}
	sec, err := c.lines.section(span{0, c.lines.n})
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(sec, 256<<10)
	var buf []byte
	for i, f := range c.flags {
		seq := c.lo + int64(i)
		n := int(c.span(seq).n)
		given, other := c.asRead[seq]
		if f&flag == 0 || other {
			if _, err := br.Discard(n); err != nil {
				return fmt.Errorf("packet: reading a temporary file: %w", err)
			}
			if f&flag == 0 {
				continue
			}
			if buf, err = c.aside.line(given); err != nil {
				return err
			}
		} else {
			if cap(buf) < n {
				buf = make([]byte, n, 2*n)
			}
			buf = buf[:n]
			if _, err := io.ReadFull(br, buf); err != nil {
				return fmt.Errorf("packet: reading a temporary file: %w", err)
			}
		}
		r, err := parseRecord(buf)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

// each reads the records of t, one a line.
func (t *tempFile) each(fn func(Record) error) error {
	sec, err := t.section(span{0, t.n})
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(sec, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("packet: reading a temporary file: %w", err)
		}
		r, err := parseRecord(line)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
}

// checkpointReader is the part of a store that keeps the ledger's latest witnessed checkpoint (store/pg's Reader, and
// the in-memory store).
type checkpointReader interface {
	LedgerCheckpoint(ctx context.Context) (store.LedgerCheckpoint, error)
}

// ledgerState is the ledger as read for the packet.
type ledgerState struct {
	Ledger
	cp      *store.LedgerCheckpoint
	tree    *ledger.Tree // over the checkpoint's records, for the proofs; nil when Params.against is set
	logKeys string
	policy  string
	raw     []byte
}

// readLedger reads the checkpoint from r when r keeps one (checkpointReader).
func readLedger(ctx context.Context, r any, c *chain, p Params) (*ledgerState, error) {
	ls := &ledgerState{Ledger: Ledger{State: "off"}}
	cr, ok := r.(checkpointReader)
	if !ok {
		return ls, nil
	}
	cp, err := cr.LedgerCheckpoint(ctx)
	if errors.Is(err, store.ErrNotFound) {
		ls.State = "no-checkpoint"
		return ls, nil
	}
	if err != nil {
		return nil, fmt.Errorf("packet: reading the ledger checkpoint: %w", err)
	}
	if cp.Size > c.head.Count {
		return nil, fmt.Errorf("packet: the ledger checkpoint covers %d records, the chain holds %d", cp.Size, c.head.Count)
	}
	var tree *ledger.Tree
	var root []byte
	if a := p.against; a != nil {
		root, err = a.root(cp.Size)
	} else {
		tree = ledger.NewTreeOf(max(cp.Size, 0), c.hash)
		root, err = tree.Root(cp.Size)
	}
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(root) != cp.Root {
		return nil, fmt.Errorf("packet: the chain's first %d records hash to %x, the witnessed checkpoint says %s: the chain and the ledger have diverged",
			cp.Size, root, cp.Root)
	}
	ls.cp, ls.tree, ls.raw = &cp, tree, cp.Note
	ls.State, ls.Origin, ls.Size, ls.Root = "checkpointed", cp.Origin, cp.Size, cp.Root
	if len(p.LogKeys) > 0 {
		var vs []note.Verifier
		for _, k := range p.LogKeys {
			v, err := f_note.NewVerifier(strings.TrimSpace(k))
			if err != nil {
				return nil, errors.New("packet: a log key is not a signed-note verifier key")
			}
			vs = append(vs, v)
		}
		parsed, err := ledger.ParseCheckpointNote(cp.Note, vs, p.WitnessPolicy)
		if err != nil {
			return nil, fmt.Errorf("packet: the checkpoint does not verify under the keys given: %w", err)
		}
		if parsed.Size != cp.Size || hex.EncodeToString(parsed.Root) != cp.Root {
			return nil, errors.New("packet: the checkpoint note and the store's checkpoint row disagree")
		}
		ls.SignaturesChecked, ls.Witnessed, ls.Cosigned = true, parsed.Witnessed, parsed.Cosigned
		ls.logKeys = strings.Join(p.LogKeys, "\n") + "\n"
		ls.policy = string(p.WitnessPolicy)
	}
	return ls, nil
}

// hash is the record's hash: its entry in the ledger's tree.
func (c *chain) hash(seq int64) []byte { return c.hashes[seq*32 : (seq+1)*32 : (seq+1)*32] }

// assurance is the record's assurance state: checkpointed once a witnessed checkpoint covers its seq (store.Ledger's
// MarkCheckpointed marks exactly the records below the checkpoint's size), else recorded-not-checkpointed.
func (ls *ledgerState) assurance(seq int64) string {
	if ls.cp != nil && seq < ls.cp.Size {
		return store.AssuranceCheckpointed
	}
	return store.AssuranceRecorded
}
