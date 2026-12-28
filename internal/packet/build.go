package packet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/token"
)

// MaxWindow is the longest window one packet speaks for.
const MaxWindow = 366 * 24 * time.Hour

// ProofEntry is the inclusion proof of one carried record in the witnessed checkpoint.
type ProofEntry struct {
	Seq      int64    `json:"seq"`
	Hash     string   `json:"hash"`      // the record's hash: the ledger entry
	LeafHash string   `json:"leaf_hash"` // RFC 6962 leaf hash of the entry
	Path     []string `json:"path"`      // the audit path, hex, leaf to root
	TreeSize int64    `json:"tree_size"`
}

// Result is a packet and everything beside it that goes in the directory. The records and the bundles are in temporary
// files: Close it when it is no longer needed. Until then it can be written any number of times.
type Result struct {
	Packet *Packet
	// Checkpoint, LogKeys and WitnessPolicy are the ledger material copied into the packet ("" when none).
	Checkpoint, LogKeys, WitnessPolicy []byte
	Mappings                           []Mapping

	c       *chain
	ls      *ledgerState
	parts   []part // the records carried, in seq order
	bundles []heldBundle
}

// part is a run of carried records with no seq left out, as they are in one of the chain's temporary files.
type part struct {
	first, count int64
	f            *tempFile
	at           span
}

// heldBundle is the Sigstore bundle of a change's attestation, in the chain's temporary file.
type heldBundle struct {
	change string
	at     span
}

// Close removes what the result holds on disk.
func (res *Result) Close() error {
	if res == nil || res.c == nil {
		return nil
	}
	return res.c.close()
}

// ErrNoMapping is returned for a mapping the build does not carry.
var ErrNoMapping = errors.New("packet: no such mapping")

func (p *Params) normalize() error {
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	p.Now = p.Now.UTC()
	if p.To.IsZero() || p.To.After(p.Now) {
		p.To = p.Now
	}
	p.To = p.To.UTC().Truncate(time.Second)
	if p.From.IsZero() {
		p.From = p.To.Add(-30 * 24 * time.Hour)
	}
	p.From = p.From.UTC().Truncate(time.Second)
	switch {
	case !p.From.Before(p.To):
		return errors.New("packet: from must be before to")
	case p.To.Sub(p.From) > MaxWindow:
		return errors.New("packet: the window is at most 366 days")
	}
	switch p.View {
	case "":
		p.View = ViewPacket
	case ViewPacket, ViewFreeze, ViewIncident:
	default:
		return fmt.Errorf("packet: view is %s, %s or %s", ViewPacket, ViewFreeze, ViewIncident)
	}
	return nil
}

var sectionsByView = map[string][]string{
	ViewPacket: {"header", "coverage_statement", "control_assertions", "changes", "human_cleared_changes", "ai_identities",
		"exceptions", "policy_changes", "verification", "acceptances"},
	ViewFreeze:   {"header", "coverage_statement", "changes", "observed_changes", "exceptions", "acceptances", "verification"},
	ViewIncident: {"header", "coverage_statement", "changes", "observed_changes", "ai_identities", "exceptions", "policy_changes", "acceptances", "verification"},
}

// Source is what a packet is made from: a store, or a dump. One that also keeps the ledger's checkpoint
// (LedgerCheckpoint) is asked for it, and one that keeps the change rows (Change) for the description of a change whose
// values the packet prints. Records is asked for each record once, in seq order.
type Source interface {
	Records(ctx context.Context, from int64, limit int) ([]store.Record, error)
	Attestation(ctx context.Context, changeID string) (store.Attestation, error)
}

// Build reads the chain through r once and makes the packet p asks for. The caller closes the result.
func Build(ctx context.Context, r Source, p Params) (*Result, error) {
	if err := p.normalize(); err != nil {
		return nil, err
	}
	maps, err := SelectMappings(p.Mappings)
	if err != nil {
		return nil, err
	}
	c, err := readChain(ctx, r, p)
	if err != nil {
		return nil, err
	}
	b := &builder{p: p, c: c, r: r}
	if b.ls, err = readLedger(ctx, r, c, p); err != nil {
		return nil, errors.Join(err, c.close())
	}
	return b.build(ctx, maps)
}

// builder makes the packet from a chain that was read. The sections see the selected records one at a time, in a
// second pass over the temporary file (section), and hold what they print.
type builder struct {
	p  Params
	c  *chain
	ls *ledgerState
	// r is the store the chain was read from; nil for a mirrored stream's packet, whose records are another install's.
	r      Source
	stream *StreamRef
	scopes []string
	values map[string]*valueState // by change: what the records say of its values
	err    error                  // the first failure to read a record back
}

// section builds one part of the packet from the records it speaks for: those in the window and in the filter.
type section struct {
	add  func(r Record) // nil: the part reads no records
	done func(pk *Packet)
}

// about reads the record that is newest (or earliest) about seq in one of the chain's maps.
func (b *builder) about(m map[int64]int64, seq int64) (Record, bool) {
	at, ok := m[seq]
	if !ok {
		return nil, false
	}
	r, err := b.c.record(at)
	if err != nil {
		b.err = errors.Join(b.err, err)
		return nil, false
	}
	return r, true
}

func (b *builder) ts(r Record) string { return str(r, "ts") }

func isObserved(tool string) bool {
	for _, k := range evidence.ObservedKinds {
		if k == tool {
			return true
		}
	}
	return false
}

// place is the destination a record names: its cluster (or workspace) and environment.
func place(r Record) (cluster, env string) {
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

// gateMatch applies the view's app, env and cluster scoping to a gate record. A runtime record (no app, no
// destination) never matches a scoped view: it is not about that place.
func (f Params) gateMatch(r Record) bool {
	if f.App == "" && f.Env == "" && f.Cluster == "" {
		return true
	}
	cluster, env := place(r)
	app := str(r, "app")
	if app == "" {
		app = str(obj(r, "change"), "app")
	}
	if f.App != "" && app != f.App {
		return false
	}
	if f.Env != "" && env != f.Env {
		return false
	}
	if f.Cluster != "" && cluster != f.Cluster {
		return false
	}
	return true
}

func (p Params) scopeWanted(sc string) bool { return len(p.Scopes) == 0 || contains(p.Scopes, sc) }

// selects says whether a record of the window is in the packet's counts: observation kinds by scope, the rest by place.
func (p Params) selects(r Record) bool {
	if isObserved(str(r, "tool")) {
		return p.scopeWanted(str(r, "scope"))
	}
	return p.gateMatch(r)
}

// build makes the result of the chain b holds, and closes the chain when it cannot.
func (b *builder) build(ctx context.Context, maps []Mapping) (res *Result, err error) {
	defer func() {
		if err != nil {
			res, err = nil, errors.Join(err, b.c.close())
		}
	}()
	if len(b.p.Scopes) > 0 {
		b.scopes = append(b.scopes, b.p.Scopes...)
	} else {
		b.scopes = sortedKeys(b.c.scopes)
	}
	sort.Strings(b.scopes)

	pk := &Packet{Schema: Schema}
	b.header(pk, maps)
	// A report that does not count (evidence.StandingOf) is a record like any other for the coverage counts, and goes to notCounted;
	// the sections that say what happened never see it. One that is not about the change it names is still an outcome, an exception or
	// an outage of its own destination.
	whole := []section{b.coverage(), b.notCounted(), b.timeline()}
	changes, exceptions := b.changesSection(), b.exceptionsSection()
	parts := []section{b.filtered(), changes, b.humanCleared(), b.aiIdentities(), exceptions,
		b.observedSection(), b.policySection(), {done: b.acceptances}}
	n := 0
	if err := b.c.each(flagSelect, func(r Record) error {
		if n++; n%pageSize == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		for _, s := range whole {
			if s.add != nil {
				s.add(r)
			}
		}
		switch evidence.StandingOf(r) {
		case evidence.ReportNotCounted:
			return b.err
		case evidence.ReportNotItsChange:
			changes.add(r)
			exceptions.add(r)
			return b.err
		}
		for _, s := range parts {
			if s.add != nil {
				s.add(r)
			}
		}
		return b.err
	}); err != nil {
		return nil, err
	}
	probe(ctx, "replayed")
	parts[0].done(pk) // the filtered counts, which the exceptions section prints
	for _, s := range append(whole, parts[1:]...) {
		s.done(pk)
	}
	if err := b.valueLines(ctx, pk); err != nil {
		return nil, err
	}
	res = &Result{Packet: pk, Mappings: maps, c: b.c, ls: b.ls}
	pk.Assertions = b.evaluate(pk, maps)
	b.senderSigned(pk.Assertions)
	if err := b.carry(res); err != nil {
		return nil, err
	}
	if err := b.verification(ctx, pk, res); err != nil {
		return nil, err
	}
	trim(pk)
	b.c.release()
	probe(ctx, "built")
	return res, nil
}

func (b *builder) header(pk *Packet, maps []Mapping) {
	p := b.p
	h := Header{View: p.View, Title: p.Title, GeneratedAt: evidence.ISO(p.Now), Producer: "clearance " + p.Version,
		From: b.c.from, To: b.c.to, Scopes: b.scopes, ScopesNamed: len(p.Scopes) > 0, Filter: Filter{App: p.App, Env: p.Env, Cluster: p.Cluster},
		Sections:        sectionsByView[p.View],
		Chain:           ChainRef{Count: b.c.head.Count, Head: b.c.head.Head, Verified: true, FirstSeq: b.c.lo, LastSeq: b.c.hi, Window: b.c.window, Stream: b.stream},
		MirroredNotRead: b.c.mirrored.streams()}
	if h.Scopes == nil {
		h.Scopes = []string{}
	}
	for _, m := range maps {
		h.Mappings = append(h.Mappings, m.Key())
	}
	pk.Header = h
}

// assurance of a record as the packet counts it.
func (b *builder) assurance(r Record) string { return b.ls.assurance(seqOf(r)) }

func (b *builder) coverage() section {
	cv := Coverage{}
	by := map[string]int{}
	ass := map[string]int{}
	mx := map[string]*MatrixRow{}
	order := append([]string(nil), evidence.Coverage...)
	var degraded []Degraded
	add := func(r Record) {
		cv.Total++
		if evidence.StandingOf(r) != evidence.ReportNotCounted {
			degraded = degradedRecord(degraded, r)
		}
		cov := str(r, "coverage")
		if cov == "" {
			cov = evidence.CoverageAuthorizedAndVerified
		}
		a := b.assurance(r)
		by[cov]++
		ass[a]++
		row := mx[cov]
		if row == nil {
			row = &MatrixRow{Coverage: cov}
			mx[cov] = row
			if !contains(order, cov) {
				order = append(order, cov)
			}
		}
		row.Total++
		switch a {
		case store.AssuranceCheckpointed:
			row.Checkpoint++
		case store.AssuranceRecorded:
			row.Recorded++
		default:
			row.NotRecorded++
		}
	}
	done := func(pk *Packet) {
		// Every coverage state and every assurance state is listed, at zero too: a state left out would read as "none".
		for _, s := range order {
			cv.ByCoverage = append(cv.ByCoverage, Count{s, by[s]})
			if mx[s] == nil {
				mx[s] = &MatrixRow{Coverage: s}
			}
			cv.Matrix = append(cv.Matrix, *mx[s])
		}
		for _, s := range evidence.Assurance {
			cv.ByAssurance = append(cv.ByAssurance, Count{s, ass[s]})
		}
		// Observation scopes.
		cv.Scopes = []ScopeState{}
		for _, sc := range b.scopes {
			st := b.c.health.Statement(sc)
			ss := ScopeState{Scope: sc, Collector: len(st.Health.Sources) > 0, Statement: st, Text: st.Text}
			if !ss.Collector {
				ss.Text = fmt.Sprintf("Scope %s, %s to %s: blind. No collector has reported health for this scope, so nothing seen or unseen in it can be stated; "+
					"an empty list for it is not a clean one.", sc, st.From, st.To)
			}
			cv.Scopes = append(cv.Scopes, ss)
			si := st.Integrity
			cv.Integrity.Observations += si.Observations
			cv.Integrity.Verified += si.Verified
			cv.Integrity.Own += si.Own
			cv.Integrity.Later += si.Later
			cv.Integrity.Unverified += si.Unverified
		}
		cv.WindowVerified = len(cv.Scopes) > 0
		for _, s := range cv.Scopes {
			if !s.Collector || s.Statement.State != observe.Healthy || s.Statement.Truncated {
				cv.WindowVerified = false
			}
		}
		cv.Degraded = degradedScopes(degraded, cv.Scopes)
		cv.Text = coverageWords(cv)
		if n := MirroredNotice(pk.Header.MirroredNotRead); n != "" {
			cv.Text += " " + n
		}
		if b.stream != nil {
			cv.Text += " " + b.streamHeldWords()
		}
		pk.Coverage = cv
	}
	return section{add, done}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// degradedRecord adds the outage or break-glass window r tells of.
func degradedRecord(out []Degraded, r Record) []Degraded {
	switch str(r, "tool") {
	case gate.KindDegraded:
		o := obj(r, "outage")
		from, to := str(o, "from"), str(o, "to")
		d := Degraded{Kind: "core-outage", From: from, To: to, Seq: ptr(seqOf(r)), Reason: "a provider reported what it did while the core was unreachable"}
		if f, e1 := time.Parse(time.RFC3339, from); e1 == nil {
			if t, e2 := time.Parse(time.RFC3339, to); e2 == nil {
				d.Seconds = int64(t.Sub(f).Seconds())
			}
		}
		out = append(out, d)
	case gate.ToolBreakglassClose:
		w := obj(r, "window")
		bg := obj(r, "breakglass")
		d := Degraded{Kind: "break-glass", From: str(w, "from"), To: str(w, "to"), Seq: ptr(seqOf(r)),
			Reason: "break-glass " + str(bg, "id") + " on " + str(r, "target") + ": changes in it were not cleared first"}
		if f, e1 := time.Parse(time.RFC3339, d.From); e1 == nil {
			if t, e2 := time.Parse(time.RFC3339, d.To); e2 == nil {
				d.Seconds = int64(t.Sub(f).Seconds())
			}
		}
		out = append(out, d)
	}
	return out
}

// degradedScopes adds the scopes' stretches that were not healthy.
func degradedScopes(out []Degraded, scopes []ScopeState) []Degraded {
	if out == nil {
		out = []Degraded{}
	}
	for _, s := range scopes {
		for _, g := range s.Statement.Blind.Segments {
			kind := "feed-blind"
			if g.State == observe.Degraded {
				kind = "feed-degraded"
			}
			out = append(out, Degraded{Kind: kind, Scope: s.Scope, Source: g.Source, From: g.From, To: g.To, Seconds: g.Seconds,
				Reason: g.Reason, Seq: g.Seq})
		}
	}
	return out
}

func coverageWords(cv Coverage) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d records in the window", cv.Total)
	for _, c := range cv.ByCoverage {
		fmt.Fprintf(&sb, "; %s %d", c.State, c.Count)
	}
	sb.WriteString(". ")
	switch {
	case len(cv.Scopes) == 0:
		sb.WriteString("No observation scope was named or seen: no collector reported, so observation coverage is blind for this window.")
	case cv.WindowVerified:
		sb.WriteString("Every observed scope had a healthy feed for the whole window.")
	default:
		var bad []string
		for _, s := range cv.Scopes {
			if !s.Collector || s.Statement.State != observe.Healthy || s.Statement.Truncated {
				state := s.Statement.State
				if !s.Collector {
					state = observe.Blind + " (no collector)"
				}
				bad = append(bad, s.Scope+" "+state)
			}
		}
		sb.WriteString("Coverage was NOT verified for this window: " + strings.Join(bad, ", ") + ".")
	}
	if n := cv.Integrity.Observations; n > 0 {
		fmt.Fprintf(&sb, " Source verified for %d of %d observations (%d by the delivery's own verification, %d by a later verification of the same event).",
			cv.Integrity.Verified, n, cv.Integrity.Own, cv.Integrity.Later)
	}
	return sb.String()
}

// ---- changes ---------------------------------------------------------------------------------------------------

var changeTools = map[string]bool{"deploy.request": true, "deploy.clear": true, "deploy.deny": true, "deploy.expire": true,
	"deploy.revoke": true, "deploy.outcome": true, "deploy.exception": true, "deploy.attestation": true, "deploy.answer": true,
	"deploy.go": true, gate.KindDegraded: true}

func changeKey(r Record) string {
	ch := obj(r, "change")
	if id := str(ch, "id"); id != "" {
		return id
	}
	if t := str(ch, "tree"); t != "" {
		return fmt.Sprintf("%s/%s@%s", str(r, "app"), str(ch, "env"), cut(t, 12))
	}
	return fmt.Sprintf("seq-%d", seqOf(r))
}

func subjectOf(r Record) *Subject {
	s := obj(r, "subject")
	if s == nil {
		return nil
	}
	dg := obj(s, "digests")
	return &Subject{Kind: str(s, "kind"), Name: str(s, "name"), SHA256: str(dg, "sha256"), GitCommit: str(dg, "gitCommit"), VariableSet: str(dg, "variableSet")}
}

func reporterOf(r Record) Reporter {
	p := obj(r, "provider")
	rep := Reporter{Name: str(p, "name"), Version: str(p, "version"), Conformance: str(p, "conformance")}
	return rep
}

func healthOf(v any) string {
	switch h := v.(type) {
	case string:
		return h
	case map[string]any:
		for _, k := range []string{"state", "status", "result"} {
			if s := str(h, k); s != "" {
				return s
			}
		}
	}
	return ""
}

func (b *builder) changesSection() section {
	byChange := map[string]*Change{}
	cleared := map[string]bool{} // by change key: its subject is that of the clear that ended its wait
	var order []*Change
	apps := applies{b: b, clears: map[*Change]*clearance{}, last: map[string]*Change{}}
	add := func(r Record) {
		tool := str(r, "tool")
		if tool == gate.KindReadback && str(r, "boundary") == "deployment" {
			b.noteValues(changeKey(r), r) // says what was checked of a change; it is no change of its own
			return
		}
		if !changeTools[tool] || str(r, "boundary") != "deployment" {
			return
		}
		notIts := evidence.StandingOf(r) == evidence.ReportNotItsChange
		if (tool == gate.KindException || tool == gate.KindDegraded) && (notIts || str(obj(r, "change"), "id") == "") {
			return // a report about no registered change is an exception row, not a change
		}
		key := changeKey(r)
		if notIts {
			// The change it names stays as it is. Something was applied at the report's own destination all the same, and nobody
			// cleared it as that: a row of its own, so that a wrong id hides no apply from the assertions.
			key = fmt.Sprintf("seq-%d", seqOf(r))
		}
		c := byChange[key]
		if c == nil {
			cluster, env := place(r)
			ch := obj(r, "change")
			if env == "" {
				env = str(ch, "env")
			}
			c = &Change{ID: key, App: str(r, "app"), Env: env, Place: cluster, State: "holding", FirstTS: b.ts(r)}
			if c.App == "" {
				c.App = str(ch, "app")
			}
			byChange[key] = c
			order = append(order, c)
		}
		c.Seqs = append(c.Seqs, seqOf(r))
		b.noteValues(key, r)
		if s := subjectOf(r); s != nil {
			// A waiting change can take another tree, so its first record is not what was cleared. The clear that ended the
			// wait names that; before it, the newest record of the gate does. What a provider reports replaces neither.
			ended := evidence.ClearEndedWait(r)
			core := str(obj(r, "provider"), "name") == evidence.CoreProviderName
			if c.Subject == nil || core && (ended || !cleared[key]) {
				c.Subject = s
			}
			cleared[key] = cleared[key] || core && ended
		}
		if t := i64p(obj(r, "change")["tier"]); t != nil {
			c.Tier = t
		}
		if oc := opClass(r); len(oc) > 0 {
			c.OperationalClass, c.ClassMapping = oc, str(r, "class_mapping")
		}
		if a := str(r, "agent"); a != "" && c.Agent == "" {
			c.Agent = a
		}
		if ap := obj(r, "apply_path"); ap != nil && str(ap, "declared") != "" {
			// The newest record's: a re-registration of a holding change is assessed again.
			c.ApplyPath = &ApplyPath{Declared: str(ap, "declared"), Status: str(ap, "status")}
		}
		switch tool {
		case "deploy.request":
			c.Request = ptr(seqOf(r))
			if str(r, "decision") == "deny" {
				c.State = "denied"
			}
		case "deploy.clear":
			if !evidence.ClearEndedWait(r) {
				break // an approval: its seq is in Seqs, and the change is as it was
			}
			c.Clear, c.State = ptr(seqOf(r)), "cleared"
			if cb := str(r, "cleared_by"); cb != "" {
				c.ClearedBy = cb
			}
			c.ClearVerified = verifiedField(r, "decision") && verifiedField(r, "tier")
			apps.cleared(c, r)
		case "deploy.deny":
			c.State = "denied"
		case "deploy.expire", "deploy.revoke":
			apps.ended(c, r)
			// A token revoked or lapsed after the change was applied does not undo what the outcome says.
			if c.State == "holding" || c.State == "cleared" {
				c.State = map[string]string{"deploy.expire": "expired", "deploy.revoke": "revoked"}[tool]
			}
		case gate.KindException:
			apps.ended(c, r)
			// As in the gate: nothing landed after a refused attempt, and a change that was denied, or let through in an outage, stays that.
			if str(obj(r, "exception"), "kind") != gate.KindAttemptedRefused && c.State != gate.StateDenied && c.State != gate.StateDegraded {
				c.State = gate.StateException
			}
			c.Exceptions = append(c.Exceptions, seqOf(r))
		case gate.KindDegraded:
			if b.c.landed[seqOf(r)] {
				c.State = gate.StateDegraded
			}
		case "deploy.outcome":
			o := b.outcomeOf(r)
			fail := o.saysFailed()
			if o.Rollback == nil && c.Outcome != nil {
				o.Rollback = c.Outcome.Rollback // a rollback reported earlier stands until another says otherwise
			}
			c.Outcome = o
			c.Failed = c.Failed || fail // once failed, always listed as failed, whatever came after
			switch {
			case fail:
				c.State = "failed"
			case o.Applied != nil && *o.Applied && c.Failed:
				c.State = "rolled-back"
			case o.Applied != nil && *o.Applied:
				c.State = "applied"
			}
			if word := apps.outcome(c, r); word != "" && !fail {
				c.State = word // applied, but not under the clearance: the state stays what ended that
			}
		case "deploy.attestation":
			at := obj(r, "attestation")
			c.Attestation = &Attestation{Seq: seqOf(r), Digest: str(at, "digest"), Backend: str(at, "backend"), RekorLogIndex: i64p(at["rekor_log_index"])}
		}
	}
	return section{add, func(pk *Packet) {
		pk.Changes = make([]Change, 0, len(order))
		for _, c := range order {
			pk.Changes = append(pk.Changes, *c)
		}
	}}
}

func failedHealth(h string) bool {
	switch strings.ToLower(h) {
	case "degraded", "failed", "unhealthy", "missing", "error", "fail":
		return true
	}
	return false
}

// saysFailed is whether the report says that the deployment failed.
func (o *Outcome) saysFailed() bool {
	return o.Applied != nil && !*o.Applied || o.Error != "" || failedHealth(o.Health)
}

func (b *builder) outcomeOf(r Record) *Outcome {
	oc := obj(r, "outcome")
	o := &Outcome{Seq: seqOf(r), TS: b.ts(r), Applied: boolp(oc["applied"]), Reporter: reporterOf(r), Health: healthOf(oc["health"]),
		Error: short(oc["error"], 200)}
	if m := boolp(r["matched"]); m != nil && verifiedField(r, "matched") {
		o.Matched, o.Verified = m, true
	} else if m := boolp(oc["matched"]); m != nil {
		o.Matched = m
	}
	if ds, ok := oc["digests"].(map[string]any); ok {
		for _, k := range sortedKeys(ds) {
			if s, ok := ds[k].(string); ok {
				o.Digest = s
				break
			}
		}
	}
	if o.Digest == "" {
		o.Digest = str(oc, "digest")
	}
	if rb := obj(oc, "rollback"); rb != nil {
		o.Rollback = &Rollback{Available: boolp(rb["available"]), Used: boolp(rb["used"]), To: str(rb, "to")}
	}
	if o.Reporter.Name == "" {
		o.Reporter.Name = "clearance"
	}
	return o
}

// ---- human-cleared ---------------------------------------------------------------------------------------------

// approvalKey is what an approval's own record and the clear that lists the approval both say: the change and its tree, the
// person, and when. The tree, because the person can approve again once the change takes another one, in the same second.
type approvalKey struct{ change, tree, person, at string }

func (b *builder) humanCleared() section {
	out := []HumanChange{}
	approvals := map[approvalKey][]int64{} // the deploy.clear records seen, by who wrote them and when
	add := func(r Record) {
		if str(r, "tool") != "deploy.clear" {
			return
		}
		id, tree := str(obj(r, "change"), "id"), str(obj(r, "change"), "tree")
		if id != "" {
			k := approvalKey{id, tree, str(r, "principal"), str(r, "ts")}
			approvals[k] = append(approvals[k], seqOf(r))
		}
		if !evidence.ClearEndedWait(r) {
			return // the clear that ends the wait lists every approval that counted
		}
		l, _ := r["approvals"].([]any)
		if len(l) == 0 {
			return
		}
		hc := HumanChange{Change: changeKey(r), App: str(r, "app"), Env: str(obj(r, "change"), "env"), Tier: i64p(obj(r, "change")["tier"]), ClearSeq: seqOf(r)}
		var as []token.Approval
		for _, x := range l {
			m, _ := x.(map[string]any)
			a := Approver{Person: str(m, "person"), Sub: str(m, "sub"), Iss: str(m, "iss"), Role: str(m, "role"),
				Via: str(m, "via"), At: str(m, "at"), Kind: str(m, "kind"), OwnChangeCheck: str(m, "own_change_check")}
			if seqs := approvals[approvalKey{id, tree, a.Person, a.At}]; len(seqs) == 1 { // more than one: not known which
				a.ApprovalSeq = ptr(seqs[0])
			}
			hc.Approvers = append(hc.Approvers, a)
			as = append(as, token.Approval{Sub: str(m, "sub"), Iss: str(m, "iss"), Person: str(m, "person"), Via: str(m, "via"),
				Role: str(m, "role"), At: str(m, "at"), Kind: str(m, "kind")})
		}
		var before, unknown []string
		for _, a := range hc.Approvers {
			switch {
			case a.ApprovalSeq != nil:
			case a.At != "" && a.At < b.c.from && len(approvals[approvalKey{id, tree, a.Person, a.At}]) == 0:
				before = append(before, a.Person)
			default:
				unknown = append(unknown, a.Person)
			}
		}
		hc.Statement = token.ApproversStatement(as)
		hc.Printed = hc.Statement
		if hc.Printed == "" {
			hc.Printed = "approvers: not provable from the records (an approval has no recorded kind, or two share a subject)"
		}
		if len(before) > 0 {
			hc.Printed += "; approval recorded before this packet's window, so its record is not named: " + strings.Join(before, ", ")
		}
		if len(unknown) > 0 {
			hc.Printed += "; no single record of this packet fits the approval, so none is named: " + strings.Join(unknown, ", ")
		}
		out = append(out, hc)
	}
	return section{add, func(pk *Packet) { pk.HumanCleared = out }}
}

// ---- AI identities ---------------------------------------------------------------------------------------------

func (b *builder) aiIdentities() section {
	m := map[string]*AIIdentity{}
	add := func(r Record) {
		ag := str(r, "agent")
		if ag == "" || isObserved(str(r, "tool")) {
			return
		}
		if t := str(r, "tool"); t == "deploy.refuse" || t == "deploy.people" {
			return // about a person clearing, not the agent: no denied count, no principal, no record of its own
		}
		a := m[ag]
		if a == nil {
			a = &AIIdentity{Agent: ag, FirstTS: b.ts(r), LastTS: b.ts(r)}
			m[ag] = a
		}
		a.Records++
		switch str(r, "decision") {
		case "allow":
			a.Allowed++
		case "deny":
			a.Denied++
		}
		a.Principals = addUnique(a.Principals, str(r, "principal"))
		a.ModelVersions = addUnique(a.ModelVersions, str(r, "model_version"))
		if str(r, "boundary") == "deployment" {
			a.Changes = addUnique(a.Changes, changeKey(r))
		}
		a.Provenance = addUnique(a.Provenance, str(obj(r, "provenance"), "level"))
		if t := b.ts(r); t < a.FirstTS {
			a.FirstTS = t
		} else if t > a.LastTS {
			a.LastTS = t
		}
	}
	return section{add, func(pk *Packet) {
		pk.AIIdentities = []AIIdentity{}
		for _, k := range sortedKeys(m) {
			pk.AIIdentities = append(pk.AIIdentities, *m[k])
		}
	}}
}

// ---- policy ----------------------------------------------------------------------------------------------------

func (b *builder) policySection() section {
	out := []PolicyEvent{}
	lastRef, lastVer := "", ""
	add := func(r Record) {
		tool := str(r, "tool")
		switch {
		case tool == "deploy.config":
			if str(r, "enforcement") == "" {
				return // the core always sets it; a record without it is not a mode change
			}
			out = append(out, PolicyEvent{Seq: seqOf(r), TS: b.ts(r), Kind: tool, Name: str(r, "principal"),
				Detail: short(r["result"], 160)})
		case strings.HasPrefix(tool, "definition."):
			out = append(out, PolicyEvent{Seq: seqOf(r), TS: b.ts(r), Kind: tool, Name: str(obj(r, "subject"), "name"),
				Digest: str(obj(r, "subject"), "sha256"), Detail: short(r["result"], 160)})
		case str(r, "boundary") == "deployment":
			pol := obj(r, "policy")
			if pol == nil {
				return
			}
			ref, ver := str(pol, "ref"), str(pol, "version")
			if ref == "" && ver == "" || ref == lastRef && ver == lastVer {
				return
			}
			k := "policy-in-force"
			out = append(out, PolicyEvent{Seq: seqOf(r), TS: b.ts(r), Kind: k, Ref: ref, Version: ver,
				Detail: "first record under this policy in the window"})
			lastRef, lastVer = ref, ver
		}
	}
	return section{add, func(pk *Packet) { pk.Policy = out }}
}

// ---- acceptances -----------------------------------------------------------------------------------------------

// NoReceipts is what the Acceptances section says while the chain holds no receipt.
const NoReceipts = "No acceptance receipts have been recorded for this packet or for earlier ones. Receipts are the signed " +
	"acceptances assurance recipients return; none is in the chain this packet was read from, and nothing here is inferred."

// ToolReceipt is the chain record the core writes when it accepts a recipient's receipt (P-1).
const ToolReceipt = "packet.receipt"

// acceptances carries every receipt the chain holds, in record order, each exactly as the core recorded it. A receipt
// whose record cannot be read back (a hand-edited store) is left out: the verifier would fail it, and the chain
// verification that opened this job already refused a chain whose records do not hash. The key revocations are those of
// the keys the receipts were signed with, in record order, the first of a key only (the core records a key's revocation
// once). Both kinds of record are carried too, so they are bound by the chain checks and the proofs.
func (b *builder) acceptances(pk *Packet) {
	pk.Acceptances = Acceptances{Status: "none-recorded", Statement: NoReceipts, Receipts: append([]Receipt{}, b.c.receipts...),
		KeyRevocations: b.c.revocations}
	if n := len(pk.Acceptances.Receipts); n > 0 {
		pk.Acceptances.Status = "recorded"
		pk.Acceptances.Statement = fmt.Sprintf("%d acceptance receipt(s) recorded for earlier packets, each signed by the recipient's own key and recorded in the chain; "+
			"`clearance verify` checks each signature again offline.", n)
	}
}

// ToolKeyRevoke is the chain record the core writes when an admin revokes a key a recipient registered.
const ToolKeyRevoke = "assurance.key.revoke"

// keyRevocation reads the revocation of a recipient's key. The record is one coreRevocation says the core wrote.
func keyRevocation(r Record) (KeyRevocation, bool) {
	rv := obj(r, "revocation")
	asOf := str(rv, "as_of")
	if str(rv, "kind") != "recipient-key" || asOf == "" {
		return KeyRevocation{}, false
	}
	if _, err := time.Parse(time.RFC3339, asOf); err != nil {
		return KeyRevocation{}, false
	}
	return KeyRevocation{Seq: seqOf(r), RecordHash: str(r, "hash"), Recipient: str(rv, "recipient"), KeyID: str(rv, "key_id"), AsOf: asOf,
		RevokedAt: str(r, "ts")}, true
}

// coreRevocation is true for a record the core wrote as a revocation record (see server.coreRecordWith).
func coreRevocation(r Record) bool {
	if str(obj(r, "provider"), "name") != evidence.CoreProviderName || str(r, "boundary") != "deployment" {
		return false
	}
	vs, _ := r["verified"].([]any)
	tool, f := false, false
	for _, v := range vs {
		switch v {
		case "tool":
			tool = true
		case "revocation":
			f = true
		}
	}
	return tool && f
}

// receiptOf reads a packet.receipt record into the section's row. The printed fields come from the signed payload.
func receiptOf(r Record) (Receipt, bool) {
	rec := obj(r, "receipt")
	env := rec["envelope"]
	if env == nil {
		return Receipt{}, false
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return Receipt{}, false
	}
	pl, err := receipt.Read(raw)
	if err != nil {
		return Receipt{}, false
	}
	out := Receipt{Seq: seqOf(r), RecordHash: str(r, "hash"), PacketID: pl.PacketID, PacketDigest: pl.PacketDigest, Delivery: pl.Delivery,
		Recipient: pl.Recipient, Engagement: pl.Engagement, Mappings: pl.Mappings, Checkpoint: pl.Checkpoint, Verdict: pl.Verdict,
		Notes: pl.ControlNotes, SignedAt: pl.SignedAt, KeyID: str(rec, "key_id"), PayloadSHA256: str(rec, "payload_sha256"), Envelope: raw}
	if k := obj(rec, "key"); k != nil {
		if kr, err := json.Marshal(k); err == nil {
			var jwk token.JWK
			if json.Unmarshal(kr, &jwk) == nil {
				out.Key = &jwk
			}
		}
	}
	if out.Notes == nil {
		out.Notes = map[string]string{}
	}
	return out, true
}

// timeline is the incident view's: its records in time order.
func (b *builder) timeline() section {
	if b.p.View != ViewIncident {
		return section{done: func(*Packet) {}}
	}
	var out []TimelineEntry
	add := func(r Record) {
		tool := str(r, "tool")
		if !changeTools[tool] && !strings.HasPrefix(tool, "breakglass.") && !isObserved(tool) {
			return
		}
		if tool == evidence.KindHealth {
			return
		}
		d := short(r["result"], 120)
		if d == "" {
			d = strings.TrimSpace(str(r, "app") + " " + str(r, "target"))
		}
		switch evidence.StandingOf(r) {
		case evidence.ReportNotCounted:
			d = notCountedWords + d
		case evidence.ReportNotItsChange:
			d = notItsChangeWords + d
		}
		out = append(out, TimelineEntry{TS: b.ts(r), Seq: seqOf(r), Kind: tool, Detail: d})
	}
	return section{add, func(pk *Packet) {
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].TS != out[j].TS {
				return out[i].TS < out[j].TS
			}
			return out[i].Seq < out[j].Seq
		})
		pk.Timeline = out
	}}
}

// These begin the timeline's line for a report that is in the packet's reports_not_counted.
const (
	notCountedWords   = "a report that does not count: "
	notItsChangeWords = "a report that is not about the change it names: "
)

// notCounted lists the reports that do not count, or not for the change they name. None: the packet has no such member.
func (b *builder) notCounted() section {
	var rows []NotCounted
	add := func(r Record) {
		if evidence.StandingOf(r) == evidence.ReportCounts {
			return
		}
		cluster, env := place(r)
		app := str(r, "app")
		if app == "" {
			app = str(obj(r, "change"), "app")
		}
		n := NotCounted{Seq: seqOf(r), TS: b.ts(r), Kind: str(r, "tool"), Change: str(obj(r, "change"), "id"), App: app, Env: env,
			Cluster: cluster, Reporter: reporterOf(r), Principal: str(obj(r, "caller"), "principal"), Reason: str(r, evidence.Unattached)}
		if evidence.StandingOf(r) == evidence.ReportNotCounted {
			switch n.Kind {
			case "deploy.outcome":
				o := b.outcomeOf(r)
				n.mayBeApply, n.failed = o.Applied == nil || *o.Applied, o.saysFailed()
			case gate.KindException:
				n.class = exceptionClass(str(obj(r, "exception"), "kind"))
			case gate.KindDegraded:
				n.class = ClassDegraded
			}
		}
		rows = append(rows, n)
	}
	return section{add, func(pk *Packet) { pk.NotCounted = rows }}
}

// trim drops the sections a view does not carry (the coverage statement and the verification never go).
func trim(pk *Packet) {
	keep := map[string]bool{}
	for _, s := range pk.Header.Sections {
		keep[s] = true
	}
	if !keep["control_assertions"] {
		pk.Assertions = []Control{}
	}
	if !keep["human_cleared_changes"] {
		pk.HumanCleared = []HumanChange{}
	}
	if !keep["ai_identities"] {
		pk.AIIdentities = []AIIdentity{}
	}
	if !keep["policy_changes"] {
		pk.Policy = []PolicyEvent{}
	}
}

// filtered sums the noise-filtered checks of the collectors' health records that fall in the window (and, when
// scopes are named, in those scopes): the per-rule counts of events the observation pipeline's noise rules dropped.
// A caller that has its own counts passes them in Params.Filtered and the records are not consulted. Rules of different
// rule sets are different rows: a count belongs to the rule set it was made under.
func (b *builder) filtered() section {
	if b.p.Filtered != nil {
		return section{done: func(*Packet) {}}
	}
	type key struct{ rule, set string }
	counts := map[key]*FilteredRule{}
	var order []*FilteredRule
	add := func(r Record) {
		if str(r, "tool") != evidence.KindHealth {
			return
		}
		checks, _ := obj(r, "health")["checks"].([]any)
		for _, c := range checks {
			m, _ := c.(map[string]any)
			if str(m, "name") != observe.FilteredCheck {
				continue
			}
			f, ok := observe.ParseFiltered(str(m, "detail"))
			if !ok {
				continue
			}
			for _, fr := range f.Filtered {
				k := key{fr.Rule, f.RuleSet}
				if counts[k] == nil {
					counts[k] = &FilteredRule{Rule: fr.Rule, RuleSet: f.RuleSet, Why: fr.Why}
					order = append(order, counts[k])
				}
				counts[k].Count += fr.Count
			}
		}
	}
	return section{add, func(*Packet) {
		for _, f := range order {
			b.p.Filtered = append(b.p.Filtered, *f)
		}
	}}
}
