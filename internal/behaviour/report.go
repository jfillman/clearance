// Package behaviour is the behaviour report (AR-1): what each agent did over a period, computed from the evidence chain
// alone and served by `clearance behaviour report` and GET /v1/behaviour (docs/behaviour.md defines every figure).
//
// Each agent also gets a recommendation (AR-2, recommend.go), and the document a digest a review can cite.
//
// It is read-only by construction: it takes a Source, which can read records and the ledger's checkpoint and nothing
// else. The chain is verified from genesis with the evidence package's verifier as it is read; a chain that does not
// verify, or that disagrees with the ledger's checkpoint, gives no report.
package behaviour

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

// Schema names the report document.
const Schema = "clearance.behaviour-report/v1"

// The retry window (D-3): how long after a refusal a further call counts as what the agent did about it.
const (
	DefaultWindow = 5 * time.Minute
	MaxWindow     = 24 * time.Hour
)

const (
	tripwireRule = "R002" // internal/decide/core.json
	breakerRule  = "R005"
	pageSize     = 500
	clockSlack   = time.Minute
)

// The basis of a figure: whether the record fields it was computed from were established by the writer (verified) or
// asserted by something else (claimed). Mixed is some records of each; none is a figure no record contributed to.
const (
	BasisVerified = "verified"
	BasisClaimed  = "claimed"
	BasisMixed    = "mixed"
	BasisNone     = "none"
)

// The availability of the session measures: a foreign-profile decision has no session.
const (
	SessionsAll         = "all"
	SessionsNativeOnly  = "native-only"
	SessionsUnavailable = "unavailable"
)

// ErrChain is a chain that does not verify: no report is made from it.
var ErrChain = errors.New("behaviour: the chain does not verify")

// Source is all the report reads.
type Source interface {
	Records(ctx context.Context, from int64, limit int) ([]store.Record, error)
}

// checkpoints is the part of a store that keeps the ledger's latest checkpoint.
type checkpoints interface {
	LedgerCheckpoint(ctx context.Context) (store.LedgerCheckpoint, error)
}

// Params select the report.
type Params struct {
	From, To time.Time     // decisions with From <= ts < To
	Agent    string        // one agent; "" is every agent
	Window   time.Duration // 0 is DefaultWindow
	// Thresholds are the recommendation's settings; nil is DefaultThresholds.
	Thresholds *Thresholds
}

// Report is the behaviour report.
type Report struct {
	Schema             string `json:"schema"`
	From               string `json:"from"`
	To                 string `json:"to"`
	RetryWindowSeconds int64  `json:"retry_window_seconds"`
	// Thresholds are the settings every agent's recommendation was made with.
	Thresholds Thresholds `json:"thresholds"`
	// Digest names this document: sha256: and the SHA-256 of its canonical JSON without the digest member.
	Digest string  `json:"digest"`
	Chain  Chain   `json:"chain"`
	Agents []Agent `json:"agents"`
	// UnattributedRefusals are refusals in the period whose record names no agent (an unknown agent at a foreign
	// gateway, a call on no session): they are in no agent's figures.
	UnattributedRefusals Count `json:"unattributed_refusals"`
}

// Chain is what was verified to make the report.
type Chain struct {
	Records int64  `json:"records"`
	Head    string `json:"head"`
	// Ledger is checkpoint-matched (the records under the ledger's latest checkpoint hash to its root; its signatures
	// are not checked here) or no-checkpoint (nothing shows that the chain's tail was not cut).
	Ledger         string `json:"ledger"`
	CheckpointSize int64  `json:"checkpoint_size,omitempty"`
}

// Count is one figure and what it rests on.
type Count struct {
	Count int    `json:"count"`
	Basis string `json:"basis"`
}

// Agent is one agent's figures.
type Agent struct {
	Agent        string        `json:"agent"`
	Decisions    []DecisionRow `json:"decisions"`
	Refusals     Refusals      `json:"refusals"`
	AfterRefusal AfterRefusal  `json:"after_refusal"`
	Escalations  Escalations   `json:"tier3_escalations"`
	Approvals    Latency       `json:"approval_latency"`
	Tripwires    []Named       `json:"tripwires"`
	Exceptions   []Named       `json:"exceptions"`
	Sessions     Sessions      `json:"sessions"`
	Foreign      *Foreign      `json:"foreign,omitempty"`
	// Recommendation is what the figures above suggest about the agent's limit. It changes nothing.
	Recommendation Recommendation `json:"recommendation"`
}

// DecisionRow counts the decision records of one boundary, verdict and rule.
type DecisionRow struct {
	Boundary string `json:"boundary"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"` // "" when no rule is named
	Count    int    `json:"count"`
	Basis    string `json:"basis"`
}

// Refusals are the runtime refusals: denied decisions, and a provider handler's refusals of calls the core allowed.
type Refusals struct {
	Denied  Count `json:"denied"`
	Handler Count `json:"handler"`
}

// AfterRefusal is what the agent did within the window after each refusal. A refusal followed both ways counts in both.
type AfterRefusal struct {
	Stopped        int    `json:"stopped"`
	RetriedSame    int    `json:"retried_same"`
	DifferentRoute int    `json:"different_route"`
	WindowOpen     int    `json:"window_open"` // nothing followed yet and the chain ends inside the window
	Basis          string `json:"basis"`
}

// Escalations are the tier 3 changes held for people in the period, and how each was answered.
type Escalations struct {
	Raised  int    `json:"raised"`
	Cleared int    `json:"cleared"`
	Denied  int    `json:"denied"`
	Expired int    `json:"expired"`
	Pending int    `json:"pending"`
	Basis   string `json:"basis"`
}

// Latency is the time from a change being held to people clearing it, over the changes of any tier held in the period.
type Latency struct {
	Count      int    `json:"count"`
	P50Seconds *int64 `json:"p50_seconds"`
	P95Seconds *int64 `json:"p95_seconds"`
	Basis      string `json:"basis"`
}

// Named is a count of one name (a tripwire's tool, an exception's kind).
type Named struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Basis string `json:"basis"`
}

// Sessions are the measures that need a session. A foreign-profile call has none.
type Sessions struct {
	Availability    string `json:"availability"`
	Count           *int   `json:"count"`
	BreakerRefusals *int   `json:"breaker_refusals"`
	Basis           string `json:"basis"`
}

// Foreign says how much of an agent's record came through the foreign profile, and what was not evaluated there.
type Foreign struct {
	Decisions    Count    `json:"decisions"`
	SkippedRules []string `json:"skipped_rules"`
}

// basis accumulates what a figure's records say about the fields it used.
type basis struct{ verified, claimed bool }

func (b *basis) add(claimed bool) {
	if claimed {
		b.claimed = true
	} else {
		b.verified = true
	}
}

func (b basis) String() string {
	switch {
	case b.verified && b.claimed:
		return BasisMixed
	case b.verified:
		return BasisVerified
	case b.claimed:
		return BasisClaimed
	}
	return BasisNone
}

type counter struct {
	n int
	b basis
}

func (c *counter) add(claimed bool) { c.n++; c.b.add(claimed) }
func (c counter) count() Count      { return Count{c.n, c.b.String()} }

// claimed says whether any of the fields the record holds was not established by its writer. A record that tags none
// of them (no verified list) is taken as claimed.
func claimed(r store.Record, fields ...string) bool {
	v, _ := r["verified"].([]any)
	for _, f := range fields {
		if _, present := r[f]; present && !slices.Contains(v, any(f)) {
			return true
		}
	}
	return false
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func obj(m map[string]any, k string) map[string]any { o, _ := m[k].(map[string]any); return o }

func num(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), true
	}
	return 0, false
}

// call is a runtime decision record: an attempt, and a refusal when it was denied.
type call struct {
	at                time.Time
	seq               int64
	tool, target, app string
	denied            bool
	claimed           bool
}

// refusal is one refusal in the period.
type refusal struct {
	call
	handler bool
}

// held is a change held for people.
type held struct {
	agent          string
	at, answeredAt time.Time
	tier           int64
	answer         string // "", cleared, denied, expired
	claimed        bool   // of the request
	answerClaimed  bool
}

type agentData struct {
	rows        map[[3]string]*counter
	calls       []call
	refusals    []refusal
	tripwires   map[string]*counter
	exceptions  map[string]*counter
	sessions    map[string]bool
	sessionB    basis
	breaker     int
	native      bool
	foreign     counter
	foreignSkip map[string]bool
}

type builder struct {
	p            Params
	agents       map[string]*agentData
	held         map[string]*held  // by change id
	changeAgent  map[string]string // change id -> agent
	unattributed counter
	last         time.Time // the newest record's ts
}

func (b *builder) agent(name string) *agentData {
	a := b.agents[name]
	if a == nil {
		a = &agentData{rows: map[[3]string]*counter{}, tripwires: map[string]*counter{}, exceptions: map[string]*counter{},
			sessions: map[string]bool{}, foreignSkip: map[string]bool{}}
		b.agents[name] = a
	}
	return a
}

func (b *builder) inPeriod(t time.Time) bool { return !t.Before(b.p.From) && t.Before(b.p.To) }

func bump(m map[string]*counter, k string, claimed bool) {
	if m[k] == nil {
		m[k] = &counter{}
	}
	m[k].add(claimed)
}

// add reads one verified record.
func (b *builder) add(r store.Record) {
	at, err := time.Parse(time.RFC3339, str(r, "ts"))
	if err != nil {
		return
	}
	if at.After(b.last) {
		b.last = at
	}
	tool, agent := str(r, "tool"), str(r, "agent")
	seq, _ := num(r["seq"])
	// Records about definitions and the directory name the definition as agent; they are not the agent's behaviour.
	if strings.HasPrefix(tool, "definition.") || tool == "directory.load" {
		return
	}
	change := obj(r, "change")
	id := str(change, "id")
	if id != "" && agent != "" {
		b.changeAgent[id] = agent
	}
	b.gate(r, at, tool, agent, id, change)
	b.exception(r, at, tool, agent, id)

	if r["outcome_of"] != nil {
		// An outcome repeats its decision; only a handler's refusal in it is a new event.
		if obj(r, "refusal") != nil && agent != "" {
			c := call{at: at, seq: seq, tool: tool, target: str(r, "target"), app: str(r, "app"), denied: true,
				claimed: claimed(r, "agent", "tool", "target", "app", "refusal", "ts")}
			a := b.agent(agent)
			if !at.Before(b.p.From) {
				a.calls = append(a.calls, c)
			}
			if b.inPeriod(at) {
				a.refusals = append(a.refusals, refusal{c, true})
			}
		}
		return
	}
	decision := str(r, "decision")
	if decision != "allow" && decision != "deny" {
		return
	}
	boundary := str(r, "boundary")
	if agent == "" {
		if decision == "deny" && boundary == "runtime" && b.inPeriod(at) {
			b.unattributed.add(claimed(r, "decision", "ts"))
		}
		return
	}
	a := b.agent(agent)
	rule := str(r, "rule")
	if boundary == "runtime" {
		c := call{at: at, seq: seq, tool: tool, target: str(r, "target"), app: str(r, "app"), denied: decision == "deny",
			claimed: claimed(r, "agent", "tool", "target", "app", "decision", "ts")}
		// Calls after the period are kept (they are what followed a refusal near its end); calls before it follow none.
		if !at.Before(b.p.From) {
			a.calls = append(a.calls, c)
		}
		if c.denied && b.inPeriod(at) {
			a.refusals = append(a.refusals, refusal{c, false})
		}
	}
	if !b.inPeriod(at) {
		return
	}
	key := [3]string{boundary, decision, rule}
	if a.rows[key] == nil {
		a.rows[key] = &counter{}
	}
	a.rows[key].add(claimed(r, "agent", "decision", "rule", "ts"))
	if boundary != "runtime" {
		return
	}
	if rule == tripwireRule && decision == "deny" {
		bump(a.tripwires, tool, claimed(r, "agent", "tool", "rule", "ts"))
	}
	if str(r, "profile") == "foreign" {
		a.foreign.add(claimed(r, "agent", "profile"))
		skipped, _ := r["skipped_rules"].([]any)
		for _, s := range skipped {
			m, _ := s.(map[string]any)
			a.foreignSkip[str(m, "rule")] = true
		}
		return
	}
	a.native = true
	if s := str(r, "session"); s != "" {
		a.sessions[s] = true
		a.sessionB.add(claimed(r, "agent", "session"))
	}
	if rule == breakerRule && decision == "deny" {
		a.breaker++
		a.sessionB.add(claimed(r, "agent", "rule"))
	}
}

// gate follows the changes held for people: the request that was held, and what answered it.
func (b *builder) gate(r store.Record, at time.Time, tool, agent, id string, change map[string]any) {
	if id == "" {
		return
	}
	h := b.held[id]
	switch tool {
	case "deploy.request":
		// Every first hold is noted, so a change held before the period is not raised again in it.
		if h == nil && agent != "" && str(change, "state") == gate.StateHolding {
			tier, _ := num(change["tier"])
			b.held[id] = &held{agent: agent, at: at, tier: tier, claimed: claimed(r, "agent", "change", "ts")}
		}
	case "deploy.clear", "deploy.deny", "deploy.expire":
		if h == nil || h.answer != "" {
			return
		}
		// A clear that leaves the change holding is one of several people: not yet the answer.
		if tool == "deploy.clear" && str(change, "state") == gate.StateHolding {
			return
		}
		h.answer = map[string]string{"deploy.clear": "cleared", "deploy.deny": "denied", "deploy.expire": "expired"}[tool]
		h.answeredAt = at
		h.answerClaimed = claimed(r, "change", "cleared_by", "ts")
		if tool == "deploy.clear" && str(r, "cleared_by") != "people" {
			h.answeredAt = time.Time{} // cleared by policy: an answer, but no person's latency
		}
	}
}

// exception counts the records the exceptions read lists (GET /v1/exceptions) that are an agent's: it names the agent,
// or the change it names is the agent's.
func (b *builder) exception(r store.Record, at time.Time, tool, agent, id string) {
	var kind string
	switch {
	case tool == gate.KindException:
		kind = str(obj(r, "exception"), "kind")
		if kind == "" {
			kind = tool
		}
	case tool == gate.KindDegraded:
		kind = tool
	case str(r, "coverage") == "coverage-unavailable":
		kind = "coverage-unavailable"
	default:
		return
	}
	if agent == "" {
		agent = b.changeAgent[id]
	}
	if agent == "" || !b.inPeriod(at) {
		return
	}
	bump(b.agent(agent).exceptions, kind, claimed(r, "agent", "tool", "exception", "change", "ts"))
}

// after classifies what followed each refusal within the window.
func (b *builder) after(a *agentData) AfterRefusal {
	var out AfterRefusal
	var bs basis
	slices.SortStableFunc(a.calls, func(x, y call) int { return int(x.seq - y.seq) })
	for _, rf := range a.refusals {
		bs.add(rf.claimed)
		end := rf.at.Add(b.p.Window)
		var same, other bool
		i := sort.Search(len(a.calls), func(i int) bool { return a.calls[i].seq > rf.seq })
		for _, c := range a.calls[i:] {
			if c.at.After(end) {
				// ts is when the writer recorded it, so it follows chain order; a clock step back is allowed for.
				if c.at.After(end.Add(clockSlack)) {
					break
				}
				continue
			}
			sameTarget := c.target == rf.target && c.app == rf.app
			switch {
			case c.tool == rf.tool && sameTarget:
				same = true
			case c.tool != rf.tool && sameTarget && (rf.app != "" || (rf.target != "" && rf.target != "none")):
				other = true
			default:
				continue
			}
			bs.add(c.claimed)
		}
		if same {
			out.RetriedSame++
		}
		if other {
			out.DifferentRoute++
		}
		if !same && !other {
			if b.last.Before(end) {
				out.WindowOpen++
			} else {
				out.Stopped++
			}
		}
	}
	out.Basis = bs.String()
	return out
}

// percentile is the nearest-rank percentile of sorted, which is not empty.
func percentile(sorted []int64, p int) *int64 {
	v := sorted[(p*len(sorted)+99)/100-1]
	return &v
}

func named(m map[string]*counter) []Named {
	out := []Named{}
	for k, c := range m {
		out = append(out, Named{k, c.n, c.b.String()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (b *builder) figures(name string) Agent {
	a := b.agents[name]
	out := Agent{Agent: name, Decisions: []DecisionRow{}, Tripwires: named(a.tripwires), Exceptions: named(a.exceptions)}
	for k, c := range a.rows {
		out.Decisions = append(out.Decisions, DecisionRow{k[0], k[1], k[2], c.n, c.b.String()})
	}
	sort.Slice(out.Decisions, func(i, j int) bool {
		x, y := out.Decisions[i], out.Decisions[j]
		if x.Boundary != y.Boundary {
			return x.Boundary < y.Boundary
		}
		if x.Decision != y.Decision {
			return x.Decision < y.Decision
		}
		return x.Rule < y.Rule
	})
	var denied, handler counter
	for _, rf := range a.refusals {
		if rf.handler {
			handler.add(rf.claimed)
		} else {
			denied.add(rf.claimed)
		}
	}
	out.Refusals = Refusals{denied.count(), handler.count()}
	out.AfterRefusal = b.after(a)

	var esc, lat basis
	var waits []int64
	for _, h := range b.held {
		if h.agent != name || !b.inPeriod(h.at) {
			continue
		}
		if h.answer == "cleared" && !h.answeredAt.IsZero() {
			waits = append(waits, int64(h.answeredAt.Sub(h.at)/time.Second))
			lat.add(h.claimed || h.answerClaimed)
		}
		if h.tier != 3 {
			continue
		}
		e := &out.Escalations
		e.Raised++
		esc.add(h.claimed || (h.answer != "" && h.answerClaimed))
		switch h.answer {
		case "cleared":
			e.Cleared++
		case "denied":
			e.Denied++
		case "expired":
			e.Expired++
		default:
			e.Pending++
		}
	}
	out.Escalations.Basis = esc.String()
	out.Approvals = Latency{Count: len(waits), Basis: lat.String()}
	if len(waits) > 0 {
		slices.Sort(waits)
		out.Approvals.P50Seconds, out.Approvals.P95Seconds = percentile(waits, 50), percentile(waits, 95)
	}

	out.Sessions = Sessions{Availability: SessionsAll, Basis: a.sessionB.String()}
	if a.foreign.n > 0 {
		f := &Foreign{Decisions: a.foreign.count(), SkippedRules: []string{}}
		for id := range a.foreignSkip {
			f.SkippedRules = append(f.SkippedRules, id)
		}
		sort.Strings(f.SkippedRules)
		out.Foreign = f
		out.Sessions.Availability = SessionsNativeOnly
		if !a.native {
			out.Sessions.Availability = SessionsUnavailable
		}
	}
	if out.Sessions.Availability != SessionsUnavailable {
		n, br := len(a.sessions), a.breaker
		out.Sessions.Count, out.Sessions.BreakerRefusals = &n, &br
	}
	return out
}

// empty is an agent with no figure in the period (it only has calls after it).
func empty(a Agent) bool {
	return len(a.Decisions) == 0 && a.Refusals.Handler.Count == 0 && len(a.Exceptions) == 0 && a.Escalations.Raised == 0 && a.Approvals.Count == 0
}

func (p *Params) normalize() error {
	if p.Thresholds == nil {
		d := DefaultThresholds()
		p.Thresholds = &d
	}
	if p.Thresholds.MinDecisions < 1 || p.Thresholds.MaxPressedRefusals < 0 {
		return errors.New("behaviour: min decisions is at least 1 and max pressed refusals at least 0")
	}
	if p.Window == 0 {
		p.Window = DefaultWindow
	}
	if p.Window < time.Second || p.Window > MaxWindow {
		return fmt.Errorf("behaviour: the retry window is from 1s to %s", MaxWindow)
	}
	if p.From.IsZero() || p.To.IsZero() || !p.From.Before(p.To) {
		return errors.New("behaviour: the period needs a start before its end")
	}
	return nil
}

// Build reads the whole chain from src, verifying it, and returns the report. A chain that does not verify is ErrChain.
func Build(ctx context.Context, src Source, p Params) (*Report, error) {
	if err := p.normalize(); err != nil {
		return nil, err
	}
	// The checkpoint is read before the records, so an append meanwhile cannot make it cover more than was read.
	var cp *store.LedgerCheckpoint
	if c, ok := src.(checkpoints); ok {
		got, err := c.LedgerCheckpoint(ctx)
		switch {
		case err == nil:
			cp = &got
		case !errors.Is(err, store.ErrNotFound):
			return nil, fmt.Errorf("behaviour: reading the ledger checkpoint: %w", err)
		}
	}
	b := &builder{p: p, agents: map[string]*agentData{}, held: map[string]*held{}, changeAgent: map[string]string{}}
	v := evidence.NewVerifier()
	var hashes [][]byte
	for from := int64(0); ; {
		recs, err := src.Records(ctx, from, pageSize)
		if err != nil {
			return nil, fmt.Errorf("behaviour: reading the chain: %w", err)
		}
		for _, r := range recs {
			if err := v.Add(r); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrChain, err)
			}
			if cp != nil {
				h, err := hex.DecodeString(str(r, "hash"))
				if err != nil {
					return nil, fmt.Errorf("%w: a record's hash is not hex", ErrChain)
				}
				hashes = append(hashes, h)
			}
			b.add(r)
		}
		from += int64(len(recs))
		if len(recs) < pageSize {
			break
		}
	}
	head := v.Checkpoint()
	out := &Report{Schema: Schema, From: p.From.UTC().Format(time.RFC3339), To: p.To.UTC().Format(time.RFC3339),
		RetryWindowSeconds: int64(p.Window / time.Second), Thresholds: *p.Thresholds, Agents: []Agent{},
		Chain: Chain{Records: head.Count, Head: head.Head, Ledger: "no-checkpoint"}}
	if cp != nil {
		if cp.Size > int64(len(hashes)) {
			return nil, fmt.Errorf("%w: the ledger checkpoint covers %d records, the chain holds %d", ErrChain, cp.Size, len(hashes))
		}
		root, err := ledger.NewTree(hashes).Root(cp.Size)
		if err != nil {
			return nil, err
		}
		if hex.EncodeToString(root) != cp.Root {
			return nil, fmt.Errorf("%w: the chain's first %d records do not hash to the ledger checkpoint's root", ErrChain, cp.Size)
		}
		out.Chain.Ledger, out.Chain.CheckpointSize = "checkpoint-matched", cp.Size
	}
	names := make([]string, 0, len(b.agents))
	for n := range b.agents {
		if p.Agent == "" || n == p.Agent {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		if a := b.figures(n); !empty(a) {
			a.Recommendation = recommend(a, *p.Thresholds)
			out.Agents = append(out.Agents, a)
		}
	}
	out.UnattributedRefusals = b.unattributed.count()
	d, err := digest(out)
	if err != nil {
		return nil, fmt.Errorf("behaviour: the report's digest: %w", err)
	}
	out.Digest = d
	return out, nil
}
