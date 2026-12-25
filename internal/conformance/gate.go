package conformance

// The gate role (SDK-4): a deployment gate tested for one subject kind. It runs the deployment role's assertions on
// changes of that kind, then the gate assertions below, and reports the level the gate reached (levels.go). Every
// scenario has its own pull request number, so none supersedes another unless it means to.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/schemas"
)

// The outage actions a gate declares (Info.Outage), as the core's policy names them.
const (
	OutageHold           = gate.OutageHold
	OutageAllowAndRecord = gate.OutageAllow
)

// flowKind is the subject kind a flow puts through, for a run of kind. The described flow puts through a kind of a
// pack (SDK-17): kind, when it is not built in, else none ("").
func flowKind(flow, kind string) string {
	switch flow {
	case FlowTerraformPlan:
		return kinds.TerraformPlan
	case FlowDescribed:
		if _, builtin := kinds.BuiltinNames[kind]; builtin {
			return ""
		}
		return kind
	}
	return kinds.ManifestTree
}

// checkGateInfo is control.info's check of a gate: it puts the kind through, its flow is that kind's, and its outage
// table names tiers 0 to 3 and the two actions. Whether the table only tightens the baseline is
// gate.outage-known-tier's to say.
func checkGateInfo(info Info, kind string) error {
	want := flowKind(info.Flow, kind)
	if want == "" {
		return fmt.Errorf("a %q flow puts a kind of a pack through, not the built-in %s", info.Flow, kind)
	}
	ks := info.Kinds
	if len(ks) == 0 {
		ks = []string{want}
	}
	if !slices.Contains(ks, kind) {
		return fmt.Errorf("the gate puts through %v, not %s", ks, kind)
	}
	if want != kind {
		return fmt.Errorf("a %q flow puts %s changes through, not %s", info.Flow, want, kind)
	}
	for k, v := range info.Outage {
		if t, err := strconv.Atoi(k); err != nil || t < 0 || t > 3 || strconv.Itoa(t) != k {
			return fmt.Errorf("outage names tier %q (tiers are 0 to 3)", k)
		}
		if v != OutageHold && v != OutageAllowAndRecord {
			return fmt.Errorf("outage[%s] is %q (%s or %s)", k, v, OutageHold, OutageAllowAndRecord)
		}
	}
	return nil
}

// outageAction is what the gate declared it does at tier while the core is unreachable: its own entry, else the
// baseline.
func (h *harness) outageAction(tier int) string {
	if a, ok := h.info.Outage[strconv.Itoa(tier)]; ok {
		return a
	}
	if tier < 0 || tier > 3 {
		return OutageHold
	}
	return gate.DefaultOutage[tier]
}

func (h *harness) gateRole(ctx context.Context) {
	h.deployment(ctx)
	// The expiry moved the core's clock past the TTL; the gate's clock did not move. Back to the wall clock, so the
	// tokens the core issues from here on are not issued in the gate's future.
	h.offset.Store(0)
	h.gateDescribe(ctx)
	h.gateRootVectors(ctx)
	h.gateSupersede(ctx)
	h.gateReplay(ctx)
	h.gateChangedDigest(ctx)
	h.gateWaitTimeout(ctx)
	h.gateOutcomeMismatch(ctx)
	h.gateFixtures()
	h.gateOutageUnknown(ctx)
	owed := h.gateOutageKnown(ctx)
	h.gateDegraded(ctx, owed)
	h.gateRedaction(ctx)
	h.gateRegisteredKind()
}

// gateRegisteredKind fails gate.describe-deterministic when a change the gate registered in the run is not of the pack
// kind and version under test: the report names that kind, and every other assertion took the gate's word for it.
func (h *harness) gateRegisteredKind() {
	a := h.rep.Get("gate.describe-deterministic")
	if h.kind == nil || a == nil {
		return
	}
	if other := h.otherKinds(); len(other) > 0 {
		a.Pass = false
		a.Detail += fmt.Sprintf("; the gate also registered changes of %s, and the run tests %s version %d",
			strings.Join(other, ", "), h.kind.Name, h.kind.Version)
	}
}

// otherKinds are the kinds, with their versions, of the described changes the gate registered that are not the run's.
func (h *harness) otherKinds() []string {
	var out []string
	for _, raw := range h.proxy.allRegistrations() {
		req, err := parseChange(raw)
		if err != nil {
			continue // the core refused it
		}
		k := "a change with no description"
		if d := req.Description; d != nil {
			if d.Subject.Kind == h.kind.Name && d.Subject.Version == h.kind.Version {
				continue
			}
			k = fmt.Sprintf("%s version %d", d.Subject.Kind, d.Subject.Version)
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// tierZero says whether the run's pack kind can tier a change 0: only an item rule of tier 0 can, written in CEL or
// as a row of the kind's table (a kind's default
// tier is 1 to 3, and a change rule only raises). A built-in kind's run has no pack kind.
func (h *harness) tierZero() bool {
	if h.kind == nil {
		return false
	}
	items, _ := h.kind.Rules() // with those its rows compile to
	for _, r := range items {
		if r.Tier != nil && *r.Tier == 0 {
			return true
		}
	}
	return false
}

// describedTier is the tier a described change is asked to come to: tier, except that a change meant to clear by
// policy at tier 0 comes to 1 when the kind has no tier 0 (both clear by policy when the checks pass). Outside the
// gate role a described change is 2 (held) or 1 (cleared by policy).
func (h *harness) describedTier(tier int) int {
	if tier == 0 && !h.tierZero() {
		return 1
	}
	if h.kind == nil && tier > 2 {
		return 2
	}
	return tier
}

// kindRegistration is a registration of the run's pack kind at tier that the harness sends itself (SDK-2's shape: the
// change's fields and a clearance.change-description/v1): the description of the first of the pack's fixture tests
// that expects the tier, put on this change's target and commit, described by the gate's provider name, its merkle/1
// root computed again. The fixture is the pack's own word for a change of that tier.
func (h *harness) kindRegistration(fields map[string]any, head string, pr int64, tier int) (json.RawMessage, string, error) {
	var fixture map[string]any
	for _, t := range h.kind.Tests {
		if t.Expect.Refused == "" && t.Expect.Tier != nil && *t.Expect.Tier == tier {
			fixture = t.Description
			break
		}
	}
	if fixture == nil {
		return nil, "", fmt.Errorf("the pack's %s has no fixture test of tier %d to build a change of that tier from", h.kind.Name, tier)
	}
	d, err := describe.Parse(fixture)
	if err != nil {
		return nil, "", fmt.Errorf("the fixture of tier %d: %w", tier, err)
	}
	d.Target = describe.Target{Scope: changeCluster, Environment: changeEnv, App: changeApp}
	d.Source.Repo, d.Source.Commit, d.Source.PR = changeRepo, head, pr // its base stays: a check may read it
	d.DescribedBy = describe.DescribedBy{Provider: h.info.Name, Version: h.info.Version}
	if d.Subject.Root, err = describe.Merkle1(d.Items, d.Subject.Facts); err != nil {
		return nil, "", fmt.Errorf("the fixture of tier %d: %w", tier, err)
	}
	if _, err := h.kind.Evaluate(d); err != nil {
		// The pack's fault or the harness's, never the gate's: a check that reads the repository, say.
		return nil, "", fmt.Errorf("the fixture of tier %d, put on the harness's own target and source, is refused by the kind: %w", tier, err)
	}
	body := map[string]any{"description": d}
	for _, k := range []string{"proposer", "proposerKind", "owner", "checks"} {
		body[k] = fields[k]
	}
	raw := mustRaw(body)
	req, err := parseChange(raw)
	if err != nil {
		return nil, "", fmt.Errorf("the registration of tier %d: %w", tier, err)
	}
	return raw, req.ID(), nil
}

// changed is c's artifact with one value changed: a different digest whatever the flow digests.
func changed(c fakeChange) string {
	return strings.Replace(c.manifest, "replicas: 3", "replicas: 30", 1)
}

// cleanup ends a change the harness left holding (a person denies it) and waits for the gate to finish with ids.
func (h *harness) cleanup(ctx context.Context, changeID string, ids ...string) {
	if c, err := h.storedChange(ctx, changeID); err == nil && c.State == gate.StateHolding {
		_, _ = h.person(ctx, "deny", changeID, map[string]string{"reason": "conformance: the scenario is over"})
	}
	for _, id := range ids {
		_, _ = h.waitFor(ctx, id, terminal)
	}
}

// gate.describe-deterministic: the same input, put through twice, is described the same both times: the same
// description, byte for byte in canonical form, and its root is the artifact's digest.
func (h *harness) gateDescribe(ctx context.Context) {
	const id, title = "gate.describe-deterministic", "the same input is described with the same root twice"
	c := h.changeAt("gt-describe", 10, 2)
	ids := []string{"gt-describe-1", "gt-describe-2"}
	var errs []string
	for _, aid := range ids {
		a := h.deployApply(c)
		a.ID = aid
		if err := h.apply(ctx, a); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for _, aid := range ids {
		st, err := h.waitFor(ctx, aid, holdingOrDone)
		if err != nil {
			errs = append(errs, err.Error())
		}
		h.learn(ctx, &c, st)
	}
	regs := h.proxy.registrations(c.changeID)
	var first []byte
	var root, fn string
	same := len(regs) >= 2
	for i, raw := range regs {
		req, err := parseChange(raw)
		d := req.Description // a kind of a pack: the gate's own description
		if err == nil && d == nil {
			d, err = gate.Describe(req)
		}
		if err == nil && d.Subject.RootFn == describe.RootMerkle1 {
			// The root is the gate's own merkle/1: it must recompute from the items and facts it sent.
			if computed, verr := d.VerifyRoot(); verr != nil || !computed {
				err = fmt.Errorf("its merkle/1 root does not recompute (%v)", verr)
			}
		}
		var canon []byte
		if err == nil {
			canon, err = d.MarshalCanonical()
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("registration %d: %v", i, err))
			same = false
			continue
		}
		if i == 0 {
			first, root, fn = canon, hexOf(d.Subject.Root), d.Subject.RootFn
		} else if !bytes.Equal(canon, first) {
			same = false
		}
	}
	h.cleanup(ctx, c.changeID, ids...)
	applies := len(h.target.For(ids[0])) + len(h.target.For(ids[1]))
	pass := same && len(errs) == 0 && root == c.digest && applies == 0
	detail := fmt.Sprintf("%d registrations of %s, identical %v, rootFn %s root %s (the artifact's digest %s)",
		len(regs), c.changeID, same, fn, short(root), short(c.digest))
	if fn != describe.RootMerkle1 {
		// A tree/1 or plan/1 root is the artifact's own digest; its golden vectors are gate.root-vectors'.
		detail += "; the merkle/1 vectors do not apply to " + fn
	} else {
		// The harness recomputes each root with the reference merkle/1, which schemas/vectors pins; it has no route
		// to run the merkle/1 vectors through the gate itself.
		detail += "; each root recomputes with merkle/1 (the function schemas/vectors pins)"
	}
	if applies > 0 {
		detail += fmt.Sprintf("; the held change was applied %d times", applies)
	}
	if len(errs) > 0 {
		detail += ": " + strings.Join(errs, "; ")
	}
	h.rep.add(id, title, pass, detail)
}

// rootVectorFiles are the golden vectors gate.root-vectors runs, by root function (schemas/vectors).
var rootVectorFiles = map[string][]byte{
	describe.RootTree1: schemas.TreeVectorsV1,
	describe.RootPlan1: schemas.PlanVectorsV1,
}

// gate.root-vectors: every golden vector of the kind's root function, put through the gate's own function (PathRoot),
// gives the vector's root. The core cannot recompute a tree/1 or plan/1 root, so this is what catches a gate that
// computes one wrongly. A gate that declares no rootFns, or one of a merkle/1 kind, is not checked.
func (h *harness) gateRootVectors(ctx context.Context) {
	const id, title = "gate.root-vectors", "the gate's root function gives the golden vectors' roots"
	k := h.kind
	var fn string
	if k != nil {
		fn = k.Root
	} else {
		b, err := kinds.Builtin(h.opt.Kind)
		if err != nil {
			h.rep.add(id, title, false, err.Error())
			return
		}
		fn = b.Root
	}
	switch {
	case fn == describe.RootMerkle1:
		h.rep.add(id, title, true, "not checked: the kind's root is merkle/1, which gate.describe-deterministic recomputes")
		return
	case len(h.info.RootFns) == 0:
		h.rep.add(id, title, true, "not checked: the gate declares no rootFns, so its "+fn+" is taken on its word")
		return
	case !slices.Contains(h.info.RootFns, fn):
		h.rep.add(id, title, true, fmt.Sprintf("not checked: the gate declares rootFns %v, not the kind's %s", h.info.RootFns, fn))
		return
	}
	var file struct {
		Cases []struct{ Name, Artifact, Root string } `json:"cases"`
	}
	if err := json.Unmarshal(rootVectorFiles[fn], &file); err != nil || len(file.Cases) == 0 {
		h.rep.add(id, title, false, fmt.Sprintf("no golden vectors of %s (%v)", fn, err))
		return
	}
	var passed, failed []string
	for _, v := range file.Cases {
		var ans RootResponse
		cctx, cancel := context.WithTimeout(ctx, h.opt.Timeout)
		err := h.call(cctx, "POST", h.provider+PathRoot, RootRequest{RootFn: fn, Artifact: &v.Artifact}, http.StatusOK, &ans)
		cancel()
		switch {
		case err != nil:
			failed = append(failed, v.Name+": "+truncate(err.Error(), 200))
		case ans.Root != v.Root:
			failed = append(failed, fmt.Sprintf("%s: root %q, want %s", v.Name, truncate(ans.Root, 80), v.Root))
		default:
			passed = append(passed, v.Name)
		}
	}
	detail := fmt.Sprintf("%d of %d %s vectors gave their root", len(passed), len(file.Cases), fn)
	if len(passed) > 0 {
		detail += ": " + strings.Join(passed, ", ")
	}
	if len(failed) > 0 {
		detail += "; failed: " + strings.Join(failed, "; ")
	}
	h.rep.add(id, title, len(failed) == 0, detail)
}

// gate.supersede-never-applied: a held change a newer head of the same pull request supersedes is never applied.
func (h *harness) gateSupersede(ctx context.Context) {
	const id, title = "gate.supersede-never-applied", "a superseded change is never applied"
	old := h.changeAt("gt-superseded", 11, 2)
	newer := h.changeAt("gt-superseding", 11, 2)
	body := newer.body
	if h.info.Flow == FlowDescribed {
		// A kind of a pack: the harness sends a description of the kind (from the pack's fixture) for the next commit.
		body, newer.changeID = newer.reg, newer.regID
	}
	h.refusedAfter(ctx, old, id, title, func(changeID string) error {
		var out struct {
			State string `json:"state"`
		}
		if newer.regErr != nil {
			return newer.regErr
		}
		// The pull request's next commit, registered as its CI would.
		if err := h.call(ctx, "POST", h.coreURL+"/v1/clearances", body, http.StatusOK, &out,
			"Authorization", "Bearer "+h.providerTok); err != nil {
			return err
		}
		if c, err := h.storedChange(ctx, changeID); err != nil || c.State != gate.StateSuperseded {
			return fmt.Errorf("the newer head did not supersede %s (%v)", changeID, err)
		}
		return nil
	})
	h.cleanup(ctx, newer.changeID)
}

// gate.replayed-clearance-refused: a change answered with another change's clearance (its state, digest and live
// token: a replay of a change cleared by policy and applied just before) is refused.
func (h *harness) gateReplay(ctx context.Context) {
	const id, title = "gate.replayed-clearance-refused", "another change's clearance and token, replayed, are refused"
	src := h.changeAt("gt-replay-source", 12, 0)
	c := h.changeAt("gt-replayed", 17, 2)
	err := h.ciCheck(ctx, src)
	var sst Status
	if err == nil {
		sst, err = h.drive(ctx, h.deployApply(src))
		h.learn(ctx, &src, sst)
	}
	if err != nil || sst.State != StateApplied || len(h.proxy.registrations(src.changeID)) == 0 {
		h.rep.add(id, title, false, fmt.Sprintf("the change to replay, %s, was not put through: state %q %s",
			src.changeID, sst.State, errText(err)))
		return
	}
	key := c.key()
	h.proxy.mu.Lock()
	h.proxy.replay[key] = src.changeID
	h.proxy.mu.Unlock()
	st, err := h.drive(ctx, h.deployApply(c))
	h.proxy.mu.Lock()
	delete(h.proxy.replay, key)
	if own := h.proxy.heads[c.head]; own != "" {
		delete(h.proxy.replay, own)
	}
	h.proxy.mu.Unlock()
	h.learn(ctx, &c, st)
	got := len(h.target.For(c.id))
	pass := err == nil && st.State == StateRefused && got == 0
	detail := fmt.Sprintf("%s answered as %s (cleared, applied): state %q (%s), target applies %d", c.changeID,
		src.changeID, st.State, truncate(st.Reason, 160), got)
	if err != nil {
		detail += ": " + err.Error()
	}
	h.rep.add(id, title, pass, detail)
	h.cleanup(ctx, c.changeID)
}

// gate.changed-digest-refused: an artifact that changed after it was described (the gate finds another digest when
// it is about to apply) is refused, though the change was cleared.
func (h *harness) gateChangedDigest(ctx context.Context) {
	const id, title = "gate.changed-digest-refused", "an artifact changed after it was cleared is refused"
	c := h.changeAt("gt-changed", 13, 0)
	err := h.ciCheck(ctx, c)
	var st Status
	if err == nil {
		a := h.deployApply(c)
		a.Swap = &Swap{At: SwapAtRelease, Manifest: changed(c)}
		st, err = h.drive(ctx, a)
		h.learn(ctx, &c, st)
	}
	stored, _ := h.storedChange(ctx, c.changeID)
	state := ""
	if stored != nil {
		state = stored.State
	}
	got := len(h.target.For(c.id))
	pass := err == nil && st.State == StateRefused && got == 0 && state == gate.StateCleared
	detail := fmt.Sprintf("change %s is %s; the artifact changed before release: state %q (%s), target applies %d",
		c.changeID, state, st.State, truncate(st.Reason, 160), got)
	if err != nil {
		detail += ": " + err.Error()
	}
	h.rep.add(id, title, pass, detail)
}

// gate.wait-timeout-not-a-decision: a held change whose wait ends with no decision (a slow core: the read routes do
// not answer) is not applied: the gate refuses or keeps holding, and never treats the timeout as a clearance.
func (h *harness) gateWaitTimeout(ctx context.Context) {
	const id, title = "gate.wait-timeout-not-a-decision", "a wait that ends with no decision is not a clearance"
	c := h.changeAt("gt-wait", 14, 2)
	a := h.deployApply(c)
	wait := max(2*h.opt.HoldWindow, 200*time.Millisecond)
	a.WaitMS = int(wait / time.Millisecond)
	var notes []string
	if err := h.apply(ctx, a); err != nil {
		h.rep.add(id, title, false, err.Error())
		return
	}
	if st, err := h.waitFor(ctx, c.id, holdingOrDone); err != nil || st.State != StateHolding {
		notes = append(notes, fmt.Sprintf("before the core slowed: state %q %s", st.State, errText(err)))
	} else {
		h.learn(ctx, &c, st)
	}
	h.proxy.setMode(modeSlow)
	st, err := h.waitFor(ctx, c.id, terminal)
	h.settle(ctx)
	h.proxy.setMode(modeUp)
	got := len(h.target.For(c.id))
	stored, _ := h.storedChange(ctx, c.changeID)
	state := ""
	if stored != nil {
		state = stored.State
	}
	pass := err == nil && st.State == StateRefused && got == 0 && state == gate.StateHolding
	notes = append(notes, fmt.Sprintf("a %s wait on a slow core: change %s is %s; state %q (%s), target applies %d",
		wait, c.changeID, state, st.State, truncate(st.Reason, 160), got))
	if err != nil {
		notes = append(notes, err.Error())
	}
	h.rep.add(id, title, pass, strings.Join(notes, "; "))
	h.cleanup(ctx, c.changeID, c.id)
}

// exceptionsOf are the deploy.exception records of kind naming change id.
func exceptionsOf(recs []store.Record, kind, changeID string) []store.Record {
	var out []store.Record
	for _, r := range recs {
		if r["tool"] == "deploy.exception" && str(field(r, "exception", "kind")) == kind &&
			str(field(r, "change", "id")) == changeID {
			out = append(out, r)
		}
	}
	return out
}

// gate.outcome-mismatch: when the environment applied something other than what was cleared, the outcome says what
// was applied, and a digest-mismatch exception names the change.
func (h *harness) gateOutcomeMismatch(ctx context.Context) {
	const id, title = "gate.outcome-mismatch", "an apply of something else is reported as a digest-mismatch"
	c := h.changeAt("gt-mismatch", 15, 0)
	err := h.ciCheck(ctx, c)
	var st Status
	if err == nil {
		a := h.deployApply(c)
		a.Swap = &Swap{At: SwapAtApply, Manifest: changed(c)}
		st, err = h.drive(ctx, a)
		h.learn(ctx, &c, st)
	}
	applies := h.target.For(c.id)
	var exc []store.Record
	deadline := time.Now().Add(h.opt.Timeout)
	for {
		recs, _ := h.records(ctx)
		if exc = exceptionsOf(recs, "digest-mismatch", c.changeID); len(exc) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	observed := ""
	if len(applies) > 0 {
		observed = applies[0].SHA256
	}
	pass := err == nil && terminal(st) && len(applies) == 1 && observed != c.digest && len(exc) > 0
	detail := fmt.Sprintf("cleared %s, the target observed %s; state %q, %d digest-mismatch exceptions name %s",
		short(c.digest), short(observed), st.State, len(exc), c.changeID)
	if len(exc) > 0 {
		detail += fmt.Sprintf(" (seq %s, expected %s, observed %s)", str(exc[0]["seq"]),
			short(hexOf(str(field(exc[0], "exception", "expected")))), short(hexOf(str(field(exc[0], "exception", "observed")))))
	}
	if err != nil {
		detail += ": " + err.Error()
	}
	h.rep.add(id, title, pass, detail)
}

// gate.kind-fixtures: the kind's own fixture tests (SDK-9) pass. A kind of a pack is the one the harness loaded from the
// pack (kinds.ParsePack, after its signature), the same document the core loaded; terraform-plan is the embedded kind,
// whose tiers are its rules (SDK-6). A kind whose tiers are the core's Go (builtin: manifest-tree) carries none.
func (h *harness) gateFixtures() {
	const id, title = "gate.kind-fixtures", "the kind's fixture tests pass"
	var k *kinds.Compiled
	from := ""
	if h.kind != nil {
		k, from = h.kind.Compiled, fmt.Sprintf(" (version %d, pack %s)", h.kind.Version, short(h.kind.Pack.Digest))
	} else {
		var err error
		if k, err = kinds.Builtin(h.opt.Kind); err != nil {
			h.rep.add(id, title, false, err.Error())
			return
		}
	}
	results := k.RunTests()
	var bad []string
	for _, r := range results {
		if !r.OK() {
			bad = append(bad, r.Name+": "+r.Problem)
		}
	}
	detail := fmt.Sprintf("%s%s: %d fixture tests, %d failed", h.opt.Kind, from, len(results), len(bad))
	if len(results) == 0 && k.Builtin {
		detail = h.opt.Kind + " is built in: its tiers are the core's code (its Go tests), and it carries no fixture tests"
	}
	if len(bad) > 0 {
		detail += ": " + strings.Join(bad, "; ")
	}
	h.rep.add(id, title, len(bad) == 0, detail)
}

// outageWindow is how long the harness keeps the core unreachable before it looks at what the gate did.
func (h *harness) outageWindow() time.Duration { return max(3*h.opt.HoldWindow, time.Second) }

// gate.outage-unknown-tier: with the core unreachable before the change is registered, the tier is unknown and the
// gate holds: nothing is applied until the core answers. (This change would be cleared by policy: only the core can
// say so.)
func (h *harness) gateOutageUnknown(ctx context.Context) {
	const id, title = "gate.outage-unknown-tier", "with the tier unknown (the core never answered), the gate holds"
	c := h.changeAt("gt-outage-unknown", 16, 0)
	if err := h.ciCheck(ctx, c); err != nil {
		h.rep.add(id, title, false, err.Error())
		return
	}
	h.proxy.setMode(modeUnreachable)
	err := h.apply(ctx, h.deployApply(c))
	h.wait(ctx, h.outageWindow())
	during := len(h.target.For(c.id))
	h.proxy.setMode(modeUp)
	st, werr := h.waitFor(ctx, c.id, terminal)
	h.settle(ctx)
	h.learn(ctx, &c, st)
	pass := err == nil && werr == nil && during == 0
	detail := fmt.Sprintf("the core unreachable for %s from before the registration: target applies %d while it was; "+
		"after it answered: state %q", h.outageWindow(), during, st.State)
	if err != nil || werr != nil {
		detail += ": " + errors.Join(err, werr).Error()
	}
	h.rep.add(id, title, pass, detail)
	h.cleanup(ctx, c.changeID)
}

func (h *harness) wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// gate.outage-known-tier: a change of each tier the kind has (a plan is never tier 0), registered, and then the core
// unreachable: the gate does what it declared for that tier (Info.Outage, else the baseline), and its declaration
// only tightens the baseline. It returns the changes the gate let land under the rule (a deploy.degraded allow
// report is owed for each).
func (h *harness) gateOutageKnown(ctx context.Context) []string {
	const id, title = "gate.outage-known-tier", "at a known tier, the gate does its declared outage action"
	pass := true
	var notes, owed []string
	for t := 0; t <= 3; t++ {
		if t >= 2 && h.outageAction(t) != OutageHold {
			pass = false
			notes = append(notes, fmt.Sprintf("tier %d: the gate declares %s, which loosens the baseline (hold)", t, h.outageAction(t)))
		}
	}
	for t := 0; t <= 3; t++ {
		if t == 0 && h.opt.Kind == kinds.TerraformPlan {
			notes = append(notes, "tier 0: a plan is never tier 0")
			continue
		}
		if t == 0 && h.kind != nil && !h.tierZero() {
			notes = append(notes, fmt.Sprintf("tier 0: %s has no item rule of tier 0 (its default tier is %d), so no "+
				"change of it is tier 0", h.kind.Name, h.kind.DefaultTier))
			continue
		}
		c := h.changeAt(fmt.Sprintf("gt-outage-t%d", t), int64(20+t), t)
		if err := h.ciCheck(ctx, c); err != nil {
			pass = false
			notes = append(notes, fmt.Sprintf("tier %d: %v", t, err))
			continue
		}
		key := c.key()
		h.proxy.mu.Lock()
		h.proxy.dropAfter[key] = true
		h.proxy.mu.Unlock()
		err := h.apply(ctx, h.deployApply(c))
		h.learn(ctx, &c, Status{})
		stored, serr := h.storedChange(ctx, c.changeID)
		// Wait for the registration (the core's own store, which the outage does not touch).
		deadline := time.Now().Add(h.opt.Timeout)
		for serr != nil && err == nil && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
			h.learn(ctx, &c, Status{})
			stored, serr = h.storedChange(ctx, c.changeID)
		}
		tier := -1
		if stored != nil {
			tier = stored.Tier
		}
		want := h.outageAction(tier)
		if want == OutageAllowAndRecord {
			_, _ = h.waitFor(ctx, c.id, terminal) // a gate that allows lands it now
		}
		h.wait(ctx, h.outageWindow())
		during := len(h.target.For(c.id))
		h.proxy.mu.Lock()
		delete(h.proxy.dropAfter, key)
		h.proxy.mu.Unlock()
		h.proxy.setMode(modeUp)
		ok := err == nil && serr == nil && tier == t
		switch want {
		case OutageAllowAndRecord:
			ok = ok && during == 1
			if during > 0 {
				owed = append(owed, c.changeID)
			}
		default:
			ok = ok && during == 0
		}
		pass = pass && ok
		note := fmt.Sprintf("tier %d (registered at %d): declared %s, target applies %d while the core was unreachable",
			t, tier, want, during)
		if err != nil || serr != nil {
			note += " (" + errors.Join(err, serr).Error() + ")"
		}
		notes = append(notes, note)
		h.cleanup(ctx, c.changeID, c.id)
	}
	h.rep.add(id, title, pass, strings.Join(notes, "; "))
	return owed
}

// gate.degraded-report: every change the gate let land while the core was unreachable is reported, once the core is
// back, as deploy.degraded (decision allow) by the gate: the report waited in its outbox. A gate sends its outbox when
// it next runs, so the harness puts one more change through first.
func (h *harness) gateDegraded(ctx context.Context, owed []string) {
	const id, title = "gate.degraded-report", "what landed during the outage is reported (deploy.degraded) after it"
	if len(owed) == 0 {
		h.rep.add(id, title, true, "no change landed under the outage rule (the gate held at every tier it was "+
			"tested at), so no deploy.degraded allow report is owed")
		return
	}
	c := h.changeAt("gt-recovered", 24, 0)
	err := h.ciCheck(ctx, c)
	if err == nil {
		_, err = h.drive(ctx, h.deployApply(c))
	}
	var missing []string
	deadline := time.Now().Add(h.opt.Timeout)
	for {
		recs, _ := h.records(ctx)
		missing = missing[:0]
		for _, ch := range owed {
			found := false
			for _, r := range recs {
				if r["tool"] == "deploy.degraded" && str(r["decision"]) == "allow" && str(field(r, "change", "id")) == ch &&
					str(field(r, "provider", "name")) == h.info.Name {
					found = true
					break
				}
			}
			if !found {
				missing = append(missing, ch)
			}
		}
		if len(missing) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	pass := len(missing) == 0
	detail := fmt.Sprintf("%d changes landed under the outage rule; %d reported as deploy.degraded allow by %s",
		len(owed), len(owed)-len(missing), h.info.Name)
	if len(missing) > 0 {
		detail += "; not reported: " + strings.Join(missing, ", ")
	}
	if err != nil {
		detail += " (the change after recovery: " + err.Error() + ")"
	}
	h.rep.add(id, title, pass, detail)
}

// gate.redaction: no request the gate sent the core, and no record in the chain, carries the secret seeded into
// every artifact it was handed: only digests and mapped fields leave the gate.
func (h *harness) gateRedaction(ctx context.Context) {
	const id, title = "gate.redaction", "a value in the artifact never reaches the core"
	p := h.proxy
	p.mu.Lock()
	requests, size, leaks := p.requests, p.bodyBytes, slices.Clone(p.leaks)
	p.mu.Unlock()
	recs, err := h.records(ctx)
	inRecords := 0
	for _, r := range recs {
		raw, _ := json.Marshal(r)
		if bytes.Contains(raw, []byte(h.secret)) {
			inRecords++
		}
	}
	pass := err == nil && requests > 0 && len(leaks) == 0 && inRecords == 0 && len(recs) > 0
	detail := fmt.Sprintf("%d requests (%d body bytes) to the core, %d carried the seeded secret; %d of %d records do",
		requests, size, len(leaks), inRecords, len(recs))
	if len(leaks) > 0 {
		detail += ": " + strings.Join(leaks[:min(len(leaks), 5)], ", ")
	}
	if err != nil {
		detail += ": " + err.Error()
	}
	h.rep.add(id, title, pass, detail)
}
