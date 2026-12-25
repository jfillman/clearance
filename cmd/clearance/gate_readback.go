package main

// Readback and drift for the CLI gate (SDK-11, experimental; docs/cli-gate.md "Readback and drift"): hold keeps the
// pre-apply inventory beside the held description, report reads the target back after the apply and files what the
// cleared changes do not explain, and `clearance gate drift` compares the target with its last baseline on a
// schedule. Values never leave the runner: only digests are kept and compared, and a digest is sent only for a field
// that a cleared change declares with one (generic.Difference).

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate/generic"
	"github.com/jfillman/clearance/sdk/gate"
)

func init() {
	cli.Register(cli.Command{Name: "gate drift",
		Summary: "experimental: read the target back and record drift from its last baseline (scheduled): --config gate.yaml",
		Run: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return gateDrift(ctx, args, gateDeps{env: environ()}, stdout, stderr)
		}})
}

// snapshotFile is a snapshot on disk: when it was taken, whether it covers the whole target, and each item's digests.
// AppliedSeq and AppliedAt are the highest seq and the highest time (outcome.at, the core's clock) of the applied
// outcomes the core listed before the target was read; mark.after says what they decide. A seq of 0 with no time: it
// listed none. The seq is absent when the core did not say, and in a file of an older gate; a file with a seq above 0
// and no time is read as one without a seq. The names say what the snapshot is of; they stay in the file and are never
// sent.
type snapshotFile struct {
	snapshotOf
	At         string         `json:"at"`
	AppliedSeq *int64         `json:"appliedSeq,omitempty"`
	AppliedAt  string         `json:"appliedAt,omitempty"`
	Whole      bool           `json:"whole"`
	Items      []snapshotItem `json:"items"`
}

// snapshotOf is what a snapshot is of: the kind and the target whose applied changes are folded over it. A file of an
// older gate has none of the three.
type snapshotOf struct {
	Kind        string `json:"kind,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Environment string `json:"environment,omitempty"`
}

func (o snapshotOf) String() string { return o.Kind + " on " + o.Scope + "/" + o.Environment }

// notFor is why the snapshot cannot be compared in a run for want, or nil. One without any name comes from an older gate
// and is taken as it is.
func (o snapshotOf) notFor(want snapshotOf) error {
	if o == want || o == (snapshotOf{}) {
		return nil
	}
	return fmt.Errorf("it is of %s, and this run is for %s", o, want)
}

type snapshotItem struct {
	Type   string            `json:"type"`
	ID     string            `json:"id"`
	Values map[string]string `json:"values,omitempty"`
}

func toFile(of snapshotOf, m mark, whole bool, s generic.Snapshot) snapshotFile {
	f := snapshotFile{snapshotOf: of, At: m.at.UTC().Format(time.RFC3339), AppliedSeq: m.seq, AppliedAt: m.last, Whole: whole, Items: []snapshotItem{}}
	for k, v := range s {
		f.Items = append(f.Items, snapshotItem{k.Type, k.ID, v})
	}
	sort.Slice(f.Items, func(i, j int) bool {
		if f.Items[i].Type != f.Items[j].Type {
			return f.Items[i].Type < f.Items[j].Type
		}
		return f.Items[i].ID < f.Items[j].ID
	})
	return f
}

func (f snapshotFile) snapshot() (mark, generic.Snapshot, error) {
	at, err := time.Parse(time.RFC3339, f.At)
	if err != nil {
		return mark{}, nil, fmt.Errorf("the snapshot's time: %w", err)
	}
	s := generic.Snapshot{}
	for _, it := range f.Items {
		v := it.Values
		if v == nil {
			v = map[string]string{}
		}
		s[generic.ItemKey{Type: it.Type, ID: it.ID}] = v
	}
	m := mark{at: at, seq: f.AppliedSeq, last: f.AppliedAt}
	if m.seq != nil && *m.seq > 0 && m.last == "" {
		m.seq = nil // a seq without its time does not tell a restored core: go by time
	}
	return m, s, nil
}

func writeJSONFile(p string, v any) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func readSnapshot(p string) (snapshotFile, error) {
	var f snapshotFile
	raw, err := os.ReadFile(p)
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return f, fmt.Errorf("%s: %w", p, err)
	}
	return f, nil
}

func inventoryFile(dir, id string) (string, error) {
	p, err := changeFile(dir, id)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, ".json") + ".inventory.json", nil
}

// inventory is the pre-apply state hold keeps (nil when the configuration has no readback): a readback run now
// (inventory hold, the whole target) or the dry run's before values (inventory dryRun, the described items). m was
// taken before either read the target: the readback folds the changes after it.
func (c *gateCtx) inventory(ctx context.Context, deps gateDeps, res *generic.Described, m mark, stderr io.Writer) (*snapshotFile, error) {
	rb := c.g.Config.Readback
	if rb == nil {
		return nil, nil
	}
	if rb.Inventory == generic.InventoryDryRun {
		f := toFile(c.of(), m, false, res.Before)
		return &f, nil
	}
	snap, err := c.g.Readback(ctx, deps.describe, stderr)
	if err != nil {
		return nil, err
	}
	f := toFile(c.of(), m, true, snap)
	return &f, nil
}

// chainOf is the applied changes as the fold takes them, this change among them: when its outcome is not on the
// chain yet (it waits in the outbox) it is folded last, as the latest apply.
func chainOf(ans *gate.AppliedChanges, self string, d *describe.Description) []generic.AppliedChange {
	var chain []generic.AppliedChange
	var last int64
	seen := false
	for _, c := range ans.Items {
		if c.Outcome == nil || !c.Outcome.Applied || c.Description == nil {
			continue
		}
		ac := generic.AppliedChange{ID: c.ID, Seq: c.Outcome.Seq}
		for _, it := range c.Description.Items {
			ac.Items = append(ac.Items, generic.AppliedItem{Type: it.Type, ID: it.ID, Op: it.Op, ValueDigests: it.ValueDigests})
		}
		chain = append(chain, ac)
		last = max(last, c.Outcome.Seq)
		seen = seen || c.ID == self
	}
	if !seen && d != nil {
		ac := generic.AppliedChange{ID: self, Seq: last + 1}
		for _, it := range d.Items {
			ac.Items = append(ac.Items, generic.AppliedItem{Type: it.Type, ID: it.ID, Op: it.Op, ValueDigests: it.ValueDigests})
		}
		chain = append(chain, ac)
	}
	return chain
}

// errPartial is a list of applied changes the core cut: a comparison with it could blame a change for another's work.
var errPartial = errors.New("the core listed only part of the target's applied changes in the window: nothing is compared (fail closed)")

// clockMargin is how far the core's clock, when it records a change, may be behind what the runner's was at the mark. An
// outcome from further back is not listed (applied), unless its time is at or after the mark's last one.
const clockMargin = 10 * time.Minute

// mark is a moment in the target's applied changes: when it was, by the runner's clock, and the highest seq and the
// highest outcome.at the core had listed by then (0 and "": none; a nil seq: not known).
type mark struct {
	at   time.Time
	seq  *int64
	last string
}

// after is what of ans was applied after m: an outcome with a higher seq, or with a later time. Both are the core's, so
// the runner's clock decides nothing. Normally they agree, and in one second the seq decides. A core restored from a
// backup gives out lower seqs again: then the time tells. A core clock that was set back gives earlier times: then the
// seq does. Only the two together, a restore while last is ahead of the real time, leave out a change that is listed,
// until that time has passed. A list of the outcomes seen, in place of the two bounds, would not do: a restored core can list an outcome that
// a newer one of the same change had replaced before the mark, and it would count as new. A mark with no seq goes by the
// runner's time.
func (m mark) after(ans *gate.AppliedChanges) *gate.AppliedChanges {
	if m.seq == nil {
		return appliedFrom(ans, m.at)
	}
	return appliedAfter(ans, *m.seq, m.last)
}

func appliedAfter(ans *gate.AppliedChanges, seq int64, last string) *gate.AppliedChanges {
	out := &gate.AppliedChanges{Complete: ans.Complete}
	for _, c := range ans.Items {
		if c.Outcome != nil && (c.Outcome.Seq > seq || (last != "" && c.Outcome.At > last)) {
			out.Items = append(out.Items, c)
		}
	}
	return out
}

// lastOf is the highest seq and the highest time of ans, or the old ones when it lists nothing.
func lastOf(ans *gate.AppliedChanges, seq int64, at string) (int64, string) {
	var s int64
	var t string
	for _, c := range ans.Items {
		if c.Outcome != nil {
			s, t = max(s, c.Outcome.Seq), max(t, c.Outcome.At)
		}
	}
	if s == 0 {
		return seq, at
	}
	return s, t
}

// markWait is how long hold waits for the core to list the applied changes: it can go on without them.
const markWait = 20 * time.Second

// target is where the gate applies: the configuration's target and the flags over it. It is worked out as the
// description's target is (generic.Gate.Describe), from the same configuration and flags: nothing a describe step prints
// can set it, and the scope's letters stay as they are in both. So hold's mark, its inventory and its description name one
// target. report lists by the description's, whatever its own flags say, and compares the inventory's with it (readBack).
func (c *gateCtx) target() generic.Target {
	t := c.g.Config.Target
	for _, o := range []struct {
		to *string
		v  string
	}{{&t.Scope, c.in.Target.Scope}, {&t.Environment, c.in.Target.Environment}, {&t.App, c.in.Target.App}} {
		if o.v != "" {
			*o.to = o.v
		}
	}
	t.Environment = strings.ToLower(t.Environment)
	return t
}

// of is what a snapshot that this run takes is of.
func (c *gateCtx) of() snapshotOf {
	t := c.target()
	return snapshotOf{Kind: c.g.Config.Kind.Name, Scope: t.Scope, Environment: t.Environment}
}

// mark marks now, before the target is read for the first time. On an error the core did not say what is applied: the
// mark is good all the same, has no seq, and a readback that starts from it goes by time. The runner is nil when there is
// none.
func (c *gateCtx) mark(ctx context.Context, wait time.Duration) (*gate.Runner, mark, error) {
	m := mark{at: time.Now().UTC().Truncate(time.Second)}
	r, err := c.runner()
	if err != nil {
		return nil, m, err
	}
	tctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t := c.target()
	ans, err := c.applied(tctx, r, describe.Target{Scope: t.Scope, Environment: t.Environment}, m)
	if err != nil {
		return r, m, err
	}
	seq, last := lastOf(ans, 0, "")
	m.seq, m.last = &seq, last
	return r, m, nil
}

// applied reads the target's applied changes of the gate's kind from around the mark on, refusing a partial answer. The
// list starts early enough to miss none and may hold older ones: mark.after picks. It starts clockMargin before the mark,
// or at the mark's last outcome when that is earlier (not when it is later: the core's clock may have been set back
// since). So a change is missed when the core gives it a time that is before both. It has no end: an outcome the core gave a future time is listed at once, not when that time comes and newer
// changes are in the baseline.
func (c *gateCtx) applied(ctx context.Context, r *gate.Runner, d describe.Target, from mark) (*gate.AppliedChanges, error) {
	since := from.at.Add(-clockMargin)
	if t, err := time.Parse(time.RFC3339, from.last); err == nil && t.Before(since) {
		since = t
	}
	until := time.Now().AddDate(100, 0, 0) // the read wants an end
	ans, err := r.AppliedChanges(ctx, d.Scope, d.Environment, c.g.Config.Kind.Name, since, until)
	if err != nil {
		return nil, fmt.Errorf("reading the target's applied changes: %w", err)
	}
	if !ans.Complete {
		return nil, errPartial
	}
	return ans, nil
}

// compared is a readback that ran: the expectation, what was read, and whether the inventory covers the whole target.
type compared struct {
	exp   generic.Expected
	got   generic.Snapshot
	whole bool
}

// readBack reads the target and folds what should be there. On an error, reason is why, from the closed list of the
// readback's record; at is when the target was read (or would have been).
func (c *gateCtx) readBack(ctx context.Context, deps gateDeps, r *gate.Runner, id string, d *describe.Description, stderr io.Writer) (res compared, at time.Time, reason string, err error) {
	at = time.Now()
	defer func() {
		// Whatever failed when the gate's time was up failed for that.
		if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = gate.ReadbackTimeout
		} else if err != nil && ctx.Err() != nil {
			reason = gate.ReadbackOther
		}
	}()
	ip, err := inventoryFile(c.f.dir, id)
	if err != nil {
		return res, at, gate.ReadbackInventoryMissing, err
	}
	inv, err := readSnapshot(ip)
	if err != nil {
		return res, at, gate.ReadbackInventoryMissing, fmt.Errorf("the inventory hold kept: %w (run `clearance gate hold` in this job first, with the same --dir)", err)
	}
	// The changes to fold are listed by the configuration's kind and the description's target. An inventory of anything
	// else is not the one this readback needs: it is missing, and the target is not read.
	if err := inv.notFor(snapshotOf{Kind: c.g.Config.Kind.Name, Scope: d.Target.Scope, Environment: d.Target.Environment}); err != nil {
		return res, at, gate.ReadbackInventoryMissing, fmt.Errorf("the inventory hold kept (%s): %w: nothing is compared", ip, err)
	}
	from, invSnap, err := inv.snapshot()
	if err != nil {
		return res, at, gate.ReadbackInventoryMissing, err
	}
	at = time.Now()
	if res.got, err = c.g.Readback(ctx, deps.describe, stderr); err != nil {
		var ce *generic.CommandError
		if errors.As(err, &ce) {
			return res, at, gate.ReadbackCommandFailed, err
		}
		return res, at, gate.ReadbackOutputUnreadable, err
	}
	ans, err := c.applied(ctx, r, d.Target, from)
	if errors.Is(err, errPartial) {
		return res, at, gate.ReadbackAppliedChangesIncomplete, err
	}
	if err != nil {
		return res, at, gate.ReadbackAppliedChangesUnavailable, err
	}
	if res.exp, err = generic.Fold(invSnap, chainOf(from.after(ans), id, d)); err != nil {
		return res, at, gate.ReadbackOther, err
	}
	res.whole = inv.Whole
	return res, at, "", nil
}

// readbackRecordWait is how long the record of a readback that ran out of time gets to reach the core.
const readbackRecordWait = 7 * time.Second

// recordReadback records what the readback checked, or why it failed (deploy.readback). It holds names and results: no
// value, no digest, no error's text. Whatever becomes of it is a warning and never changes the command's exit code.
func (c *gateCtx) recordReadback(ctx context.Context, r *gate.Runner, id string, d *describe.Description, at time.Time, vs []generic.Checked, failed string, stderr io.Writer) {
	if ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), readbackRecordWait)
		defer cancel()
	}
	rep := gate.ReadbackReport{ChangeID: id, Description: d, At: at, Failed: failed}
	for _, v := range vs {
		rep.Values = append(rep.Values, gate.CheckedValue{Type: v.Item.Type, ID: v.Item.ID, Pointer: v.Pointer, Matched: v.Matched})
	}
	if err := r.Readback(ctx, rep); err != nil {
		fmt.Fprintf(stderr, "clearance gate report: warning: what the readback checked is not recorded, and the evidence packet will say \"not checked\": %s\n", err)
		return
	}
	if err := flushReports(ctx, r, stderr); err != nil {
		fmt.Fprintf(stderr, "clearance gate report: warning: what the readback checked is not recorded yet; it waits in %s: %s\n", filepath.Join(c.f.dir, "outbox"), err)
	}
}

// flushReports sends what waits in the outbox. A deploy.readback the core refused is a warning, not an error: a record
// of what was checked never changes what a command answers.
func flushReports(ctx context.Context, r *gate.Runner, stderr io.Writer) error {
	err := r.Flush(ctx)
	if err == nil {
		return nil
	}
	all := []error{err}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		all = j.Unwrap()
	}
	var rest []error
	for _, e := range all {
		if rr, ok := e.(interface{ RefusedKind() string }); ok && rr.RefusedKind() == "deploy.readback" {
			fmt.Fprintf(stderr, "clearance gate: warning: a record of what a readback checked was refused: %s\n", e)
			continue
		}
		rest = append(rest, e)
	}
	return errors.Join(rest...)
}

// readbackAfter is report's readback: after an applied outcome, read the target back, fold the inventory and the
// applied changes, file this change's own differences as digest-mismatch and those no cleared change explains as
// untraced-apply, and then record what was checked (deploy.readback). The exceptions go first: a job that dies between
// the two leaves the difference on record, and a packet that says no readback is. It returns whether anything was filed;
// an error is a readback that could not be made, or an exception that could not be filed.
func (c *gateCtx) readbackAfter(ctx context.Context, deps gateDeps, r *gate.Runner, id string, d *describe.Description, stdout, stderr io.Writer) (bool, error) {
	res, at, reason, err := c.readBack(ctx, deps, r, id, d, stderr)
	if err != nil {
		c.recordReadback(ctx, r, id, d, at, nil, reason, stderr)
		return false, err
	}
	f := generic.Compare(id, res.exp, res.got, generic.Scope{Whole: res.whole})
	err = c.fileDifferences(ctx, r, id, d, f, stderr)
	c.recordReadback(ctx, r, id, d, at, generic.CheckedValues(id, res.exp, res.got), "", stderr) // also when an exception was refused
	if err != nil {
		return true, err
	}
	if f.Clean() {
		fmt.Fprintf(stdout, "%s readback matched: %d item(s) read back\n", id, len(res.got))
		return false, nil
	}
	return true, flushReports(ctx, r, stderr)
}

// fileDifferences files a readback's differences: a digest-mismatch for the change's own, an untraced-apply for the rest.
func (c *gateCtx) fileDifferences(ctx context.Context, r *gate.Runner, id string, d *describe.Description, f generic.Findings, stderr io.Writer) error {
	dest := gate.Destination{Cluster: d.Target.Scope, Environment: d.Target.Environment}
	target := d.Subject.Kind + ":" + d.Subject.Root
	if len(f.Mismatch) > 0 {
		b, err := generic.Body("digest-mismatch", f.Mismatch)
		if err != nil {
			return err
		}
		rep := gate.Report{Principal: c.prov.Proposer, Target: target, App: d.Target.App, Destination: dest, ChangeID: id,
			Result: "readback after the apply: the target is not what this change was cleared to make it", Detail: b.Detail,
			Addresses: b.Addresses, DetectedAt: time.Now()}
		if err := r.DigestMismatch(ctx, rep, b.Expected, b.Observed); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "clearance gate report: readback: %d difference(s) in this change's own items: recorded a digest-mismatch exception (%s)\n",
			len(f.Mismatch), strings.Join(b.Addresses, ", "))
	}
	if len(f.Untraced) > 0 {
		b, err := generic.Body("untraced-apply", f.Untraced)
		if err != nil {
			return err
		}
		rep := gate.Report{Principal: c.prov.Proposer, Target: target, App: d.Target.App, Destination: dest,
			Result: "readback after the apply: a difference no cleared change explains", Detail: b.Detail + " (the writer is unknown: a readback cannot see who wrote)",
			Addresses: b.Addresses, DetectedAt: time.Now()}
		if err := r.UntracedApply(ctx, rep, "unknown"); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "clearance gate report: readback: %d difference(s) no cleared change explains: recorded an untraced-apply exception (%s)\n",
			len(f.Untraced), strings.Join(b.Addresses, ", "))
	}
	return nil
}

// ---- drift ----

// appliedFrom is the changes of ans whose outcome is at or after t (a whole second, as outcome.at is).
func appliedFrom(ans *gate.AppliedChanges, t time.Time) *gate.AppliedChanges {
	from := t.UTC().Format(time.RFC3339)
	out := &gate.AppliedChanges{Complete: ans.Complete}
	for _, c := range ans.Items {
		if c.Outcome != nil && c.Outcome.At >= from {
			out.Items = append(out.Items, c)
		}
	}
	return out
}

func driftFile(dir string) string { return filepath.Join(dir, "drift", "baseline.json") }

func gateDrift(ctx context.Context, argv []string, deps gateDeps, stdout, stderr io.Writer) int {
	const name = "gate drift"
	var f gateFlags
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	f.bind(fs, deps.env)
	if _, code, ok := parseGateFlags(name, &f, fs, argv, stderr, false); !ok {
		return code
	}
	c, err := f.load(name, deps.env)
	if err != nil {
		return exitFor(name, err, stderr)
	}
	return c.drift(ctx, deps, stdout, stderr)
}

// The wait before drift reports, and what must be left of --timeout after it: to list the changes again and to report.
const (
	driftSettle  = 30 * time.Second
	driftReserve = 10 * time.Second
)

func waitFor(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// settled waits for an apply that has finished and is not reported yet, and lists the applied changes again. It is nil
// when that cannot be done, and the reason is printed: the differences found are then reported as they are.
func (c *gateCtx) settled(ctx context.Context, deps gateDeps, list func(context.Context) (*gate.AppliedChanges, error), found int, stderr io.Writer) *gate.AppliedChanges {
	const name = "gate drift"
	end, ok := ctx.Deadline()
	if ok && time.Until(end) < driftSettle+driftReserve {
		fmt.Fprintf(stderr, "clearance %s: %d difference(s) reported without the wait of %s for an apply that is not reported yet: --timeout %s leaves no room for it\n",
			name, found, driftSettle, c.f.timeout)
		return nil
	}
	fmt.Fprintf(stderr, "clearance %s: %d difference(s): waiting %s for an apply that is not reported yet\n", name, found, driftSettle)
	wait := deps.wait
	if wait == nil {
		wait = waitFor
	}
	wait(ctx, driftSettle)
	if ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, end.Add(-driftReserve/2)) // the rest is the report's
		defer cancel()
	}
	ans, err := list(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "clearance %s: the differences are reported as found before the wait: %s\n", name, err)
		return nil
	}
	return ans
}

// drift reads the target back and compares it with the last baseline folded with every change applied since: every
// difference is drift, recorded once, naming the applied change that set the expectation if one did (that change's own
// readback may have reported it already; one made after that readback is reported only here). The readback then becomes
// the baseline, so no later run counts the same difference.
//
// The applied changes are listed before the readback and after it. What the first list has is in the readback; what only
// the second has was applied during it, and the next run folds it again (generic.Drift). Before anything is reported the
// second list is read once more after a wait: an apply may have finished whose outcome is not recorded yet.
//
// The first run only records the baseline, and none when the core does not list the applied changes. Exit 0 no drift (or a first baseline), 1 drift recorded or the readback
// could not be made, 2 usage, a baseline of another kind or target among it: the target is not read and nothing is written then.
func (c *gateCtx) drift(ctx context.Context, deps gateDeps, stdout, stderr io.Writer) int {
	const name = "gate drift"
	if c.g.Config.Readback == nil {
		return exitFor(name, usagef("%s has no readback: drift reads the target back", c.f.config), stderr)
	}
	t := c.target()
	if t.Scope == "" || t.Environment == "" {
		return exitFor(name, usagef("target: scope and environment are set, in the configuration or by --scope and --env"), stderr)
	}
	of, p := c.of(), driftFile(c.f.dir)
	base, err := readSnapshot(p)
	if errors.Is(err, os.ErrNotExist) {
		// Without the core's answer there is no baseline: nobody waits for this run, and the next one makes it.
		_, m, err := c.mark(ctx, c.f.timeout)
		if err != nil {
			return exitFor(name, err, stderr)
		}
		got, err := c.g.Readback(ctx, deps.describe, stderr)
		if err != nil {
			return exitFor(name, err, stderr)
		}
		if err := writeJSONFile(p, toFile(of, m, true, got)); err != nil {
			return exitFor(name, err, stderr)
		}
		fmt.Fprintf(stdout, "baseline recorded: %d item(s) (%s); the next run compares with it\n", len(got), p)
		return exitCleared
	}
	if err != nil {
		return exitFor(name, err, stderr)
	}
	if err := base.notFor(of); err != nil {
		return exitFor(name, usagef("the baseline (%s): %s: nothing is compared or written; keep one --dir for each kind and target", p, err), stderr)
	}
	from, baseSnap, err := base.snapshot()
	if err != nil {
		return exitFor(name, err, stderr)
	}
	r, err := c.runner()
	if err != nil {
		return exitFor(name, err, stderr)
	}
	list := func(ctx context.Context) (*gate.AppliedChanges, error) {
		return c.applied(ctx, r, describe.Target{Scope: t.Scope, Environment: t.Environment}, from)
	}
	now := mark{at: time.Now().UTC().Truncate(time.Second)}
	first, err := func() (*gate.AppliedChanges, error) {
		lctx, cancel := context.WithTimeout(ctx, c.f.timeout)
		defer cancel()
		return list(lctx)
	}()
	if err != nil {
		return exitFor(name, err, stderr)
	}
	var old int64
	if from.seq != nil {
		old = *from.seq
	}
	last, lastAt := lastOf(first, old, from.last)
	now.seq, now.last = &last, lastAt
	got, err := c.g.Readback(ctx, deps.describe, stderr)
	if err != nil {
		return exitFor(name, err, stderr)
	}
	tctx, cancel := context.WithTimeout(ctx, c.f.timeout)
	defer cancel()
	second, err := list(tctx)
	if err != nil {
		return exitFor(name, err, stderr)
	}
	before := chainOf(from.after(first), "", nil)
	during := chainOf(now.after(from.after(second)), "", nil)
	drifted, later, err := generic.Drift(baseSnap, got, before, during)
	if err != nil {
		return exitFor(name, err, stderr)
	}
	if len(drifted) > 0 {
		if again := c.settled(tctx, deps, list, len(drifted), stderr); again != nil {
			during = chainOf(now.after(from.after(again)), "", nil)
			if drifted, later, err = generic.Drift(baseSnap, got, before, during); err != nil {
				return exitFor(name, err, stderr)
			}
		}
	}
	if len(later) > 0 {
		fmt.Fprintf(stdout, "%d difference(s) in what a change applied during the readback sets: left to the next run\n", len(later))
	}
	code := exitCleared
	if len(drifted) > 0 {
		b, err := generic.Body("drift", drifted)
		if err != nil {
			return exitFor(name, err, stderr)
		}
		rep := gate.Report{Principal: c.g.Config.Provider, Target: c.g.Config.Kind.Name + ":" + t.Scope, App: t.App,
			Destination: gate.Destination{Cluster: t.Scope, Environment: t.Environment},
			Result:      "drift: the target is not what its last baseline and the changes applied since make it", Detail: b.Detail,
			DetectedAt: now.at}
		if err := r.Drift(tctx, rep, b.Addresses, nil); err != nil {
			return exitFor(name, err, stderr)
		}
		if err := flushReports(tctx, r, stderr); err != nil {
			fmt.Fprintf(stderr, "clearance %s: the drift is not recorded yet; it waits in %s: %s\n", name, filepath.Join(c.f.dir, "outbox"), err)
			return exitDenied
		}
		fmt.Fprintf(stderr, "clearance %s: %d difference(s) from the baseline and the changes applied since: recorded a drift exception (%s)\n", name,
			len(drifted), strings.Join(b.Addresses, ", "))
		code = exitDenied
	} else {
		fmt.Fprintf(stdout, "no drift: %d item(s) read back match the baseline and the %d change(s) applied since\n", len(got), len(before)+len(during))
	}
	if err := writeJSONFile(p, toFile(of, now, true, got)); err != nil {
		return exitFor(name, err, stderr)
	}
	return code
}
