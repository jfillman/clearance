package main

// Drift and the readback against the order of the applied changes: clocks that are apart, an outcome that comes late, a
// change applied twice, a file of an older gate and a core that was restored. The core is in process; its clock can be
// moved, and drift's wait is a function of the test.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func (l *readbackLab) drift(g gateCLI, more ...string) (int, string) {
	l.t.Helper()
	l.waits = nil
	l.applied = true
	defer func() { l.applied = false }()
	code, out, stderr := g.run(l.t, gateDrift, l.deps(), more...)
	return code, out + stderr
}

// baseline is a gate whose first drift run is done, on a target that has view a.
func (l *readbackLab) baseline() gateCLI {
	l.t.Helper()
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Success")
	if code, out := l.drift(g); code != exitCleared || !strings.Contains(out, "baseline recorded") || strings.Contains(out, "warning") {
		l.t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	return g
}

// noDrift is a run that finds none, and so does not wait.
func (l *readbackLab) noDrift(g gateCLI, what string) {
	l.t.Helper()
	if code, out := l.drift(g); code != exitCleared || !strings.Contains(out, "no drift") || strings.Contains(out, "left to the next run") {
		l.t.Fatalf("%s: exit %d\n%s", what, code, out)
	}
}

// oneDrift is a run that waits and then records one difference, at address; it returns the exception's detail.
func (l *readbackLab) oneDrift(g gateCLI, what, address string) string {
	l.t.Helper()
	code, out := l.drift(g)
	if code != exitDenied || !strings.Contains(out, "1 difference(s) from the baseline") || !strings.Contains(out, "("+address+")") {
		l.t.Fatalf("%s: exit %d\n%s", what, code, out)
	}
	if !slices.Equal(l.waits, []time.Duration{30 * time.Second}) {
		l.t.Errorf("%s: it waited %v", what, l.waits)
	}
	return l.lastException("drift")
}

// lastException is the detail of the newest exception on record, which is of the kind.
func (l *readbackLab) lastException(kind string) string {
	l.t.Helper()
	var x map[string]any
	for _, r := range l.records() {
		if r["tool"] == "deploy.exception" {
			x, _ = r["exception"].(map[string]any)
		}
	}
	if x["kind"] != kind {
		l.t.Fatalf("the newest exception is %v, want a %s", x, kind)
	}
	d, _ := x["detail"].(string)
	return d
}

func (l *readbackLab) exceptions() int {
	n := 0
	for _, r := range l.records() {
		if r["tool"] == "deploy.exception" {
			n++
		}
	}
	return n
}

// hand sets a migration's type by hand.
func (l *readbackLab) hand(typ, view string) { l.db.apply(typ, view) }

// change takes view through the gate as typ: hold, release and the apply. The outcome is not reported.
func (l *readbackLab) change(g gateCLI, typ, view string) string {
	l.t.Helper()
	was := l.applied
	defer func() { l.applied = was }()
	set := func(typ, state string) bool {
		l.db.mu.Lock()
		defer l.db.mu.Unlock()
		for _, m := range l.db.migs {
			if m["description"] == view {
				m["type"], m["state"] = typ, state
				return true
			}
		}
		return false
	}
	if !set(typ, "Pending") {
		l.db.add("Repeatable", "", view, typ, "Pending")
	}
	id := l.clear(g)
	set(typ, "Success")
	return id
}

// through is change and its clean report.
func (l *readbackLab) through(g gateCLI, typ, view string) string {
	l.t.Helper()
	id := l.change(g, typ, view)
	l.reported(g, id)
	return id
}

func (l *readbackLab) reported(g gateCLI, id string) {
	l.t.Helper()
	if code, out := l.report(g, id); code != exitCleared || !strings.Contains(out, "readback matched") {
		l.t.Fatalf("report: exit %d\n%s", code, out)
	}
}

// duringReadback makes the next readback command read the target and then run f, before the gate goes on.
func (l *readbackLab) duringReadback(f func()) {
	run := l.db.runner()
	l.readback = func(ctx context.Context) ([]byte, error) {
		b, err := run(ctx, "", nil, io.Discard)
		l.readback = nil
		f()
		return b, err
	}
}

// stripSeq makes a snapshot file one of a gate from before the seq.
func stripSeq(t *testing.T, p string) {
	t.Helper()
	editFile(t, p, "appliedSeq", func(m map[string]any) {
		delete(m, "appliedSeq")
		delete(m, "appliedAt")
	})
}

// stripNames makes a snapshot file one of a gate from before the names.
func stripNames(t *testing.T, p string) {
	t.Helper()
	editFile(t, p, "kind", func(m map[string]any) {
		delete(m, "kind")
		delete(m, "scope")
		delete(m, "environment")
	})
}

// editFile changes a snapshot file that has the member has.
func editFile(t *testing.T, p, has string, edit func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[has]; !ok {
		t.Fatalf("%s has no %s: %s", p, has, raw)
	}
	edit(m)
	if raw, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (g gateCLI) driftBaseline() string {
	return filepath.Join(g.dir, ".clearance-gate", "drift", "baseline.json")
}

// clocks are how far the core's clock is ahead of the runner's. A runner that is more than 30 seconds behind is refused by
// hold: the clearance token is from its future (token.DefaultLeeway).
var clocks = map[string]time.Duration{"the runner's clock is behind": 25 * time.Second, "the runner's clock is ahead": -5 * time.Minute}

// Clocks that are apart make no drift of a change applied since the baseline, and hide none.
func TestGateDriftWithClocksApart(t *testing.T) {
	for name, ahead := range clocks {
		t.Run(name, func(t *testing.T) {
			l := newReadbackLab(t, nil)
			l.ahead.Store(int64(ahead))
			g := l.baseline()
			l.through(g, "SQL", "view b")
			l.noDrift(g, "after a cleared change")
			l.noDrift(g, "a run later")
			id := l.through(g, "SQL", "view c")
			l.hand("JDBC", "view c")
			if d := l.oneDrift(g, "a hand edit of what a change set", "repeatable/view c#/type"); !strings.Contains(d, "(expectation set by "+id+")") {
				t.Errorf("the detail: %s", d)
			}
			l.noDrift(g, "the same edit again")
		})
	}
}

// A change applied between another's hold and its report is folded when the clocks are apart: no untraced-apply. What
// nobody cleared still is one.
func TestGateReportWithClocksApart(t *testing.T) {
	for name, ahead := range clocks {
		t.Run(name, func(t *testing.T) {
			l := newReadbackLab(t, nil)
			l.ahead.Store(int64(ahead))
			a, b := l.gate(), l.gate()
			l.db.add("Repeatable", "", "view a", "SQL", "Pending")
			idA := l.clear(a)
			l.db.apply("", "view a")
			l.through(b, "SQL", "view b")
			l.reported(a, idA)

			l.db.add("Repeatable", "", "view c", "SQL", "Pending")
			idC := l.clear(a)
			l.db.apply("", "view c")
			l.through(b, "SQL", "view d")
			l.db.add("Versioned", "7", "by hand", "SQL", "Success")
			if code, out := l.report(a, idC); code != exitDenied || !strings.Contains(out, "recorded an untraced-apply exception (versioned/7)") {
				t.Fatalf("by hand: exit %d\n%s", code, out)
			}
		})
	}
}

// An apply that has finished and is reported while drift waits is no drift; what it does not explain is.
func TestGateDriftWaitsForAnOutcome(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.baseline()
	id := l.change(g, "SQL", "view b")
	l.waiting = func() { l.reported(g, id) }
	if code, out := l.drift(g); code != exitCleared || !strings.Contains(out, "no drift") || len(l.waits) != 1 {
		t.Fatalf("reported during the wait: exit %d, waited %v\n%s", code, l.waits, out)
	}
	l.waiting = nil
	l.noDrift(g, "the next run")

	id = l.change(g, "SQL", "view c")
	l.db.add("Versioned", "9", "by hand", "SQL", "Success")
	l.waiting = func() { l.report(g, id) }
	l.oneDrift(g, "beside a real drift", "versioned/9")
	l.waiting = nil
	l.noDrift(g, "the run after it")

	// An outcome that comes later than the wait is one drift that is none, and the next run is clean.
	id = l.change(g, "SQL", "view d")
	l.oneDrift(g, "not reported in time", "repeatable/view d")
	l.reported(g, id)
	l.noDrift(g, "reported since")
}

// A run always ends with a result: when --timeout has no room for the wait, and when the core cannot answer after it, the
// differences are reported as they were found.
func TestGateDriftReportsWithoutTheWait(t *testing.T) {
	for name, c := range map[string]struct {
		args   []string
		answer func(w http.ResponseWriter) // to the list after the wait
		says   string
		waits  int
	}{
		"no room for it":           {[]string{"--timeout", "39s"}, nil, "--timeout 39s leaves no room for it", 0},
		"the core refuses":         {nil, func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden); io.WriteString(w, `{"error": "no"}`) }, "as found before the wait", 1},
		"the core lists only part": {nil, func(w http.ResponseWriter) { io.WriteString(w, `{"items": [], "complete": false}`) }, "as found before the wait", 1},
	} {
		t.Run(name, func(t *testing.T) {
			l := newReadbackLab(t, nil)
			g := l.baseline()
			l.hand("JDBC", "view a")
			l.waiting = func() {
				l.answers(func(w http.ResponseWriter, r *http.Request, _ string) bool {
					if r.URL.Path != "/v1/clearances" {
						return false
					}
					w.Header().Set("Content-Type", "application/json")
					c.answer(w)
					return true
				})
			}
			code, out := l.drift(g, c.args...)
			if code != exitDenied || !strings.Contains(out, c.says) || !strings.Contains(out, "recorded a drift exception (repeatable/view a#/type)") || len(l.waits) != c.waits {
				t.Fatalf("exit %d, waited %v\n%s", code, l.waits, out)
			}
			l.lastException("drift")
			l.answers(func(http.ResponseWriter, *http.Request, string) bool { return false })
			l.noDrift(g, "the next run")
		})
	}
	// A list that is cut before anything is compared compares nothing, and the baseline stays.
	l := newReadbackLab(t, nil)
	g := l.baseline()
	l.hand("JDBC", "view a")
	was, _ := os.ReadFile(g.driftBaseline())
	l.answers(func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.URL.Path != "/v1/clearances" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"items": [], "complete": false}`)
		return true
	})
	if code, out := l.drift(g); code != exitDenied || !strings.Contains(out, "nothing is compared") || l.exceptions() != 0 {
		t.Errorf("a cut list: exit %d\n%s", code, out)
	}
	if is, _ := os.ReadFile(g.driftBaseline()); len(was) == 0 || !bytes.Equal(was, is) {
		t.Error("a cut list moved the baseline")
	}
}

// The real wait ends with the command's time.
func TestGateDriftsWaitEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	begin := time.Now()
	waitFor(ctx, driftSettle)
	if d := time.Since(begin); d > driftSettle/2 {
		t.Errorf("it waited %s", d)
	}
	waitFor(context.Background(), time.Millisecond)
}

// A hand edit that drift reads and a cleared apply then overwrites is reported: no later readback could find it.
func TestGateDriftReportsAnEditThatAnApplyOverwrites(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.baseline()
	l.hand("JDBC", "view a")
	l.duringReadback(func() { l.through(g, "SPRING_JDBC", "view a") })
	l.oneDrift(g, "the overwritten edit", "repeatable/view a#/type")

	// Without an edit the same apply is left to the next run, which finds it done.
	l.noDrift(g, "the apply itself")
	l.duringReadback(func() { l.through(g, "SQL", "view a") })
	if code, out := l.drift(g); code != exitCleared || !strings.Contains(out, "1 difference(s) in what a change applied during the readback sets") || len(l.waits) != 0 {
		t.Fatalf("no edit: exit %d, waited %v\n%s", code, l.waits, out)
	}
	l.noDrift(g, "the run after it")
}

// A change with a second applied outcome is listed once, with the newer seq. Applied before the baseline and again after
// it, it is no drift; a hand edit between the two is, when a readback sees it.
func TestGateDriftOfAChangeAppliedTwice(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	id := l.through(g, "SQL", "view b")
	if code, out := l.drift(g); code != exitCleared || !strings.Contains(out, "baseline recorded") {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	again := func() {
		l.t.Helper()
		l.db.apply("SQL", "view b")
		seq := clearanceOf(t, l.url, id).Outcome.Seq
		l.reported(g, id)
		if n := clearanceOf(t, l.url, id).Outcome.Seq; n <= seq {
			t.Fatalf("the second outcome has seq %d after %d", n, seq)
		}
	}
	again()
	l.noDrift(g, "applied again after the baseline")

	l.hand("JDBC", "view b")
	l.duringReadback(again)
	l.oneDrift(g, "an edit, and then applied again", "repeatable/view b#/type")
	l.noDrift(g, "applied again, as cleared")

	// Applied once between the baseline and the readback, and once during it: the value from before the change is an edit.
	l.through(g, "JDBC", "view b") // another change of the same view
	again2 := l.through(g, "SPRING_JDBC", "view b")
	l.hand("SQL", "view b") // the baseline's value
	l.duringReadback(func() {
		l.db.apply("SPRING_JDBC", "view b")
		l.reported(g, again2)
	})
	if d := l.oneDrift(g, "put back to the baseline's value", "repeatable/view b#/type"); !strings.Contains(d, "(expectation set by "+again2+")") {
		t.Errorf("the detail: %s", d)
	}
}

// A baseline of an older gate has no seq. That run goes by time and compares all the same: what drifted since is
// reported, a change applied since is not, and the new baseline has the seq.
func TestGateDriftFromAnOlderBaseline(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	l.through(g, "SQL", "view before") // its outcome is before the baseline: not folded again
	l.hand("JDBC", "view before")
	nextSecond()
	l.db.add("Repeatable", "", "view a", "SQL", "Success")
	if code, out := l.drift(g); code != exitCleared {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	stripSeq(t, g.driftBaseline())
	l.through(g, "SQL", "view b")
	l.hand("JDBC", "view a")
	l.oneDrift(g, "from the older baseline", "repeatable/view a#/type")
	stripSeq(t, g.driftBaseline()) // which is there again
	l.noDrift(g, "nothing since")
	l.through(g, "SQL", "view c")
	l.noDrift(g, "a change since")
}

// An inventory that an older hold kept has no seq: report goes by time.
func TestGateReportFromAnOlderInventory(t *testing.T) {
	l := newReadbackLab(t, nil)
	a, b := l.gate(), l.gate()
	l.through(b, "SQL", "view before")
	l.hand("JDBC", "view before") // in the inventory as it is
	nextSecond()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	id := l.clear(a)
	stripSeq(t, filepath.Join(a.dir, ".clearance-gate", "changes", id+".inventory.json"))
	l.db.apply("", "view a")
	l.through(b, "SQL", "view b")
	l.db.add("Versioned", "7", "by hand", "SQL", "Success")
	if code, out := l.report(a, id); code != exitDenied || !strings.Contains(out, "recorded an untraced-apply exception (versioned/7)") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// A core that does not list the applied changes does not stop hold: it warns, and report goes by time. A first drift run
// ends with an error and leaves no baseline.
func TestGateWithoutTheAppliedChanges(t *testing.T) {
	l := newReadbackLab(t, nil)
	refuse := func(yes bool) {
		l.answers(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if !yes || r.URL.Path != "/v1/clearances" || r.Method != http.MethodGet {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error": "no"}`)
			return true
		})
	}
	g, b := l.gate(), l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Pending")
	refuse(true)
	code, out, stderr := g.run(t, gateHold, l.deps(), greenChecks...)
	if code != exitCleared || !strings.Contains(stderr, "by time, not by record") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out := l.drift(b); code != exitDenied || !strings.Contains(out, "reading the target's applied changes") || strings.Contains(out, "baseline") {
		t.Fatalf("a first drift run: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(b.driftBaseline()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("it left a baseline: %v", err)
	}
	refuse(false)
	if code, out, stderr := g.run(t, gateRelease, l.deps(), "--clearance", id); code != exitCleared {
		t.Fatalf("release: exit %d\n%s\n%s", code, out, stderr)
	}
	l.db.apply("", "view a")
	l.through(b, "SQL", "view b")
	l.reported(g, id)
}

// restored is a core restored from a backup from before every change of l: it has none of them, and gives out their seqs
// again. The target is the same, and g asks the new core from here on.
func (l *readbackLab) restored(g *gateCLI) *readbackLab {
	l.t.Helper()
	nextSecond() // outcome.at is to the second, and a restore takes longer
	n := newReadbackLab(l.t, nil)
	n.db = l.db
	g.common = append(slices.Clone(g.common), "--url", n.url)
	return n
}

// restoredGate is a gate with a baseline of three changes, and the restored core.
func restoredGate(t *testing.T) (gateCLI, *readbackLab) {
	t.Helper()
	old := newReadbackLab(t, nil)
	g := old.gate()
	for _, v := range []string{"view 1", "view 2", "view 3"} {
		old.through(g, "SQL", v)
	}
	if code, out := old.drift(g); code != exitCleared {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	return g, old.restored(&g)
}

// After a restore of the core a new change has a seq the baseline is past, and a later time: it is no drift.
func TestGateDriftAfterTheCoreIsRestored(t *testing.T) {
	g, l := restoredGate(t)
	id := l.through(g, "SQL", "view 4")
	if f, err := readSnapshot(g.driftBaseline()); err != nil || *f.AppliedSeq <= clearanceOf(t, l.url, id).Outcome.Seq {
		t.Fatalf("the restored core is not behind the baseline: %+v %v", f.AppliedSeq, err)
	}
	l.noDrift(g, "a change after the restore")
	l.through(g, "SQL", "view 5")
	l.noDrift(g, "a change after that")
}

// After a restore, a change that is in the baseline and is recorded again is no drift; a new change that somebody puts
// back by hand to the baseline's value is.
func TestGateDriftAfterARestoreFindsAnEdit(t *testing.T) {
	g, l := restoredGate(t)
	l.through(g, "SQL", "view 2")
	l.noDrift(g, "recorded again")

	g, l = restoredGate(t)
	id := l.through(g, "JDBC", "view 1")
	l.hand("SQL", "view 1")
	if d := l.oneDrift(g, "put back by hand", "repeatable/view 1#/type"); !strings.Contains(d, "(expectation set by "+id+")") {
		t.Errorf("the detail: %s", d)
	}
}

// A change was applied twice and the backup is from between the two: the restored core lists the first outcome, which the
// baseline's mark never saw. It is an old one all the same, and does not explain an edit back to its value.
func TestGateDriftAfterARestoreShowsAnEarlierOutcome(t *testing.T) {
	const earlier = -5 * time.Minute
	old := newReadbackLab(t, nil)
	g := old.gate()
	old.through(g, "SQL", "view 1") // so that the baseline's seq is higher than any the restored core has
	old.ahead.Store(int64(earlier))
	id := old.through(g, "JDBC", "view a")
	old.ahead.Store(0)
	old.reported(g, id)
	old.through(g, "SPRING_JDBC", "view a")
	if code, out := old.drift(g); code != exitCleared {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	l := old.restored(&g)
	l.ahead.Store(int64(earlier))
	if again := l.through(g, "JDBC", "view a"); again != id { // and the target has the older value again
		t.Fatalf("the restored core has %s, want %s", again, id)
	}
	l.ahead.Store(0)
	l.oneDrift(g, "the older value", "repeatable/view a#/type")
}

// recordedAhead takes view through the gate; the core's clock is ahead by d for the outcome only.
func (l *readbackLab) recordedAhead(g gateCLI, d time.Duration, typ, view string) string {
	l.t.Helper()
	id := l.change(g, typ, view)
	l.ahead.Store(int64(d))
	l.reported(g, id)
	l.ahead.Store(0)
	return id
}

// The core's clock was ahead at the baseline's last outcome and has been set back: later changes have earlier times. They
// are listed and folded all the same.
func TestGateDriftAfterTheCoresClockIsSetBack(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	l.db.add("Repeatable", "", "view a", "SQL", "Success")
	l.recordedAhead(g, 3*time.Hour, "SQL", "view b")
	l.drift(g)
	l.through(g, "SQL", "view c")
	l.noDrift(g, "a change since")
	id := l.through(g, "JDBC", "view a")
	l.hand("SQL", "view a")
	if d := l.oneDrift(g, "put back by hand", "repeatable/view a#/type"); !strings.Contains(d, "(expectation set by "+id+")") {
		t.Errorf("the detail: %s", d)
	}
}

// An outcome with a time in the future is in the first list after it, and so in the baseline's mark. Listed only once its
// time has come, it would count as new and explain an edit back to what a newer change replaced.
func TestGateDriftKnowsAnOutcomeFromTheFutureAtOnce(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate()
	id := l.recordedAhead(g, 3*time.Hour, "JDBC", "view b")
	at := clearanceOf(t, l.url, id).Outcome.At
	l.through(g, "SPRING_JDBC", "view b")
	l.drift(g)
	if f, err := readSnapshot(g.driftBaseline()); err != nil || f.AppliedAt != at {
		t.Fatalf("the baseline's time is %q, want the future outcome's %q (%v)", f.AppliedAt, at, err)
	}
	l.hand("JDBC", "view b")
	l.oneDrift(g, "the older change's value", "repeatable/view b#/type")
}

// A mark with a seq and no time goes by the runner's time, unless the seq says that nothing was applied.
func TestGateMarkWithoutATime(t *testing.T) {
	for _, c := range []struct {
		seq   int64
		at    string
		known bool
	}{{0, "", true}, {7, "2026-01-02T03:04:05Z", true}, {7, "", false}} {
		m, _, err := snapshotFile{At: "2026-01-02T03:04:05Z", AppliedSeq: &c.seq, AppliedAt: c.at}.snapshot()
		if err != nil || (m.seq != nil) != c.known {
			t.Errorf("seq %d, time %q: %+v %v", c.seq, c.at, m, err)
		}
	}
}

// hold's mark and report ask for one target, the description's: letter case in the flags makes no other one, and report's
// own flags do not count.
func TestGateMarkAndReportNameOneTarget(t *testing.T) {
	l := newReadbackLab(t, nil)
	var asked []string
	l.answers(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
		if r.URL.Query().Get("applied") == "true" {
			asked = append(asked, r.URL.Query().Get("target"))
		}
		return false
	})
	g := l.gate()
	g.common = append(slices.Clone(g.common), "--env", "PROD")
	id := l.change(g, "SQL", "view a")
	if code, out := l.report(g, id, "--scope", "db-other", "--env", "dev"); code != exitCleared || !strings.Contains(out, "readback matched") {
		t.Fatalf("report: exit %d\n%s", code, out)
	}
	if want := []string{"db-main/prod", "db-main/prod"}; !slices.Equal(asked, want) {
		t.Errorf("asked for %v, want %v", asked, want)
	}
}

const (
	flywayKind = "com.example.flyway-migration"
	otherKind  = "com.example.other-migration"
)

func (g gateCLI) inventory(id string) string {
	return filepath.Join(g.dir, ".clearance-gate", "changes", id+".inventory.json")
}

// kind sets the kind in gate.yaml.
func (g gateCLI) kind(t *testing.T, from, to string) {
	t.Helper()
	p := filepath.Join(g.dir, "gate.yaml")
	raw, err := os.ReadFile(p)
	if err != nil || !bytes.Contains(raw, []byte("name: "+from+"\n")) {
		t.Fatalf("gate.yaml has no kind %s (%v)", from, err)
	}
	if err := os.WriteFile(p, bytes.Replace(raw, []byte("name: "+from+"\n"), []byte("name: "+to+"\n"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

// kept is every file under --dir and what it holds.
func (g gateCLI) kept(t *testing.T) map[string]string {
	t.Helper()
	m := map[string]string{}
	if err := filepath.WalkDir(filepath.Join(g.dir, ".clearance-gate"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		m[p] = string(raw)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

func wantNames(t *testing.T, p string) {
	t.Helper()
	f, err := readSnapshot(p)
	if want := (snapshotOf{flywayKind, "db-main", "prod"}); err != nil || f.snapshotOf != want {
		t.Errorf("%s is of %v, want %v (%v)", p, f.snapshotOf, want, err)
	}
}

// A baseline of another kind, scope or environment is a usage error that names both. The run reads nothing, sends nothing
// and writes nothing, and what drifted is still found by the run the baseline is of.
func TestGateDriftRefusesABaselineOfSomethingElse(t *testing.T) {
	for name, c := range map[string]struct {
		kind string
		args []string
		is   string
	}{
		"kind":        {otherKind, nil, otherKind + " on db-main/prod"},
		"scope":       {flywayKind, []string{"--scope", "db-other"}, flywayKind + " on db-other/prod"},
		"scope case":  {flywayKind, []string{"--scope", "DB-main"}, flywayKind + " on DB-main/prod"},
		"environment": {flywayKind, []string{"--env", "Dev"}, flywayKind + " on db-main/dev"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newReadbackLab(t, nil)
			g := l.baseline()
			wantNames(t, g.driftBaseline())
			l.hand("JDBC", "view a")
			g.kind(t, flywayKind, c.kind)
			before := g.kept(t)
			l.readback = func(context.Context) ([]byte, error) {
				t.Error("it read the target")
				return nil, errors.New("not here")
			}
			l.answers(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
				t.Errorf("it asked the core: %s %s", r.Method, r.URL)
				return false
			})
			code, out := l.drift(g, c.args...)
			if code != exitUsage || !strings.Contains(out, "is of "+flywayKind+" on db-main/prod") || !strings.Contains(out, "is for "+c.is) {
				t.Errorf("exit %d\n%s", code, out)
			}
			if after := g.kept(t); !maps.Equal(before, after) || len(before) == 0 {
				t.Errorf("the files under --dir changed:\n%v\n%v", before, after)
			}
			if n := l.exceptions(); n != 0 {
				t.Errorf("%d exceptions", n)
			}
			l.readback = nil
			l.answers(func(http.ResponseWriter, *http.Request, string) bool { return false })
			g.kind(t, c.kind, flywayKind)
			g.common = append(slices.Clone(g.common), "--env", "PROD") // the same environment
			l.oneDrift(g, "the run the baseline is of", "repeatable/view a#/type")
		})
	}
}

// A baseline without the names is of an older gate: it is compared, and the one that takes its place has them.
func TestGateDriftFromABaselineWithoutNames(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.baseline()
	stripNames(t, g.driftBaseline())
	l.hand("JDBC", "view a")
	l.oneDrift(g, "from the older baseline", "repeatable/view a#/type")
	wantNames(t, g.driftBaseline())
}

// An inventory of something else than the readback is for is not compared: the outcome is on record, the readback as a
// failed one, and no exception. One without the names is of an older gate and is compared.
func TestGateReportRefusesAnInventoryOfSomethingElse(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(t *testing.T, g gateCLI, id string)
		says string // "": it is compared
	}{
		"kind": {func(t *testing.T, g gateCLI, _ string) { g.kind(t, flywayKind, otherKind) },
			"is of " + flywayKind + " on db-main/prod, and this run is for " + otherKind + " on db-main/prod"},
		"scope": {func(t *testing.T, g gateCLI, id string) {
			editFile(t, g.inventory(id), "scope", func(m map[string]any) { m["scope"] = "db-other" })
		}, "is of " + flywayKind + " on db-other/prod, and this run is for " + flywayKind + " on db-main/prod"},
		"kind without names": {func(t *testing.T, g gateCLI, id string) {
			g.kind(t, flywayKind, otherKind)
			stripNames(t, g.inventory(id))
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			l := newReadbackLab(t, nil)
			g := l.gate()
			id := l.change(g, "SQL", "view a")
			wantNames(t, g.inventory(id))
			c.edit(t, g, id)
			if c.says == "" {
				l.reported(g, id)
				return
			}
			l.readback = func(context.Context) ([]byte, error) {
				t.Error("it read the target")
				return nil, errors.New("not here")
			}
			code, out := l.report(g, id)
			if code != exitDenied || !strings.Contains(out, c.says) || strings.Contains(out, "warning") {
				t.Errorf("exit %d\n%s", code, out)
			}
			if o := clearanceOf(t, l.url, id).Outcome; o == nil || !o.Applied {
				t.Errorf("the outcome is not on record: %+v", o)
			}
			rs := l.readbacks(id)
			if len(rs) != 1 {
				t.Fatalf("%d deploy.readback records, want one", len(rs))
			}
			if rb := rs[0]["readback"].(map[string]any); rb["status"] != "failed" || rb["reason"] != "inventory-missing" {
				t.Errorf("the record: %v", rb)
			}
			if n := l.exceptions(); n != 0 {
				t.Errorf("%d exceptions", n)
			}
		})
	}
}

// An inventory from the dry run has the names too.
func TestGateDryRunInventoryHasTheNames(t *testing.T) {
	l := newReadbackLab(t, nil)
	g := l.gate("inventory: hold", "inventory: dryRun",
		"    # The after-values", "    before: \"{'/type': entry.type, '/filepath': null}\"\n    # The after-values")
	wantNames(t, g.inventory(l.change(g, "SQL", "view a")))
}
