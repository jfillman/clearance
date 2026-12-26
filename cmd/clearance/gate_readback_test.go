package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeFlyway is a database as `flyway info -outputType=json` shows it: its migrations and their states. The describe
// step lists the pending ones, the readback the applied ones (examples/gates/flyway/gate.yaml); both run the same
// command, so the fake answers both from the one state.
type fakeFlyway struct {
	mu   sync.Mutex
	migs []map[string]any
}

func (f *fakeFlyway) add(category, version, description, typ, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.migs = append(f.migs, map[string]any{"category": category, "version": version, "description": description, "type": typ,
		"state": state, "filepath": "migrations/" + strings.ReplaceAll(description, " ", "_") + ".sql"})
}

// apply marks the named migrations applied, as `flyway migrate` would (typ, when set, is what was really applied).
func (f *fakeFlyway) apply(typ string, descriptions ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.migs {
		for _, d := range descriptions {
			if m["description"] == d {
				m["state"] = "Success"
				if typ != "" {
					m["type"] = typ
				}
			}
		}
	}
}

func (f *fakeFlyway) runner() func(context.Context, string, []string, io.Writer) ([]byte, error) {
	return func(context.Context, string, []string, io.Writer) ([]byte, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return json.Marshal(map[string]any{"schemaVersion": "1", "database": "app", "migrations": f.migs})
	}
}

// SDK-11 Done when 1, on the Flyway example: a migration applied by hand shows untraced-apply; a declared field with a
// different value shows digest-mismatch. And Done when 2 through the CLI (negative): a change cleared and applied
// between another's hold and readback causes no exception in either.
func TestGateFlywayReadback(t *testing.T) {
	base := startGateCore(t)
	db := &fakeFlyway{}
	deps := gateDeps{env: map[string]string{}, describe: db.runner()}
	newCLI := func() gateCLI {
		g := newGateCLI(t, base, "flyway")
		g.common = append(g.common, "--scope", "db-main", "--env", "prod")
		return g
	}
	holdRelease := func(g gateCLI) string {
		t.Helper()
		code, out, stderr := g.run(t, gateHold, deps, greenChecks...)
		if code != exitCleared || !strings.Contains(out, " cleared tier 1") {
			t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
		}
		id := strings.Fields(out)[0]
		if code, out, stderr := g.run(t, gateRelease, deps, "--clearance", id); code != exitCleared {
			t.Fatalf("release: exit %d\n%s\n%s", code, out, stderr)
		}
		return id
	}
	report := func(g gateCLI, id string) (int, string, string) {
		return g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "0")
	}

	// A repeatable migration (tier 1, cleared by policy) applied as described, and a versioned one applied by hand
	// beside it: untraced-apply naming the hand-applied one, and nothing against the change's own item.
	a := newCLI()
	db.add("Repeatable", "", "view a", "SQL", "Pending")
	idA := holdRelease(a)
	if _, err := os.Stat(filepath.Join(a.dir, ".clearance-gate", "changes", idA+".inventory.json")); err != nil {
		t.Fatalf("hold kept no inventory: %v", err)
	}
	db.apply("", "view a")
	db.add("Versioned", "7", "by hand", "SQL", "Success")
	code, out, stderr := report(a, idA)
	if code != exitDenied || !strings.Contains(stderr, "untraced-apply") || !strings.Contains(stderr, "versioned/7") ||
		strings.Contains(stderr, "digest-mismatch") {
		t.Fatalf("a hand-applied migration: exit %d\n%s\n%s", code, out, stderr)
	}
	if ans := clearanceOf(t, base, idA); ans.State != "cleared" || ans.Outcome == nil || !ans.Outcome.Applied {
		t.Fatalf("an untraced-apply names no change: %s %+v", ans.State, ans.Outcome)
	}

	// A migration applied with a declared field that is not what the dry run said: digest-mismatch naming the item and
	// the field; the change leaves cleared.
	b := newCLI()
	db.add("Repeatable", "", "view b", "SQL", "Pending")
	idB := holdRelease(b)
	db.apply("JDBC", "view b")
	code, out, stderr = report(b, idB)
	if code != exitDenied || !strings.Contains(stderr, "digest-mismatch") || !strings.Contains(stderr, "repeatable/view b#/type") ||
		strings.Contains(stderr, "untraced-apply") {
		t.Fatalf("a different value: exit %d\n%s\n%s", code, out, stderr)
	}
	if ans := clearanceOf(t, base, idB); ans.State != "exception" {
		t.Fatalf("a digest-mismatch moves the change to exception: %s", ans.State)
	}

	// Negative: d is held after c and applied before c's readback (its apply takes c's migration with it, as
	// `flyway migrate` would). Each folds the other: no exception in either.
	c := newCLI()
	db.add("Repeatable", "", "view c", "SQL", "Pending")
	idC := holdRelease(c)
	d := newCLI()
	db.add("Repeatable", "", "view d", "SQL", "Pending")
	idD := holdRelease(d)
	db.apply("", "view c", "view d")
	if code, out, stderr := report(d, idD); code != exitCleared || !strings.Contains(out, "readback matched") {
		t.Fatalf("d: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := report(c, idC); code != exitCleared || !strings.Contains(out, "readback matched") {
		t.Fatalf("c, after d was applied in between: exit %d\n%s\n%s", code, out, stderr)
	}
}

// drift: the first run records the baseline; a migration applied by hand after it is drift, recorded once; a change
// applied through the gate since the baseline is not drift.
func TestGateFlywayDrift(t *testing.T) {
	base := startGateCore(t)
	db := &fakeFlyway{}
	db.add("Repeatable", "", "view a", "SQL", "Success")
	deps := gateDeps{env: map[string]string{}, describe: db.runner(), wait: noWait}
	g := newGateCLI(t, base, "flyway")
	g.common = append(g.common, "--scope", "db-main", "--env", "prod")
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared || !strings.Contains(out, "baseline recorded") {
		t.Fatalf("first run: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared || !strings.Contains(out, "no drift") {
		t.Fatalf("unchanged: exit %d\n%s\n%s", code, out, stderr)
	}
	// Through the gate: hold, release, apply, report; then drift sees the change and reports nothing.
	db.add("Repeatable", "", "view b", "SQL", "Pending")
	code, out, stderr := g.run(t, gateHold, deps, greenChecks...)
	if code != exitCleared {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := g.run(t, gateRelease, deps, "--clearance", id); code != exitCleared {
		t.Fatalf("release: exit %d\n%s\n%s", code, out, stderr)
	}
	db.apply("", "view b")
	if code, out, stderr := g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "0"); code != exitCleared {
		t.Fatalf("report: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared || !strings.Contains(out, "no drift") {
		t.Fatalf("after a cleared change: exit %d\n%s\n%s", code, out, stderr)
	}
	// By hand: drift, once.
	db.add("Versioned", "9", "by hand", "SQL", "Success")
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitDenied || !strings.Contains(stderr, "drift exception") || !strings.Contains(stderr, "versioned/9") {
		t.Fatalf("hand-applied: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared || !strings.Contains(out, "no drift") {
		t.Fatalf("the same drift is not counted twice: exit %d\n%s\n%s", code, out, stderr)
	}
}

// Tampering with what a change applied, after that change's own clean readback, is drift: once for a field, once for a
// deleted item, each naming the change, and neither a second time.
func TestGateFlywayDriftAfterACleanReadback(t *testing.T) {
	rec := &recorder{}
	base := rec.start(t, startGateCore(t))
	db := &fakeFlyway{}
	db.add("Repeatable", "", "view a", "SQL", "Success")
	deps := gateDeps{env: map[string]string{}, describe: db.runner(), wait: noWait}
	g := newGateCLI(t, base, "flyway")
	g.common = append(g.common, "--scope", "db-main", "--env", "prod")
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared {
		t.Fatalf("baseline: exit %d\n%s\n%s", code, out, stderr)
	}
	for _, c := range []struct {
		migration, address string
		tamper             func()
	}{
		{"view b", "repeatable/view b#/type", func() { db.apply("JDBC", "view b") }},
		{"view c", "repeatable/view c", func() { db.remove("view c") }},
	} {
		id := g.applyThrough(t, db, deps, c.migration)
		nextSecond() // the outcome is before the drift run's readback
		c.tamper()
		code, out, stderr := g.run(t, gateDrift, deps)
		if code != exitDenied || !strings.Contains(stderr, "1 difference(s)") || !strings.Contains(stderr, "("+c.address+")") {
			t.Fatalf("%s: exit %d\n%s\n%s", c.address, code, out, stderr)
		}
		if n := rec.count("(expectation set by " + id + ")"); n != 1 {
			t.Fatalf("%s: %d requests name %s as what set the expectation, want 1", c.address, n, id)
		}
		nextSecond()
		if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared || !strings.Contains(out, "no drift") {
			t.Fatalf("%s, a second run: exit %d\n%s\n%s", c.address, code, out, stderr)
		}
	}
}

// A change applied between a drift run's readback and its read of the applied changes is not in the readback: it is not
// drift in that run, and the next run, which folds it again, finds it applied.
func TestGateFlywayDriftDuringAnApply(t *testing.T) {
	base := startGateCore(t)
	db := &fakeFlyway{}
	db.add("Repeatable", "", "view a", "SQL", "Success")
	deps := gateDeps{env: map[string]string{}, describe: db.runner(), wait: noWait}
	g := newGateCLI(t, base, "flyway")
	g.common = append(g.common, "--scope", "db-main", "--env", "prod")
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared {
		t.Fatalf("baseline: exit %d\n%s\n%s", code, out, stderr)
	}
	read := db.runner()
	during := gateDeps{env: map[string]string{}, describe: func(ctx context.Context, dir string, argv []string, w io.Writer) ([]byte, error) {
		b, err := read(ctx, dir, argv, w)
		g.applyThrough(t, db, deps, "view b") // after what this readback saw
		return b, err
	}}
	code, out, stderr := g.run(t, gateDrift, during)
	if code != exitCleared || !strings.Contains(out, "1 difference(s) in what a change applied during the readback sets") {
		t.Fatalf("during an apply: exit %d\n%s\n%s", code, out, stderr)
	}
	nextSecond()
	if code, out, stderr := g.run(t, gateDrift, deps); code != exitCleared || !strings.Contains(out, "no drift") || strings.Contains(out, "left to the next run") {
		t.Fatalf("the next run: exit %d\n%s\n%s", code, out, stderr)
	}
}

// nextSecond waits for the next whole second: outcome.at is to the second.
func nextSecond() {
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 10*time.Millisecond)))
}

// count is how many requests carried s.
func (r *recorder) count(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, b := range r.bodies {
		if strings.Contains(b, s) {
			n++
		}
	}
	return n
}

// remove drops a migration, as an object deleted by hand.
func (f *fakeFlyway) remove(description string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.migs = slices.DeleteFunc(f.migs, func(m map[string]any) bool { return m["description"] == description })
}

// applyThrough takes a pending repeatable migration through hold, release, apply and a clean report.
func (g gateCLI) applyThrough(t *testing.T, db *fakeFlyway, deps gateDeps, migration string) string {
	t.Helper()
	db.add("Repeatable", "", migration, "SQL", "Pending")
	code, out, stderr := g.run(t, gateHold, deps, greenChecks...)
	if code != exitCleared {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := g.run(t, gateRelease, deps, "--clearance", id); code != exitCleared {
		t.Fatalf("release: exit %d\n%s\n%s", code, out, stderr)
	}
	db.apply("", migration)
	if code, out, stderr := g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "0"); code != exitCleared || !strings.Contains(out, "readback matched") {
		t.Fatalf("report: exit %d\n%s\n%s", code, out, stderr)
	}
	return id
}

// A value for a pointer the configuration marks sensitive stops hold before it sends anything, from the dry run's
// values and from the inventory's readback.
func TestGateReadbackSensitiveValueSendsNothing(t *testing.T) {
	base := startGateCore(t)
	for _, state := range []string{"Pending", "Success"} { // the dry run's items; the inventory's
		rec := &recorder{}
		g := newGateCLI(t, rec.start(t, base), "flyway")
		p := filepath.Join(g.dir, "gate.yaml")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(raw, []byte("\nsensitive: [/type]\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
		g.common = append(g.common, "--scope", "db-main", "--env", "prod")
		db := &fakeFlyway{}
		db.add("Versioned", "1", "init", "SQL", state)
		code, out, stderr := g.run(t, gateHold, gateDeps{env: map[string]string{}, describe: db.runner()}, greenChecks...)
		if code == exitCleared || !strings.Contains(stderr, "nothing is sent") {
			t.Fatalf("%s: hold: exit %d\n%s\n%s", state, code, out, stderr)
		}
		rec.mu.Lock()
		for _, r := range rec.bodies {
			// Only the applied changes are read, before the target is, and without the sensitive value (SQL).
			if !strings.HasPrefix(r, "GET /v1/clearances?") || strings.Contains(r, "SQL") {
				t.Errorf("%s: hold sent %s", state, r)
			}
		}
		rec.mu.Unlock()
	}
}

// noWait is drift's wait for a test in which nothing happens meanwhile.
func noWait(context.Context, time.Duration) {}
