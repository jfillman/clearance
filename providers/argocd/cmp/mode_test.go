package main

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/client"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

// OS-3: record-only mode. A tier-2 change renders, no wait Job is in the output, and the core was asked to record it
// (and nothing else) with enforcement record-only.
func TestRecordOnlyRendersATier2ChangeWithNoWaitJobAndSaysItWouldHold(t *testing.T) {
	e := newEnv(t)
	e.cfg.Mode = ModeRecordOnly
	e.core.answer = &client.Change{ID: "ch-rec", State: "holding", Tier: 2, Enforcement: "record-only"}
	o, objs, err := e.generate(t)
	if err != nil || o != Recorded {
		t.Fatal(o, err)
	}
	if len(objs) != 6 {
		t.Fatalf("%d objects: the 6 of the tree and no wait Job", len(objs))
	}
	for _, obj := range objs {
		if md, _ := obj["metadata"].(map[string]any); obj["kind"] == "Job" && isWaitName(md["name"]) {
			t.Errorf("a wait Job is in the output: %v", keyOf(obj))
		}
		if a := ann(obj); a[AnnGrant] != nil {
			t.Errorf("%v carries a grant: record-only never clears: %v", keyOf(obj), a)
		}
	}
	if len(e.core.reqs) != 1 || e.core.reqs[0].Enforcement != client.EnforcementRecordOnly {
		t.Fatalf("the registration did not say record-only: %+v", e.core.reqs)
	}
	if got := e.err.String(); !strings.Contains(got, "record-only") || !strings.Contains(got, "would be held at tier 2") {
		t.Fatalf("stderr: %s", got)
	}
}

// A denial and a tier-0 clear are the same: the render goes through, unstamped, and is recorded. The core being down
// is a warning, not a refusal, and every run registers (no cached render is served).
func TestRecordOnlyNeverRefusesAndNeverStamps(t *testing.T) {
	for name, answer := range map[string]*client.Change{
		"denied":  {ID: "ch-d", State: "denied", Tier: 3},
		"cleared": {ID: "ch-c", State: "cleared", Tier: 0},
	} {
		e := newEnv(t)
		e.cfg.Mode = ModeRecordOnly
		e.core.answer = answer
		for i := 0; i < 2; i++ {
			o, objs, err := e.generate(t)
			if err != nil || o != Recorded || len(objs) != 6 || ann(objs[0])[AnnGrant] != nil {
				t.Fatalf("%s: %v %v %d", name, o, err, len(objs))
			}
		}
		if len(e.core.reqs) != 2 {
			t.Errorf("%s: %d registrations for 2 renders", name, len(e.core.reqs))
		}
	}
	e := newEnv(t)
	e.cfg.Mode = ModeRecordOnly
	e.core.err = &client.UnavailableError{Op: "registerChange", Reason: "timeout"}
	o, objs, err := e.generate(t)
	if err != nil || o != Recorded || len(objs) != 6 || !strings.Contains(e.err.String(), "not recorded") {
		t.Fatal(o, err, e.err.String())
	}
}

// Enforce, the default, is unchanged: the same held answer still gets its wait Jobs.
func TestTheDefaultModeStillHolds(t *testing.T) {
	e := newEnv(t)
	e.core.answer = &client.Change{ID: "ch-held", State: "holding", Tier: 2}
	if o, objs, err := e.generate(t); err != nil || o != Held || len(objs) != 8 {
		t.Fatal(o, err, len(objs))
	}
	if e.core.reqs[0].Enforcement != "" {
		t.Fatal("enforce mode sent an enforcement value")
	}
}

func TestParseModeAndTheDoctor(t *testing.T) {
	for v, want := range map[string]string{"": ModeEnforce, "enforce": ModeEnforce, "record-only": ModeRecordOnly} {
		if got, err := ParseMode(v); err != nil || got != want {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
	for _, v := range []string{"audit", "Record-Only", "warn", "on"} {
		if _, err := ParseMode(v); err == nil || !strings.Contains(err.Error(), ModeEnv) {
			t.Errorf("%q was accepted", v)
		}
	}
	var lvl, msg string
	doctorMode(DoctorEnv{Get: func(k string) string {
		if k == ModeEnv {
			return "record-only"
		}
		return ""
	}}, func(level, name, m, fix string) { lvl, msg = level, name+" "+m })
	if lvl != levelWarn || !strings.Contains(msg, "record-only") {
		t.Fatalf("%s %s", lvl, msg)
	}
}

func TestParseGlobEngine(t *testing.T) {
	for v, want := range map[string]string{"": "3.5", "3.5": "3.5", "3.6": "3.6"} {
		if got, err := ParseGlobEngine(v); err != nil || got != want {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
	for _, v := range []string{"3.4", "3.7", "latest", "3.6.2"} {
		_, err := ParseGlobEngine(v)
		if err == nil || !strings.Contains(err.Error(), GlobEngineEnv) || !strings.Contains(err.Error(), `"3.5"`) || !strings.Contains(err.Error(), `"3.6"`) {
			t.Errorf("%q: %v", v, err)
		}
		if _, err := ParseConfig(func(k string) string {
			if k == GlobEngineEnv {
				return v
			}
			return ""
		}); err == nil || !strings.Contains(err.Error(), GlobEngineEnv) {
			t.Errorf("ParseConfig accepted %q: %v", v, err)
		}
	}
}

func isWaitName(v any) bool { s, _ := v.(string); return waitname.Is(s) || waitname.IsSync(s) }
