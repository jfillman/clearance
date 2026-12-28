package main

import (
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
)

// A render shortly after a hold ended carries both wait Jobs and the ConfigMap, from the core's answer and from each store; no store holds them.
func TestAClearedRenderCarriesTheWaitJobForATimeAfterAHold(t *testing.T) {
	const wait = "Sync wait: clearance awaiting approval" // in the hook's annotation too, which says PreSync
	held := func(e *env, by string) {
		at := e.now.Add(-time.Minute).Format(time.RFC3339Nano)
		e.core.answer.Head, e.core.answer.ClearedBy, e.core.answer.DecidedAt = e.cfg.Revision, &by, &at
		e.core.answer.CreatedAt = e.now.Add(-time.Hour).Format(time.RFC3339Nano)
	}
	for _, by := range []string{"people", "policy"} {
		e := cachedEnv(t)
		e.cfg.LKG = true
		held(e, by)
		for _, step := range []struct {
			name  string
			after time.Duration
			want  int
		}{{"the core's answer", 0, 3}, {"the caches", time.Minute, 3}, {"the core confirms", 4 * time.Minute, 3}, {"later", 5 * time.Minute, 0}} {
			e.now = e.now.Add(step.after)
			if out := e.gen(t); strings.Count(out, wait) != step.want {
				t.Errorf("%s, %s: %d, want %d", by, step.name, strings.Count(out, wait), step.want)
			}
		}
		for _, sub := range []string{rendersDir, lkgDir} {
			cfg := e.cfg
			cfg.chartCommit, cfg.chartLooked = chartSHA, true
			key := map[string]string{rendersDir: renderKey(cfg), lkgDir: lkgKey(cfg)}[sub]
			ent, ok := e.d.Cache.getEntry(sub, key, e.now)
			if !ok || ent.Held == nil || strings.Contains(string(ent.Stream), wait) {
				t.Errorf("%s, %s: found %v, held %v, or the Job is stored", by, sub, ok, ent.Held)
			}
		}
	}
	for name, change := range map[string]func(*env){
		"cleared as it was registered": func(e *env) { e.core.answer.CreatedAt = *e.core.answer.DecidedAt },
		"a pull request's change":      func(e *env) { e.core.answer.PR = 7 },
		"another commit":               func(e *env) { e.core.answer.Head = strings.Repeat("9", 40) },
		"cleared long ago":             func(e *env) { e.now = e.now.Add(10 * time.Minute) },
		"a clock far behind":           func(e *env) { e.now = e.now.Add(-12 * time.Minute) },
		"no time":                      func(e *env) { e.core.answer.DecidedAt = nil },
		"no wait image":                func(e *env) { e.cfg.WaitImage = "" },
	} {
		e := cachedEnv(t)
		held(e, "people")
		change(e)
		if strings.Contains(e.gen(t), wait) {
			t.Errorf("%s: the render carries the Job", name)
		}
	}
	// An entry of a plugin that did not know the hold is served, without the Job.
	old := cachedEnv(t)
	held(old, "people")
	old.gen(t)
	cfg := old.cfg
	cfg.chartCommit, cfg.chartLooked = chartSHA, true
	ent, ok := old.d.Cache.getEntry(rendersDir, renderKey(cfg), old.now)
	if !ok || ent.Held == nil {
		t.Fatal("no entry that knows the hold")
	}
	ent.Held = nil
	old.d.Cache.PutRender(ent, old.now)
	asked := len(old.core.reqs)
	if out := old.gen(t); out != string(ent.Stream) || len(old.core.reqs) != asked {
		t.Errorf("an entry without the hold: the core was asked %d times, or the render is not the stored one", len(old.core.reqs)-asked)
	}
	// The outage policy serves the render without it.
	e := cachedEnv(t)
	held(e, "people")
	e.gen(t)
	e.now = e.now.Add(3 * time.Minute)
	e.core.err = &client.UnavailableError{Op: "registerChange", Reason: "timeout"}
	if strings.Contains(e.gen(t), wait) {
		t.Error("the outage policy: the render carries the Job")
	}
}
