package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token/trust"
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

// waitIn is the two wait Jobs and the ConfigMap of a render as they were written, or "" when there is none of them.
func waitIn(t *testing.T, stream string) string {
	t.Helper()
	var wait []string
	for _, doc := range strings.Split(stream, "---\n") {
		if strings.Contains(doc, "Sync wait: clearance awaiting approval") {
			wait = append(wait, strings.TrimSpace(doc))
		}
	}
	if len(wait) != 0 && len(wait) != 3 {
		t.Fatalf("%d wait objects in one render, want 3 or none", len(wait))
	}
	return strings.Join(wait, "\n")
}

// The wait Jobs and the ConfigMap of a cleared render are the held render's, byte for byte (their names and arguments with them), whatever
// serves the render: a full render, the pre-render cache, last-known-good after a fault, or the tree cache alone. After the time, none adds them.
func TestTheJobAfterAClearIsTheHeldRendersFromEveryStore(t *testing.T) {
	steps := []struct {
		sinceClear time.Duration
		calls      int // of the core: one more each time the tree cache is older than its 2 minutes
		want       bool
	}{
		{time.Minute, 1, true},
		{2 * time.Minute, 1, true},
		{5 * time.Minute, 2, true},
		{9*time.Minute + 30*time.Second, 3, true},
		{10*time.Minute + 30*time.Second, 3, false}, // the tree cache still answers: the time is the clear's, not the entry's
		{13 * time.Minute, 4, false},
	}
	for name, store := range map[string]struct {
		lkg    bool
		render time.Duration
	}{
		"the pre-render cache": {render: 15 * time.Minute},
		"last-known-good":      {lkg: true},
		"the tree cache alone": {},
	} {
		for _, pinned := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, pinned=%v", name, pinned), func(t *testing.T) {
				e, c := pinnedEnv(t, true)
				if !pinned {
					e.cfg.Trust = trust.Trust{}
				}
				e.cfg.LKG, e.cfg.RenderCacheTTL = store.lkg, store.render
				created := e.now
				c.change = func(ch *client.Change) { ch.State = "holding" }
				held, err := e.run(t)
				if err != nil {
					t.Fatal(err)
				}
				job := waitIn(t, held)
				if job == "" || pinned != strings.Contains(job, `"--tree"`) {
					t.Fatalf("the held render's wait objects: %s", job)
				}

				cleared := created.Add(time.Hour)
				at := cleared.Format(time.RFC3339Nano)
				c.change = func(ch *client.Change) {
					ch.Head, ch.CreatedAt, ch.DecidedAt = e.cfg.Revision, created.Format(time.RFC3339Nano), &at
				}
				c.calls = 0
				for i, s := range steps {
					e.now = cleared.Add(s.sinceClear)
					rendered := e.exec.count("helm", "")
					out, err := e.run(t)
					if err != nil {
						t.Fatalf("%s after the clear: %v", s.sinceClear, err)
					}
					want := ""
					if s.want {
						want = job
					}
					if got := waitIn(t, out); got != want {
						t.Errorf("%s after the clear, the wait objects are\n%s\nwant\n%s", s.sinceClear, got, want)
					}
					if c.calls != s.calls {
						t.Errorf("%s after the clear: %d core calls, want %d", s.sinceClear, c.calls, s.calls)
					}
					// The render came from the store this case is about.
					ran := e.exec.count("helm", "") > rendered
					fromLKG := strings.Contains(e.err.String(), "LAST-KNOWN-GOOD served")
					if ran != (i == 0 || store.render == 0) || fromLKG != (i > 0 && store.lkg) {
						t.Errorf("%s after the clear: helm ran %v, last-known-good served %v", s.sinceClear, ran, fromLKG)
					}
					if store.lkg {
						e.exec.fail = map[string]error{"helm": toolMissing} // from the second render on
					}
				}
			})
		}
	}
}
