package main

// CF-50: a refusal for want of a clearance token says why there is none and what to do. A core in process, whose clock the
// tests move, answers every command; the proxy in front of it can answer GET /readyz in its place.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"clearancehq.dev/clearance/internal/core"
)

const (
	sayNoKey  = "the core signs no clearance tokens now (no signing key in use)"
	sayEnded  = "the clearance has ended, or is from before the core had a signing key; "
	sayCommit = sayEnded + "push a new commit and have it cleared"
	sayPlan   = sayEnded + "make a new plan and register it"
)

// endedLab is a core and the changes that every command is run for.
type endedLab struct {
	url   string
	ahead atomic.Int64                     // how far the core's clock is ahead of the commands' clock
	ready atomic.Pointer[http.HandlerFunc] // answers GET /readyz in the core's place
	asked atomic.Int64                     // how often /readyz was read
	creds atomic.Int64                     // and how often with a credential
}

func newEndedLab(t *testing.T) *endedLab {
	t.Helper()
	key, _, _ := keyPair(t)
	gateCoreEnv(t, key, nil)
	t.Setenv("CLEARANCE_VERIFIERS", tfRunner)
	cfg, err := core.FromEnv(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth, cfg.Version = true, core.DevAuthenticator(), "test"
	l := &endedLab{}
	ctx, cancel := context.WithCancel(context.Background())
	c, err := core.Build(ctx, cfg, func() time.Time { return time.Now().Add(time.Duration(l.ahead.Load())) }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); c.Close() })
	h := c.Server.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			l.asked.Add(1)
			if r.Header.Get("Authorization") != "" {
				l.creds.Add(1)
			}
			if f := l.ready.Load(); f != nil {
				(*f)(w, r)
				return
			}
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	l.url = srv.URL
	return l
}

// says makes /readyz answer with status and body.
func (l *endedLab) says(status int, body string) {
	f := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
	l.ready.Store(&f)
}

// A command and what its message says of an ended clearance.
type endedStep struct {
	name, ended string
	run         func(extra ...string) (int, string, string)
}

// noTokenServer answers like a core that has cleared every change and has no token for it, for register: its /readyz is l's.
func (l *endedLab) noTokenServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, l.url+"/readyz", nil)
			req.Header = r.Header.Clone()
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer res.Body.Close()
			w.WriteHeader(res.StatusCode)
			io.Copy(w, res.Body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": "ch-0123456789abcdef", "state": "cleared", "tier": 1, "cleared_by": "policy", "token": nil})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// steps clears a change for `clearance gate` and a plan for `hold`, 8 days ago by the core's clock, and returns every
// command that requires a token. applies counts the applies `gate run` started.
func (l *endedLab) steps(t *testing.T) (steps []endedStep, applies *int) {
	t.Helper()
	l.ahead.Store(int64(-8 * 24 * time.Hour))
	applies = new(int)
	g := newGateCLI(t, l.url, "helm")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1)),
		apply: func(context.Context, []string, io.Writer) (int, string, error) { *applies++; return 0, "", nil }}
	gate := func(cmd string, tail ...string) func(extra ...string) (int, string, string) {
		f, args := gateHold, greenChecks
		switch cmd {
		case "release":
			f, args = gateRelease, nil
		case "run":
			f = gateRun
		}
		return func(extra ...string) (int, string, string) {
			return g.run(t, f, deps, append(append(append([]string{}, args...), extra...), tail...)...)
		}
	}
	// The hold itself is refused: by the command's clock, the token of 8 days ago has expired. The change is cleared.
	_, out, stderr := gate("hold")()
	if !strings.Contains(out, " cleared tier 1") {
		t.Fatalf("gate hold: %s\n%s", out, stderr)
	}
	id := strings.Fields(out)[0]

	t.Setenv("GITHUB_REPOSITORY", "example/infra")
	t.Setenv("GITHUB_SHA", strings.Repeat("a", 40))
	t.Setenv("GITHUB_ACTOR", "dana")
	t.Setenv("GITHUB_EVENT_PATH", "")
	tok := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(tok, []byte(tfRunner), 0o600)
	auth := []string{"--url", l.url, "--token-file", tok}
	_, plan, pj := tfDir(t, "tag-only", "the saved plan "+t.Name())
	cli := func(argv ...string) func(extra ...string) (int, string, string) {
		return func(extra ...string) (int, string, string) {
			return cliRun(t, append(append([]string{}, argv...), extra...)...)
		}
	}
	hold := cli(append(append([]string{"hold"}, holdArgv(plan, pj, "--check", "ci=pass", "--check", "provenance=not-agent")...), auth...)...)
	code, out, stderr := hold()
	if code != 0 || !strings.Contains(out, " cleared tier 1") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	planID := strings.Fields(out)[0]
	after := t.TempDir()
	os.WriteFile(filepath.Join(after, "cm.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: shop}\ndata: {k: v}\n"), 0o600)

	l.ahead.Store(0)
	return []endedStep{
		{"gate hold", sayCommit, gate("hold")},
		{"gate release", sayCommit, gate("release", "--clearance", id)},
		{"gate run", sayCommit, gate("run", "--", "helm", "upgrade")},
		{"hold", sayPlan, hold},
		{"release", sayPlan, cli(append([]string{"release", "--plan", plan, "--clearance", planID}, auth...)...)},
		{"register", sayCommit, cli("register", "--app", "shop", "--env", "prod", "--cluster", "prod-1", "--after", after,
			"--url", l.noTokenServer(t), "--token-file", tok)},
	}, applies
}

// refused is a refusal: exit 1, nothing on stdout that a job could take for a release, and one read of /readyz, without the
// caller's token.
func (l *endedLab) refused(t *testing.T, s endedStep, want string) {
	t.Helper()
	l.asked.Store(0)
	code, out, stderr := s.run("--require-token")
	if code != exitDenied || strings.Contains(out, "released") || strings.Contains(out, "root ") || strings.Contains(out, "plan sha256:") ||
		!strings.Contains(stderr, "do not apply: "+want+"\n") {
		t.Errorf("%s: exit %d, want 1 and %q\n%s\n%s", s.name, code, want, out, stderr)
	}
	if n, c := l.asked.Load(), l.creds.Load(); n != 1 || c != 0 {
		t.Errorf("%s: /readyz was read %d times, %d with a credential", s.name, n, c)
	}
}

func TestARefusalSaysWhyThereIsNoToken(t *testing.T) {
	defer func(d time.Duration) { readyTimeout = d }(readyTimeout)
	readyTimeout = 300 * time.Millisecond
	l := newEndedLab(t)
	steps, applies := l.steps(t)

	hang := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	for _, c := range []struct {
		name string
		set  func()
		want func(endedStep) string
	}{
		{"the core's own answer", func() { l.ready.Store(nil) }, func(s endedStep) string { return s.ended }},
		{"enabled", func() { l.says(200, `{"ok":true,"tokenSigning":{"enabled":true,"keyId":"k"}}`) }, func(s endedStep) string { return s.ended }},
		{"off", func() { l.says(200, `{"ok":true,"tokenSigning":{"enabled":false}}`) }, func(endedStep) string { return sayNoKey }},
		{"absent", func() { l.says(200, `{"ok":true}`) }, nil},
		{"not ready", func() { l.says(503, `{"ok":false,"error":"store unreachable"}`) }, nil},
		{"not ready, with the field", func() { l.says(503, `{"ok":false,"tokenSigning":{"enabled":true}}`) }, nil},
		{"an error", func() { l.says(500, `oops`) }, nil},
		{"not JSON", func() { l.says(200, `<html>`) }, nil},
		{"hangs", func() { l.ready.Store(&hang) }, nil},
	} {
		c.set()
		if c.want == nil {
			c.want = func(s endedStep) string { return "either " + sayNoKey + ", or " + s.ended }
		}
		t.Run(c.name, func(t *testing.T) {
			for _, s := range steps {
				start := time.Now()
				l.refused(t, s, c.want(s))
				if d := time.Since(start); d > 5*time.Second { // the limit is 0.3 s; the rest is room for a busy machine
					t.Errorf("%s took %s", s.name, d)
				}
			}
		})
	}
	if *applies != 0 {
		t.Fatalf("gate run started the apply %d times", *applies)
	}

	// With neither option nothing asks /readyz, and the steps go on as before.
	l.ready.Store(nil)
	l.asked.Store(0)
	for _, s := range steps {
		if code, out, stderr := s.run(); code != exitCleared || strings.Contains(stderr, "has ended") {
			t.Errorf("%s, no option: exit %d\n%s\n%s", s.name, code, out, stderr)
		}
	}
	if n := l.asked.Load(); n != 0 {
		t.Errorf("no option: /readyz was read %d times", n)
	}
}

// What the message says to do works, and nothing less does. The core's clock was 8 days behind and is now the commands' own, so a new
// token is one of now for both.
func TestAnEndedClearanceNeedsWhatTheMessageSays(t *testing.T) {
	l := newEndedLab(t)
	l.steps(t) // an ended change of each kind; what follows holds and releases its own

	g := newGateCLI(t, l.url, "helm")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1))}
	head := []string{"--head", strings.Repeat("c", 40), "--require-token"}
	code, out, stderr := g.run(t, gateHold, deps, append(append([]string{}, greenChecks...), head...)...)
	if code != exitCleared {
		t.Fatalf("gate hold, a new commit: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := g.run(t, gateRelease, deps, append([]string{"--clearance", strings.Fields(out)[0]}, head...)...); code != exitCleared || !strings.Contains(out, " released") {
		t.Fatalf("gate release, a new commit: exit %d\n%s\n%s", code, out, stderr)
	}

	tok := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(tok, []byte(tfRunner), 0o600)
	auth := []string{"--url", l.url, "--token-file", tok, "--require-token"}
	hold := func(body string) (int, string, string, string) {
		_, plan, pj := tfDir(t, "tag-only", body)
		code, out, stderr := cliRun(t, append(append([]string{"hold"}, holdArgv(plan, pj, "--check", "ci=pass", "--check", "provenance=not-agent")...), auth...)...)
		return code, out, stderr, plan
	}
	t.Setenv("GITHUB_SHA", strings.Repeat("d", 40))
	if code, out, stderr, _ := hold("the saved plan " + t.Name()); code != exitDenied || !strings.Contains(stderr, sayPlan) {
		t.Fatalf("hold, the same plan under a new commit: exit %d\n%s\n%s", code, out, stderr)
	}
	t.Setenv("GITHUB_SHA", strings.Repeat("a", 40))
	code, out, stderr, plan := hold("a new plan " + t.Name())
	if code != exitCleared {
		t.Fatalf("hold, a new plan of the same commit: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := cliRun(t, append([]string{"release", "--plan", plan, "--clearance", strings.Fields(out)[0]}, auth...)...); code != exitCleared || !strings.Contains(out, "released") {
		t.Fatalf("release, a new plan: exit %d\n%s\n%s", code, out, stderr)
	}
}
