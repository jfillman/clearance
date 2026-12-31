package main

// `clearance gate hold`, `release`, `report` and `run`: the generic CLI gate (SDK-8, docs/cli-gate.md). A gate.yaml
// (clearance.gate/v1, internal/gate/generic) says how a change of a kind loaded from a signed pack is described from
// a dry run's output and what it is bound to; the commands put the description through Clearance with the gate SDK
// (sdk/gate): register and wait, verify the clearance token, re-bind before the apply, and report the outcome through
// the SDK's outbox. The exit codes are the Terraform gate's: 0 cleared, 3 holding, 1 refused or unreachable, 2 usage.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/describe"
	igate "github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/gate/generic"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/sdk/gate"
)

func init() {
	for _, c := range []struct {
		name, summary string
		run           func(context.Context, []string, gateDeps, io.Writer, io.Writer) int
	}{
		{"gate hold", "beta: describe a change with a gate.yaml, register it and wait for Clearance (CI step): --config gate.yaml", gateHold},
		{"gate release", "beta: describe and bind the change again and prove it is the cleared one, before the apply (CI step)", gateRelease},
		{"gate report", "beta: report the apply's outcome with the applied digest (CI step): --clearance <id> --exit-code <n>", gateReport},
		{"gate run", "beta: hold, release, run the apply and report, in one step: --config gate.yaml -- <apply...>", gateRun},
	} {
		run := c.run
		cli.Register(cli.Command{Name: c.name, Summary: c.summary, Run: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return run(ctx, args, gateDeps{env: environ()}, stdout, stderr)
		}})
	}
}

// gateDeps are what the commands take from outside: the environment, the describe command's runner and the apply's
// (tests replace the last two so they need no Flyway, Helm or shell).
type gateDeps struct {
	env      map[string]string
	describe generic.Runner
	apply    applyRunner
	wait     func(context.Context, time.Duration) // drift's wait before it reports; nil: a real one
}

// applyRunner runs the apply's argv; its output is copied to out and returned as the log. A non-zero exit is the code,
// not an error; an error is an apply that could not start.
type applyRunner func(ctx context.Context, argv []string, out io.Writer) (code int, log string, err error)

func execApply(ctx context.Context, argv []string, out io.Writer) (int, string, error) {
	var log bytes.Buffer
	w := io.MultiWriter(out, &limitedBuffer{b: &log, n: 4 << 20})
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = w, w, os.Stdin
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), log.String(), nil
	}
	if err != nil {
		return -1, log.String(), err
	}
	return 0, log.String(), nil
}

// limitedBuffer keeps the first n bytes (the log report.applied reads) and drops the rest without failing the apply.
type limitedBuffer struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// gateFlags are the flags the four commands share.
type gateFlags struct {
	config, url, audience, tokenFile, dir string
	scope, env, app                       string
	repo, head, base, proposer, propKind  string
	pr                                    *int64
	checks                                []string
	timeout                               time.Duration
	trust                                 *trustFlags // nil: the command does not check the token (report)
}

// bindTrust adds the token trust options (trust.go, docs/gate/trust-model.md) to a command that lets an apply proceed.
func (f *gateFlags) bindTrust(fs *flag.FlagSet) {
	f.trust = &trustFlags{}
	f.trust.bind(fs, "")
}

func (f *gateFlags) bind(fs *flag.FlagSet, env map[string]string) {
	fs.StringVar(&f.config, "config", "gate.yaml", "the gate's clearance.gate/v1 configuration")
	fs.StringVar(&f.url, "url", env["CLEARANCE_URL"], "Clearance's gateway (CLEARANCE_URL)")
	fs.StringVar(&f.audience, "audience", "clearance", "the OIDC token's audience")
	fs.StringVar(&f.tokenFile, "token-file", "", "a file holding a bearer token Clearance accepts, re-read per request, instead of GitHub's OIDC")
	fs.StringVar(&f.dir, "dir", defaultGateDir(env), "the gate's directory: the outbox (outbox/) and the changes this job held (changes/)")
	fs.StringVar(&f.scope, "scope", "", "override target.scope")
	fs.StringVar(&f.env, "env", "", "override target.environment")
	fs.StringVar(&f.app, "app", "", "override target.app")
	fs.StringVar(&f.repo, "repo", "", "owner/name (default GITHUB_REPOSITORY)")
	fs.StringVar(&f.head, "head", "", "the commit (default: the event's PR head, else GITHUB_SHA)")
	fs.StringVar(&f.base, "base", "", "the base commit, if any")
	fs.Func("pr", "default: the event's pull request, else 0 (a pushed commit)", func(s string) error {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int value: %q", s)
		}
		f.pr = &n
		return nil
	})
	fs.StringVar(&f.proposer, "proposer", "", "default: user:$GITHUB_ACTOR")
	fs.StringVar(&f.propKind, "proposer-kind", "person", "person, agent, system or unknown")
	fs.Func("check", "name=value, e.g. ci=pass (repeatable)", func(s string) error { f.checks = append(f.checks, s); return nil })
	fs.DurationVar(&f.timeout, "timeout", 5*time.Minute, "how long to keep trying an unreachable Clearance before exit 1 (release, report)")
}

func defaultGateDir(env map[string]string) string {
	if t := env["RUNNER_TEMP"]; t != "" {
		return filepath.Join(t, "clearance-gate")
	}
	return ".clearance-gate"
}

// gateCtx is a loaded configuration and the inputs of a description.
type gateCtx struct {
	f    *gateFlags
	g    *generic.Gate
	in   generic.Inputs
	prov gate.Provenance
	// trust is the pin and --require-token, loaded; empty for report, which checks no token.
	trust *tokenTrust
	noted bool // the not-pinned-or-required line is printed once per command (run is hold and release)
}

func (f *gateFlags) load(name string, env map[string]string) (*gateCtx, error) {
	if !slices.Contains(igate.ProposerKinds, f.propKind) {
		return nil, usagef("--proposer-kind is one of %s", strings.Join(igate.ProposerKinds, ", "))
	}
	trust := &tokenTrust{}
	if f.trust != nil {
		var err error
		if trust, err = f.trust.load(env); err != nil {
			return nil, err
		}
	}
	g, err := generic.Load(f.config)
	if err != nil {
		return nil, usagef("%s", err)
	}
	event := githubEvent(env)
	prDoc, _ := event["pull_request"].(map[string]any)
	in := generic.Inputs{Target: generic.Target{Scope: f.scope, Environment: f.env, App: f.app},
		Repo: firstOf(f.repo, env["GITHUB_REPOSITORY"]), Commit: firstOf(f.head, strAt(prDoc, "head", "sha"), env["GITHUB_SHA"]),
		Base:        firstOf(f.base, strAt(prDoc, "base", "sha")),
		DescribedBy: describe.DescribedBy{Provider: g.Config.Provider, Version: strings.TrimPrefix(userAgent(), "clearance-register/")}}
	if f.pr != nil {
		in.PR = *f.pr
	} else if n, ok := pycompat.AsInt(prDoc["number"]); ok {
		in.PR = n
	}
	if in.DescribedBy.Version == "clearance-register" {
		in.DescribedBy.Version = ""
	}
	checks := map[string]string{}
	for _, c := range f.checks {
		k, v, _ := strings.Cut(c, "=")
		if k == "" || v == "" {
			return nil, usagef("--check is name=value, not %s", pycompat.Repr(c))
		}
		checks[k] = v
	}
	proposer := f.proposer
	if proposer == "" {
		proposer = "unknown"
		if u := env["GITHUB_ACTOR"]; u != "" {
			proposer = "user:" + u
		}
	}
	return &gateCtx{f: f, g: g, in: in, prov: gate.Provenance{Proposer: proposer, ProposerKind: f.propKind, Checks: checks,
		ApplyPath: g.Config.ApplyPath}, trust: trust}, nil
}

// runner is the gate SDK's runner for the configuration's provider: its outbox under --dir, every tier held while
// Clearance is unreachable (the CLI gate lands nothing it could not have cleared).
func (c *gateCtx) runner() (*gate.Runner, error) {
	if c.f.url == "" {
		return nil, usagef("--url or CLEARANCE_URL is required")
	}
	box := filepath.Join(c.f.dir, "outbox")
	if err := os.MkdirAll(box, 0o700); err != nil {
		return nil, err
	}
	tok := gate.GitHubActionsToken(c.f.audience)
	if c.f.tokenFile != "" {
		tok = gate.ServiceAccountToken(c.f.tokenFile)
	}
	return gate.New(gate.Config{Core: gate.ClientOptions{BaseURL: c.f.url, Token: tok, Provider: c.g.Config.Provider,
		UserAgent: userAgent()}, OutboxDir: box,
		Outage:      map[int]gate.OutageAction{0: gate.OutageHold, 1: gate.OutageHold, 2: gate.OutageHold, 3: gate.OutageHold},
		TrustedKeys: c.trust.keys, TrustedThumbprints: c.trust.prints, RequireToken: c.trust.require})
}

// describeChange runs the describe step.
func (c *gateCtx) describeChange(ctx context.Context, deps gateDeps, stderr io.Writer) (*generic.Described, error) {
	return c.g.Describe(ctx, deps.describe, c.in, stderr)
}

// The changes a job held are kept under --dir/changes, one file per change, so release and report (later steps of
// the same job) read the description that was registered.
func changeFile(dir, id string) (string, error) {
	if !strings.HasPrefix(id, "ch-") || strings.ContainsAny(id, `/\.`) || len(id) > 64 {
		return "", usagef("--clearance is a change id (ch-...), not %s", pycompat.Repr(id))
	}
	return filepath.Join(dir, "changes", id+".json"), nil
}

func saveChange(dir, id string, d *describe.Description) error {
	p, err := changeFile(dir, id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}

func loadChange(dir, id string) (*describe.Description, error) {
	p, err := changeFile(dir, id)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, usagef("%s: %v (run `clearance gate hold` in this job first, with the same --dir)", p, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return describe.Parse(v)
}

func parseGateFlags(name string, f *gateFlags, fs *flag.FlagSet, argv []string, stderr io.Writer, extra bool) ([]string, int, bool) {
	fs.SetOutput(stderr)
	if err := fs.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0, false
		}
		return nil, exitUsage, false
	}
	if fs.NArg() > 0 && !extra {
		fmt.Fprintf(stderr, "clearance %s: unrecognized arguments: %s\n", name, strings.Join(fs.Args(), " "))
		return nil, exitUsage, false
	}
	return fs.Args(), 0, true
}

// exitFor is a usage error's exit 2 or any other error's 1, with the message.
func exitFor(name string, err error, stderr io.Writer) int {
	fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
	var u *usageError
	if errors.As(err, &u) {
		return exitUsage
	}
	return exitDenied
}

// ---- hold ----

type holdOpts struct {
	noWait, dryRun bool
	waitTimeout    time.Duration
}

func gateHold(ctx context.Context, argv []string, deps gateDeps, stdout, stderr io.Writer) int {
	var f gateFlags
	var o holdOpts
	fs := flag.NewFlagSet("gate hold", flag.ContinueOnError)
	f.bind(fs, deps.env)
	f.bindTrust(fs)
	fs.BoolVar(&o.noWait, "no-wait", false, "register and answer; exit 3 when the change is holding")
	fs.DurationVar(&o.waitTimeout, "wait-timeout", 0, "stop waiting after this long, exit 3 (default: until the change leaves holding)")
	fs.BoolVar(&o.dryRun, "dry-run", false, "print the change description and stop")
	if _, code, ok := parseGateFlags("gate hold", &f, fs, argv, stderr, false); !ok {
		return code
	}
	c, err := f.load("gate hold", deps.env)
	if err != nil {
		return exitFor("gate hold", err, stderr)
	}
	c.trust.note("gate hold", stderr)
	_, _, code := c.hold(ctx, deps, o, stdout, stderr)
	return code
}

// hold describes, registers and waits; it returns the change id and the description on exit 0.
func (c *gateCtx) hold(ctx context.Context, deps gateDeps, o holdOpts, stdout, stderr io.Writer) (string, *describe.Description, int) {
	const name = "gate hold"
	var r *gate.Runner
	var before mark
	if c.g.Config.Readback != nil && !o.dryRun {
		// Before the describe step: with inventory dryRun, that step reads the target.
		var err error
		if r, before, err = c.mark(ctx, markWait); err != nil {
			fmt.Fprintf(stderr, "clearance %s: warning: the readback after the apply orders the applied changes by time, not by record: %s\n", name, err)
		}
	}
	res, err := c.describeChange(ctx, deps, stderr)
	if err != nil {
		// A describe step that fails (its command, its output or a bind glob) refuses: exit 1, not usage.
		return "", nil, exitFor(name, err, stderr)
	}
	d := res.Description
	if o.dryRun {
		raw, err := marshal(d, true)
		if err != nil {
			return "", nil, exitFor(name, err, stderr)
		}
		fmt.Fprintf(stdout, "%s\n", raw)
		return "", nil, exitCleared
	}
	if r == nil {
		if r, err = c.runner(); err != nil {
			return "", nil, exitFor(name, err, stderr)
		}
	}
	// The pre-apply inventory (SDK-11) is read before the change is registered: its mark starts the changes the
	// readback after the apply folds.
	inv, err := c.inventory(ctx, deps, res, before, stderr)
	if err != nil {
		return "", nil, exitFor(name, err, stderr)
	}
	_ = r.Flush(ctx) // what an earlier step left in the outbox goes first
	wctx := ctx
	if o.waitTimeout > 0 {
		var cancel context.CancelFunc
		wctx, cancel = context.WithTimeout(ctx, o.waitTimeout)
		defer cancel()
	}
	ch, err := r.Register(wctx, d, c.prov)
	if err != nil {
		fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
		return "", nil, exitDenied
	}
	if err := saveChange(c.f.dir, ch.ID, d); err != nil {
		return "", nil, exitFor(name, err, stderr)
	}
	if inv != nil {
		p, err := inventoryFile(c.f.dir, ch.ID)
		if err == nil {
			err = writeJSONFile(p, inv)
		}
		if err != nil {
			return "", nil, exitFor(name, err, stderr)
		}
	}
	fmt.Fprintf(stdout, "%s %s tier %d\n", ch.ID, ch.State, ch.Tier)
	if ap := ch.ApplyPath; ap != nil {
		// What the core found of the declared apply path (SDK-10): its finding, not the gate's.
		fmt.Fprintf(stdout, "apply path %s: %s (%s)\n", ap.Declared, ap.Status, ap.Detail)
	}
	state := ch.State
	var ans *gate.ClearanceAnswer
	if state == "holding" {
		req := ch.Requirement
		if req != nil {
			fmt.Fprintf(stdout, "holding for people: %d from %s\n", req.Owner, firstOf(req.OwnerGroup, "?"))
		}
		if o.noWait {
			return ch.ID, d, exitHolding
		}
		ans, err = r.Wait(wctx, ch.ID)
		if errors.Is(err, gate.ErrNoDecision) {
			fmt.Fprintf(stderr, "clearance %s: still holding when the wait ended\n", name)
			return ch.ID, d, exitHolding
		}
		if err != nil {
			fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
			return ch.ID, d, exitDenied
		}
		state = ans.State
		line := fmt.Sprintf("%s %s tier %d", ch.ID, ans.State, ans.Tier)
		if ans.ClearedBy != nil {
			line += " cleared_by " + *ans.ClearedBy
		}
		fmt.Fprintln(stdout, line)
	}
	if state != "cleared" {
		if ch.DenyReason != nil {
			fmt.Fprintf(stderr, "denied: %s\n", *ch.DenyReason)
		}
		fmt.Fprintf(stderr, "clearance %s: %s is %s, not cleared: do not apply\n", name, ch.ID, state)
		return ch.ID, d, exitDenied
	}
	if o.noWait && !c.trust.set() {
		// Not checked here, as before the options existed: release checks the token before the apply.
		c.noteUntrusted(name, stderr)
		fmt.Fprintf(stdout, "root %s\n", d.Subject.Root)
		return ch.ID, d, exitCleared
	}
	if ans == nil {
		if ans, err = r.Clearance(wctx, ch.ID); err != nil {
			fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
			return ch.ID, d, exitDenied
		}
	}
	if code := c.verifyToken(wctx, r, name, ch.ID, d, ans, stderr); code != exitCleared {
		return ch.ID, d, code
	}
	fmt.Fprintf(stdout, "root %s\n", d.Subject.Root)
	return ch.ID, d, exitCleared
}

// noteUntrusted prints, once per command, that the token is neither pinned nor required.
func (c *gateCtx) noteUntrusted(name string, stderr io.Writer) {
	if !c.noted {
		c.noted = true
		noteUntrusted(name, stderr)
	}
}

// verifyToken checks the change's clearance token against this description and the keys the gate trusts: the pinned
// ones, or the core's when there is no pin. A core with no signing key issues no token, and a change past its horizon
// has none: a pin or --require-token then refuses, and otherwise the gate holds to the change's state and root (and,
// on release, its target) as the core answered them, and says so.
func (c *gateCtx) verifyToken(ctx context.Context, r *gate.Runner, name, id string, d *describe.Description, ans *gate.ClearanceAnswer, stderr io.Writer) int {
	if ans.Token == nil {
		if r.RequireToken() { // --require-token, or a pin
			fmt.Fprintf(stderr, "clearance %s: %s has no live clearance token and a verified token is required: do not apply: %s\n", name, id,
				noTokenCause(ctx, c.f.url, d.Subject.Kind))
			return exitDenied
		}
		fmt.Fprintf(stderr, "clearance %s: the core issued no live clearance token for %s: the change's state and root (and, on release, its target) are the check\n", name, id)
	} else if _, err := r.VerifyToken(ctx, id, d, ans.Token); err != nil {
		fmt.Fprintf(stderr, "clearance %s: the clearance token does not verify: %s: do not apply\n", name, err)
		return exitDenied
	}
	if !c.trust.set() {
		c.noteUntrusted(name, stderr)
	}
	return exitCleared
}

// ---- release ----

func gateRelease(ctx context.Context, argv []string, deps gateDeps, stdout, stderr io.Writer) int {
	var f gateFlags
	var id string
	fs := flag.NewFlagSet("gate release", flag.ContinueOnError)
	f.bind(fs, deps.env)
	f.bindTrust(fs)
	fs.StringVar(&id, "clearance", "", "the change's id, from `clearance gate hold` (required)")
	if _, code, ok := parseGateFlags("gate release", &f, fs, argv, stderr, false); !ok {
		return code
	}
	if !requireFlags("gate release", stderr, [2]string{"--clearance", id}) {
		return exitUsage
	}
	c, err := f.load("gate release", deps.env)
	if err != nil {
		return exitFor("gate release", err, stderr)
	}
	c.trust.note("gate release", stderr)
	_, code := c.release(ctx, deps, id, stdout, stderr)
	return code
}

// release describes and binds the change again (apply.check: rebind) and proves it is the cleared one: the change is
// cleared, its target and its root are the ones described now, and its token verifies against this description.
func (c *gateCtx) release(ctx context.Context, deps gateDeps, id string, stdout, stderr io.Writer) (*describe.Description, int) {
	const name = "gate release"
	if _, err := changeFile(c.f.dir, id); err != nil {
		return nil, exitFor(name, err, stderr)
	}
	res, err := c.describeChange(ctx, deps, stderr)
	if err != nil {
		return nil, exitFor(name, fmt.Errorf("re-binding: %w", err), stderr)
	}
	d := res.Description
	r, err := c.runner()
	if err != nil {
		return nil, exitFor(name, err, stderr)
	}
	tctx, cancel := context.WithTimeout(ctx, c.f.timeout)
	defer cancel()
	ans, err := r.Clearance(tctx, id)
	if err != nil {
		fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
		return nil, exitDenied
	}
	if ans.State != "cleared" {
		fmt.Fprintf(stderr, "clearance %s: %s is %s, not cleared: do not apply\n", name, id, ans.State)
		return nil, exitDenied
	}
	if err := sameTarget(d, ans); err != nil {
		fmt.Fprintf(stderr, "clearance %s: %s %s: do not apply\n", name, id, err)
		return nil, exitDenied
	}
	cleared := strings.TrimPrefix(ans.TreeDigest, "sha256:")
	if cleared == "" || cleared != d.Subject.Root {
		why := "what is described now is not what was cleared"
		if held, err := loadChange(c.f.dir, id); err == nil && generic.BoundFiles(held) != generic.BoundFiles(d) {
			why = "the bound files changed since the hold"
		}
		fmt.Fprintf(stderr, "clearance %s: %s: the root is %s but %s was cleared for %s: do not apply\n", name, why, d.Subject.Root, id, firstOf(cleared, "(none)"))
		return nil, exitDenied
	}
	if code := c.verifyToken(tctx, r, name, id, d, ans, stderr); code != exitCleared {
		return nil, code
	}
	if err := saveChange(c.f.dir, id, d); err != nil {
		return nil, exitFor(name, err, stderr)
	}
	fmt.Fprintf(stdout, "%s released: root %s is the cleared change\n", id, d.Subject.Root)
	return d, exitCleared
}

// sameTarget compares the target the core answers for a change with the one described now, by the rules
// gate.Runner.VerifyToken has for a token: cluster, environment and app exactly, the repository without case. The root
// does not cover them. A description of this gate always has all four, and the core keeps all four of a change it
// registers, so an answer without one is of another target.
func sameTarget(d *describe.Description, ans *gate.ClearanceAnswer) error {
	if ans.Cluster == d.Target.Scope && ans.Env == d.Target.Environment && ans.App == d.Target.App && strings.EqualFold(ans.Repo, d.Source.Repo) {
		return nil
	}
	return fmt.Errorf("is for %s, not %s", targetText(ans.App, ans.Cluster, ans.Env, ans.Repo),
		targetText(d.Target.App, d.Target.Scope, d.Target.Environment, d.Source.Repo))
}

func targetText(app, cluster, env, repo string) string {
	const none = "(none)"
	return fmt.Sprintf("%s on %s/%s from %s", firstOf(app, none), firstOf(cluster, none), firstOf(env, none), firstOf(repo, none))
}

// ---- report ----

func gateReport(ctx context.Context, argv []string, deps gateDeps, stdout, stderr io.Writer) int {
	var f gateFlags
	var id, logPath string
	exitCode := -1
	fs := flag.NewFlagSet("gate report", flag.ContinueOnError)
	f.bind(fs, deps.env)
	fs.StringVar(&id, "clearance", "", "the change's id, from `clearance gate hold` (required)")
	fs.IntVar(&exitCode, "exit-code", -1, "the apply's exit status (required)")
	fs.StringVar(&logPath, "apply-log", "", "the apply's output, read by report.applied and never sent")
	if _, code, ok := parseGateFlags("gate report", &f, fs, argv, stderr, false); !ok {
		return code
	}
	if !requireFlags("gate report", stderr, [2]string{"--clearance", id}) {
		return exitUsage
	}
	if exitCode < 0 {
		fmt.Fprintln(stderr, "clearance gate report: the following arguments are required: --exit-code")
		return exitUsage
	}
	c, err := f.load("gate report", deps.env)
	if err != nil {
		return exitFor("gate report", err, stderr)
	}
	log := ""
	if logPath != "" {
		b, err := os.ReadFile(logPath)
		if err != nil {
			return exitFor("gate report", usagef("--apply-log: %s", err), stderr)
		}
		log = string(b)
	}
	return c.report(ctx, deps, id, exitCode, log, "steps", stdout, stderr)
}

// report posts the apply's outcome: applied as report.applied reads the exit status and the log, and the digest of
// what was applied, which is the cleared root when the bound files are still the ones the change was cleared for.
func (c *gateCtx) report(ctx context.Context, deps gateDeps, id string, exitCode int, log, mode string, stdout, stderr io.Writer) int {
	const name = "gate report"
	d, err := loadChange(c.f.dir, id)
	if err != nil {
		return exitFor(name, err, stderr)
	}
	applied, err := c.g.Applied(exitCode, log)
	if err != nil {
		return exitFor(name, usagef("%s", err), stderr)
	}
	digest, matched := d.Subject.Root, true
	var missing []string
	if c.g.Config.Bind != nil && len(c.g.Config.Bind.Files) > 0 {
		// A bound file gone after the hold (deleted by the apply or by tampering) is a mismatch: the digest is of the
		// files that are left, and the outcome and the digest-mismatch exception are still recorded (fail closed).
		files, gone, err := c.g.BoundFileDigests()
		if err != nil {
			return exitFor(name, err, stderr)
		}
		missing = gone
		if fd, _ := generic.FilesDigest(files); len(missing) > 0 || fd != generic.BoundFiles(d) {
			rb, err := generic.Rebound(d, files)
			if err != nil {
				return exitFor(name, err, stderr)
			}
			digest, matched = rb.Subject.Root, false
		}
	}
	r, err := c.runner()
	if err != nil {
		return exitFor(name, err, stderr)
	}
	tctx, cancel := context.WithTimeout(ctx, c.f.timeout)
	defer cancel()
	if err := r.Outcome(tctx, gate.OutcomeReport{ChangeID: id, Description: d, Applied: applied, Digest: digest,
		Extra: map[string]any{"mode": mode, "exit_code": exitCode}}); err != nil {
		fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
		return exitDenied
	}
	if !matched {
		result := "the bound files changed after the hold: what was applied is not what was cleared"
		if len(missing) > 0 {
			result = "a bound file is gone after the hold (" + strings.Join(missing, ", ") + " matches no file): what was applied is not what was cleared"
		}
		rep := gate.Report{Principal: c.prov.Proposer, Target: d.Subject.Kind + ":" + d.Subject.Root, App: d.Target.App,
			Result: result, ChangeID: id,
			Destination: gate.Destination{Cluster: d.Target.Scope, Environment: d.Target.Environment}}
		if err := r.DigestMismatch(tctx, rep, d.Subject.Root, digest); err != nil {
			fmt.Fprintf(stderr, "clearance %s: %s\n", name, err)
		}
	}
	if err := flushReports(tctx, r, stderr); err != nil {
		fmt.Fprintf(stderr, "clearance %s: the outcome is not recorded yet; it waits in %s: %s\n", name, filepath.Join(c.f.dir, "outbox"), err)
		return exitDenied
	}
	fmt.Fprintf(stdout, "%s outcome recorded: applied=%t matched=%t mode %s\n", id, applied, matched, mode)
	// Readback (SDK-11): an applied change's target is read back and checked against what the cleared changes say.
	// A readback that cannot be made, or that files an exception, exits 1.
	readbackFiled := false
	if applied && c.g.Config.Readback != nil {
		filed, err := c.readbackAfter(tctx, deps, r, id, d, stdout, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "clearance %s: readback: %s\n", name, err)
			return exitDenied
		}
		readbackFiled = filed
	}
	if !matched {
		if len(missing) > 0 {
			fmt.Fprintf(stderr, "clearance %s: bind.files: %s matches no file\n", name, strings.Join(missing, ", "))
		}
		fmt.Fprintf(stderr, "clearance %s: the bound files are not the cleared ones (digest %s): the gate recorded a digest-mismatch exception\n", name, digest)
		return exitDenied
	}
	if readbackFiled {
		return exitDenied
	}
	return exitCleared
}

// ---- run ----

func gateRun(ctx context.Context, argv []string, deps gateDeps, stdout, stderr io.Writer) int {
	var f gateFlags
	var o holdOpts
	fs := flag.NewFlagSet("gate run", flag.ContinueOnError)
	f.bind(fs, deps.env)
	f.bindTrust(fs)
	fs.DurationVar(&o.waitTimeout, "wait-timeout", 0, "stop waiting after this long, exit 3 (default: until the change leaves holding)")
	apply, code, ok := parseGateFlags("gate run", &f, fs, argv, stderr, true)
	if !ok {
		return code
	}
	if len(apply) == 0 {
		fmt.Fprintln(stderr, "clearance gate run: the apply follows --: clearance gate run --config gate.yaml -- <apply...>")
		return exitUsage
	}
	c, err := f.load("gate run", deps.env)
	if err != nil {
		return exitFor("gate run", err, stderr)
	}
	c.trust.note("gate run", stderr)
	id, _, code := c.hold(ctx, deps, o, stdout, stderr)
	if code != exitCleared {
		return code
	}
	if _, code := c.release(ctx, deps, id, stdout, stderr); code != exitCleared {
		return code
	}
	run := deps.apply
	if run == nil {
		run = execApply
	}
	exit, log, err := run(ctx, apply, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "clearance gate run: the apply did not start: %s\n", err)
		exit = 127
	}
	if code := c.report(ctx, deps, id, exit, log, "run", stdout, stderr); code != exitCleared {
		return code
	}
	if applied, _ := c.g.Applied(exit, log); !applied {
		fmt.Fprintf(stderr, "clearance gate run: the apply failed (exit %d): reported applied=false\n", exit)
		return exitDenied
	}
	return exitCleared
}
