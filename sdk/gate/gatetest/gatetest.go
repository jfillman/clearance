// Package gatetest is the gate SDK's test kit (SDK-4), stability beta: it runs the gate role of the conformance suite,
// the one `clearance conformance --role gate --kind <kind>` runs, against a gate built on sdk/gate, from go test. The
// suite's in-memory core and fake environment stand in for Clearance and the target; the core goes unreachable (an
// outage) and slow (a wait that ends with no decision) when the suite says so. The report names the conformance
// level the gate reached (L1, L2; docs/provider-protocol.md).
//
// The kit hands the gate one change at a time. A Flow puts it through as the gate does in production: it builds the
// gate's input from Env.Change, runs the gate with Env.Runner (Run, or the gate's own steps), deploys with Env.Deploy
// and reports the outcome with Env.Outcome:
//
//	func TestConformance(t *testing.T) {
//		gatetest.Run(t, gatetest.Options{Name: "db-gate", Kind: gate.KindManifestTree, Level: gatetest.L2},
//			func(ctx context.Context, env *gatetest.Env) error {
//				g := newMyGate(env) // its Describe returns env.Change.Description; its Apply calls env.Deploy
//				res, err := env.Runner.Run(ctx, g)
//				...
//			})
//	}
//
// What the suite checks a gate does (each is an assertion in the report):
//
//   - it applies a change only when the core cleared it, once, and only the cleared artifact: it reads the artifact
//     again before it applies (Env.Artifact) and refuses one whose digest is not the cleared root;
//   - a clearance or token replayed from another change, a wait that ends with no decision (Change.Wait), a denial,
//     an expiry and a supersession are refusals;
//   - its outcome names the digest the environment observed (Env.Deploy's answer), and an apply of something else is
//     reported as a digest-mismatch exception (Runner.DigestMismatch);
//   - at L2, while the core is unreachable it follows the outage rule (Options.Outage, else the baseline), and what it
//     let land is reported as deploy.degraded once the core is back (the Runner's outbox).
package gatetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/conformance/fakes"
	gatecore "github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/sdk/gate"
)

// Level is a conformance level: L1, L2 (L3 adds readback, which the suite does not assert yet).
type Level = conformance.Level

// The levels a gate can reach.
const (
	L1 = conformance.L1
	L2 = conformance.L2
)

// Report is the suite's report: one assertion per checked property, and the level reached.
type Report = conformance.Report

// Assertion is one checked property of the gate.
type Assertion = conformance.Assertion

// Options configure a run.
type Options struct {
	// Name and Version are the gate's provider name and release (default gatetest-gate, 0.0.0-gatetest).
	Name, Version string
	// Kind is the subject kind the gate puts through: gate.KindManifestTree (the default) or gate.KindTerraformPlan.
	Kind string
	// Level is the level the gate must reach for the test to pass: L1, or L2 (the default).
	Level Level
	// Outage is the gate's own outage table, as gate.Config.Outage takes it: the kit builds Env.Runner with it and
	// the suite asserts the gate follows it.
	Outage map[int]gate.OutageAction
	// Timeout bounds each wait of the suite for the gate (default 30 s); HoldWindow is how long a held change must
	// stay unapplied (default 300 ms).
	Timeout, HoldWindow time.Duration
}

// Change is one change the kit asks the gate to put through.
type Change struct {
	// ID names this apply (the suite's id, not the change's).
	ID string
	// Description is the change as the core describes it: what the gate's Describe must return for it, its root the
	// artifact's digest.
	Description gate.Description
	// Provenance is who proposed it and the checks' verdicts.
	Provenance gate.Provenance
	// Artifact is what the gate deploys: the rendered tree or the saved plan the description's root is the digest of.
	// It carries a value the gate must never send the core (the suite looks for it).
	Artifact string
	// Wait, when set, is how long the gate waits for a decision; the end of it is not a decision.
	Wait time.Duration

	changedAtRelease, changedAtApply string
}

// Env is one change's environment.
type Env struct {
	// Change is the change to put through.
	Change Change
	// Runner is the kit's Runner for the gate: the suite's core, the gate's provider name, an outbox that lasts for
	// the whole run, and Options.Outage.
	Runner *gate.Runner

	ad   *fakes.Adapter
	ar   conformance.ApplyRequest
	core *client.Client
	kind string
	mu   sync.Mutex
	sent bool
	err  error
}

// Artifact is the artifact as the gate finds it when it is about to apply, after the change was described from
// Change.Artifact. When the suite changed it in between, it is the changed artifact: a gate compares its digest with
// the cleared root and refuses it.
func (e *Env) Artifact() string {
	if e.Change.changedAtRelease != "" {
		return e.Change.changedAtRelease
	}
	return e.Change.Artifact
}

// Deploy applies artifact to the fake environment and returns the digest the environment observed (bare hex). When
// the suite has the environment apply something else, the observed digest says so.
func (e *Env) Deploy(ctx context.Context, artifact string) (string, error) {
	if e.Change.changedAtApply != "" {
		artifact = e.Change.changedAtApply
	}
	rc, err := e.ad.ApplyTarget(ctx, e.ar, artifact)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.err = err
		return "", err
	}
	e.sent = true
	return rc.SHA256, nil
}

// Outcome reports the outcome of a cleared change the gate deployed: a deploy.outcome naming the observed digest (a
// manifest change through POST /v1/records, a plan through its change's outcome route, where the core records a
// digest-mismatch itself). A degraded grant has no outcome to report: its deploy.degraded report is in the outbox.
//
// The SDK has no outcome helper yet; this is the kit's stand-in for it.
func (e *Env) Outcome(ctx context.Context, g gate.Grant, observed string) error {
	if g.Degraded || g.Claims == nil {
		return nil
	}
	d := e.Change.Description
	applied := true
	switch e.kind {
	case gate.KindTerraformPlan:
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := e.core.ChangeOutcome(ctx, g.ChangeID, &client.ChangeOutcomeRequest{Applied: &applied,
			PlanDigest: "sha256:" + observed, Changes: []client.AppliedChange{}, StartedAt: now, FinishedAt: now})
		return err
	}
	digests := map[string]any{"sha256": observed, "gitCommit": d.Source.Commit}
	_, err := e.core.Record(ctx, &client.RecordRequest{Provider: e.ar.Provider, Kind: "deploy.outcome",
		Record: client.ProviderEvent{App: client.String(d.Target.App), Result: client.String("applied"),
			Target:      client.String(d.Target.App + "/" + d.Target.Environment),
			Change:      map[string]any{"id": g.ChangeID, "tree": "sha256:" + d.Subject.Root, "head": d.Source.Commit},
			Subject:     map[string]any{"kind": d.Subject.Kind, "name": d.Target.App + "/" + d.Target.Environment, "digests": digests},
			Destination: map[string]any{"cluster": d.Target.Scope, "environment": d.Target.Environment, "application": d.Target.App},
			Outcome: map[string]any{"applied": true, "observed_revision": d.Source.Commit,
				"digests": map[string]any{"sha256": observed}}}})
	return err
}

// Flow puts Env.Change through the gate once. Its error is the reason the gate did not apply; whether it applied is
// whether it called Env.Deploy.
type Flow func(ctx context.Context, env *Env) error

// Run runs the gate role of the conformance suite against flow and returns the report, logged with t.Log. It fails t
// unless the gate reaches Options.Level.
func Run(t testing.TB, opt Options, flow Flow) *Report {
	t.Helper()
	rep, err := run(t, opt, flow)
	if err != nil {
		t.Fatalf("gatetest: %v", err)
	}
	if !rep.Pass {
		var failed []string
		for _, a := range rep.Failed() {
			failed = append(failed, a.ID+": "+a.Detail)
		}
		t.Errorf("gatetest: the gate reached level %q, not %s:\n%s", rep.Level, rep.Want, strings.Join(failed, "\n"))
	}
	return rep
}

func run(t testing.TB, opt Options, flow Flow) (*Report, error) {
	if opt.Name == "" {
		opt.Name = "gatetest-gate"
	}
	if opt.Version == "" {
		opt.Version = "0.0.0-gatetest"
	}
	if opt.Kind == "" {
		opt.Kind = gate.KindManifestTree
	}
	if opt.Level == "" {
		opt.Level = L2
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 30 * time.Second
	}
	if opt.HoldWindow <= 0 {
		opt.HoldWindow = 300 * time.Millisecond
	}
	info := conformance.Info{Name: opt.Name, Version: opt.Version,
		Roles: []string{conformance.RoleDeployment, conformance.RoleGate}, Outage: map[string]string{}}
	switch opt.Kind {
	case gate.KindManifestTree:
	case gate.KindTerraformPlan:
		info.Flow = conformance.FlowTerraformPlan
	default:
		return nil, fmt.Errorf("Kind is %s or %s, not %q", gate.KindManifestTree, gate.KindTerraformPlan, opt.Kind)
	}
	for tier, a := range opt.Outage {
		info.Outage[strconv.Itoa(tier)] = string(a)
	}
	k := &kit{opt: opt, outbox: t.TempDir()}
	var ad *fakes.Adapter
	ad = fakes.NewAdapter(info, func(ctx context.Context, a conformance.ApplyRequest, p fakes.Progress) {
		k.apply(ctx, ad, a, p, flow)
	})
	srv := httptest.NewServer(ad.Handler())
	defer func() { ad.Close(); srv.Close() }()
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleGate,
		Kind: opt.Kind, Level: opt.Level, Timeout: opt.Timeout, HoldWindow: opt.HoldWindow,
		PollInterval: 20 * time.Millisecond})
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	rep.Print(&out)
	t.Log("\n" + out.String())
	return rep, nil
}

type kit struct {
	opt    Options
	outbox string

	once   sync.Once
	runner *gate.Runner
	core   *client.Client
	err    error
}

// clientOptions are the kit's client settings: the outage policy's, with a short breaker cooldown so the gate sees
// the core again soon after the suite brings it back.
func clientOptions(a conformance.ApplyRequest) client.Options {
	return client.Options{BaseURL: a.Core.URL, Token: client.StaticToken(a.Core.Bearer), Provider: a.Provider,
		BreakerCooldown: 200 * time.Millisecond}
}

// start builds the run's Runner and client the first time a change arrives (the suite names its core then).
func (k *kit) start(a conformance.ApplyRequest) error {
	k.once.Do(func() {
		if k.runner, k.err = gate.New(gate.Config{Core: clientOptions(a), OutboxDir: k.outbox, Outage: k.opt.Outage}); k.err != nil {
			return
		}
		k.core, k.err = client.New(clientOptions(a))
	})
	return k.err
}

// change is the suite's change as the kit hands it to the gate: the core's own description of the registration the
// suite expects, and its provenance.
func change(a conformance.ApplyRequest) (Change, string, error) {
	v, err := pycompat.Decode(strings.NewReader(string(a.Change)))
	if err != nil {
		return Change{}, "", err
	}
	req, err := gatecore.ParseRequest(v)
	if err != nil {
		return Change{}, "", err
	}
	d, err := gatecore.Describe(req)
	if err != nil {
		return Change{}, "", err
	}
	ch := Change{ID: a.ID, Description: *d, Artifact: a.Manifest,
		Provenance: gate.Provenance{Proposer: req.Proposer, ProposerKind: req.ProposerKind, Checks: map[string]string{}}}
	for k, v := range req.Checks {
		ch.Provenance.Checks[k] = v
	}
	if a.WaitMS > 0 {
		ch.Wait = time.Duration(a.WaitMS) * time.Millisecond
	}
	if a.Swap != nil {
		switch a.Swap.At {
		case conformance.SwapAtRelease:
			ch.changedAtRelease = a.Swap.Manifest
		case conformance.SwapAtApply:
			ch.changedAtApply = a.Swap.Manifest
		}
	}
	return ch, req.ID(), nil
}

func (k *kit) apply(ctx context.Context, ad *fakes.Adapter, a conformance.ApplyRequest, p fakes.Progress, flow Flow) {
	if err := k.start(a); err != nil {
		p.Failed("the kit could not build the gate's runner: " + err.Error())
		return
	}
	ch, changeID, err := change(a)
	if err != nil {
		p.Failed("the kit could not read the suite's change: " + err.Error())
		return
	}
	env := &Env{Change: ch, Runner: k.runner, ad: ad, ar: a, core: k.core, kind: k.opt.Kind}
	wctx, stop := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() { defer close(watched); watch(wctx, a, changeID, p) }()
	ferr := flow(ctx, env)
	stop()
	<-watched
	env.mu.Lock()
	sent, terr := env.sent, env.err
	env.mu.Unlock()
	switch {
	case sent:
		p.Applied(nil)
	case terr != nil:
		p.Failed("the environment refused: " + terr.Error())
	case ferr != nil:
		p.Refused(ferr.Error())
	default:
		p.Refused("the gate did not deploy")
	}
}

// watch tells the suite the change holds while the core says so: the SDK's Run does not say where it is, and the
// suite asserts nothing is applied while a change holds.
func watch(ctx context.Context, a conformance.ApplyRequest, changeID string, p fakes.Progress) {
	hc := &http.Client{Timeout: 2 * time.Second}
	said := false
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.Core.URL, "/")+"/v1/clearances/"+changeID, nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+a.Core.Bearer)
		if res, err := hc.Do(req); err == nil {
			var c struct {
				State string `json:"state"`
			}
			if res.StatusCode == http.StatusOK && json.NewDecoder(res.Body).Decode(&c) == nil && c.State == "holding" && !said {
				p.ChangeID(changeID)
				p.Holding()
				said = true
			}
			res.Body.Close()
		} else if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}
