// Command example is a gate built only from the gate SDK (sdk/gate): it reads a change description from a file,
// registers it, waits for the core's decision, "applies" a cleared change by printing its grant, and reports a
// digest-mismatch exception when what was applied is not what was cleared. A real gate replaces Describe with its
// own mapping and Apply with its deploy step; everything else stays as here.
//
//	example -url https://clearance.example.com -token-file /var/run/secrets/tokens/clearance \
//	        -provider example-gate -outbox /var/lib/example-gate/outbox \
//	        -description change.json -proposer user:dana -check ci=pass [-applied-root <sha256>]
//
// Exit status: 0 applied, 1 not cleared or refused, 2 a usage error, 3 no decision (the wait ended first).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/jfillman/clearance/sdk/gate"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// checks is a repeatable -check name=state flag.
type checks map[string]string

func (c checks) String() string { return fmt.Sprint(map[string]string(c)) }

func (c checks) Set(v string) error {
	k, s, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return errors.New("a check is name=state")
	}
	c[k] = s
	return nil
}

// fileGate is the example's Gate: the description is a file, the provenance is flags.
type fileGate struct {
	path string
	prov gate.Provenance
	out  io.Writer
	// deploy is the deploy step: it lands the change and says the root it applied ("" when it cannot say). nil
	// prints the grant instead (the example deploys nothing). A real deploy step reads its artifact again first and
	// refuses one whose digest is not the cleared root.
	deploy func(ctx context.Context, d gate.Description, gr gate.Grant) (appliedRoot string, err error)

	desc        gate.Description // what Describe read: the description Run registered
	applied     *gate.Grant
	appliedRoot string // what the deploy step said it applied
}

func (g *fileGate) Describe(context.Context) (gate.Description, error) {
	var d gate.Description
	raw, err := os.ReadFile(g.path)
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, err
	}
	if d.Subject.RootFn == gate.RootMerkle1 && d.Subject.Root == "" {
		if d.Subject.Root, err = gate.Root(d.Items, d.Subject.Facts); err != nil { // a merkle/1 root is the gate's to compute
			return d, err
		}
	}
	g.desc = d
	return d, nil
}

func (g *fileGate) Provenance(context.Context) (gate.Provenance, error) { return g.prov, nil }

// Apply is where a real gate deploys. The example prints what it was let through with.
func (g *fileGate) Apply(ctx context.Context, gr gate.Grant) error {
	if g.deploy != nil {
		root, err := g.deploy(ctx, g.desc, gr)
		if err != nil {
			return err
		}
		g.appliedRoot = root
	}
	g.applied = &gr
	if gr.Degraded {
		_, err := fmt.Fprintf(g.out, "applied %s tier %d without the core (allow-and-record)\n", gr.ChangeID, gr.Tier)
		return err
	}
	_, err := fmt.Fprintf(g.out, "applied %s tier %d cleared by %s\n", gr.ChangeID, gr.Tier, gr.Claims.Clearance.ClearedBy)
	return err
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("example", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", os.Getenv("CLEARANCE_URL"), "the core's URL")
	tokenFile := fs.String("token-file", "", "the gate's token file (default: the projected service-account token)")
	provider := fs.String("provider", "example-gate", "the registered provider the gate reports as")
	outbox := fs.String("outbox", "", "the outbox directory (required)")
	desc := fs.String("description", "", "the change description, JSON (required)")
	proposer := fs.String("proposer", "", "who proposed the change (user:<name>)")
	appliedRoot := fs.String("applied-root", "", "the root actually applied, when the deploy step reports one")
	wait := fs.Duration("wait", 10*time.Minute, "how long to wait for a decision")
	cs := checks{}
	fs.Var(cs, "check", "a check result, name=state (repeatable)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *desc == "" || *outbox == "" || *proposer == "" {
		fmt.Fprintln(stderr, "example: -description, -outbox and -proposer are required")
		return 2
	}
	r, err := gate.New(gate.Config{
		Core:      gate.ClientOptions{BaseURL: *url, Token: gate.ServiceAccountToken(*tokenFile), Provider: *provider},
		OutboxDir: *outbox,
	})
	if err != nil {
		fmt.Fprintln(stderr, "example:", err)
		return 2
	}
	g := &fileGate{path: *desc, prov: gate.Provenance{Proposer: *proposer, Checks: cs}, out: stdout}
	if *appliedRoot != "" {
		g.deploy = func(context.Context, gate.Description, gate.Grant) (string, error) { return *appliedRoot, nil }
	}
	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	return putThrough(ctx, r, g, stdout, stderr)
}

// putThrough runs g through r and reports a digest-mismatch when the deploy step applied a root other than the
// cleared one. The exit status is run's.
func putThrough(ctx context.Context, r *gate.Runner, g *fileGate, stdout, stderr io.Writer) int {
	res, err := r.Run(ctx, g)
	switch {
	case errors.Is(err, gate.ErrNoDecision):
		fmt.Fprintln(stderr, "example: no decision:", err)
		return 3
	case err != nil:
		fmt.Fprintln(stderr, "example:", err)
		return 1
	case !res.Proceed:
		fmt.Fprintf(stdout, "%s %s: not applied\n", res.Change.ID, res.State)
		return 1
	}
	// The deploy step said what it applied: when it is not what was cleared, the gate reports it, about the very
	// description Run registered.
	if g.appliedRoot != "" && g.applied.Claims != nil {
		cleared := g.applied.Claims.Subjects.PlanDigest
		if cleared == "" {
			cleared = g.applied.Claims.Subjects.TreeRoot
		}
		if bare(g.appliedRoot) != bare(cleared) {
			d := g.desc
			rep := gate.Report{Principal: g.prov.Proposer, Target: d.Subject.Kind + ":" + d.Subject.Root,
				Result: "applied a different root", App: d.Target.App, ChangeID: g.applied.ChangeID,
				Destination: gate.Destination{Cluster: d.Target.Scope, Environment: d.Target.Environment}}
			if err := r.DigestMismatch(ctx, rep, bare(cleared), bare(g.appliedRoot)); err != nil {
				fmt.Fprintln(stderr, "example: reporting:", err)
				return 1
			}
			fmt.Fprintf(stdout, "reported digest-mismatch for %s\n", g.applied.ChangeID)
			return 1
		}
	}
	return 0
}

// bare is a sha256 without its optional "sha256:" prefix: the two forms name one digest.
func bare(d string) string { return strings.TrimPrefix(d, "sha256:") }
