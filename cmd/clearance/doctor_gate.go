package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/applypath"
	"github.com/jfillman/clearance/internal/applypath/awsiam"
	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/gate/generic"
	"github.com/jfillman/clearance/internal/githubapp"
)

// `clearance doctor gate` (SDK-10, docs/cli-gate.md "The apply path"; experimental): checks, from the operator's
// side, the apply path a gate.yaml declares, and prints verified, claimed or failed per item. It reads; it changes
// nothing. The core makes its own check at each hold (from the caller's verified token); this is the same check run
// before a gate is wired in, plus the role-trust read the core cannot make.
func init() {
	cli.Register(cli.Command{Name: "doctor gate", Summary: "check the apply path a gate.yaml declares (SDK-10, experimental): --config F " +
		"[--repo R] [--environment E] [--role ARN] [--read-role ARN]; exit 1 when an item failed", Run: doctorGate})
}

// doctorGateDeps are the doctor's readers; nil fields are built from the environment.
type doctorGateDeps struct {
	env   func(string) string
	rules func() (applypath.RuleLister, string, error)                              // the GitHub App and its id; nil lister: no App
	trust func(ctx context.Context, readRole string) (applypath.TrustReader, error) // nil reader: no AWS
}

func doctorGate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return doctorGateWith(ctx, args, doctorGateDeps{env: os.Getenv}, stdout, stderr)
}

func doctorGateWith(ctx context.Context, args []string, deps doctorGateDeps, stdout, stderr io.Writer) int {
	if deps.env == nil {
		deps.env = os.Getenv
	}
	fs := flag.NewFlagSet("doctor gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the gate's clearance.gate/v1 file (required)")
	repo := fs.String("repo", deps.env("GITHUB_REPOSITORY"), "the GitHub repository whose workflow runs the gate, owner/name (default $GITHUB_REPOSITORY)")
	environment := fs.String("environment", "", "the GitHub environment the gate's job runs in")
	role := fs.String("role", "", "role-trust: the apply role's ARN")
	readRole := fs.String("read-role", "", "role-trust: a read-only role to assume for iam:GetRole (default: the AWS credential chain itself)")
	timeout := fs.Duration("timeout", 30*time.Second, "how long the checks may take")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "doctor gate: --config gate.yaml is required, and takes no arguments")
		return 2
	}
	g, err := generic.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stdout, "gate %s is INVALID\n  error: %v\n", *cfgPath, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	declared := g.Config.ApplyPath
	fmt.Fprintf(stdout, "gate %s (%s): applyPath %s\n", *cfgPath, g.Config.Kind.Name, orNone(declared))
	var items []applypath.Result
	switch declared {
	case "":
		fmt.Fprintln(stdout, "  applyPath is not declared: Clearance records no apply path for this gate's holds")
		return 0
	case applypath.None:
		fmt.Fprintln(stdout, "  no apply path: nothing the gate names forces applies through it, and a target that requires a verified apply path refuses its holds at tier 2 and above")
		return 0
	case applypath.Admission:
		items = append(items, applypath.Result{Declared: declared, Status: applypath.Claimed, Detail: "admission is not checked by the doctor"})
	case applypath.GitHubEnvironment, applypath.RoleTrust:
		items = append(items, doctorEnvironment(ctx, deps, *repo, *environment))
		if declared == applypath.RoleTrust {
			items = append(items, doctorRoleTrust(ctx, deps, *role, *readRole, *repo, *environment, stderr))
		}
	}
	failed := false
	for _, it := range items {
		what := it.Declared
		if it.Declared == applypath.GitHubEnvironment || it.Environment != "" {
			what += " " + orNone(*repo) + "@" + orNone(*environment)
		}
		if it.Declared == applypath.RoleTrust && *role != "" {
			what += " " + *role
		}
		fmt.Fprintf(stdout, "  %s: %s (%s)\n", what, it.Status, it.Detail)
		failed = failed || it.Status == applypath.Failed
	}
	if failed {
		return 1
	}
	return 0
}

// doctorEnvironment is the environment's protection rule, read through the GitHub App.
func doctorEnvironment(ctx context.Context, deps doctorGateDeps, repo, environment string) applypath.Result {
	r := applypath.Result{Declared: applypath.GitHubEnvironment, Environment: environment}
	if repo == "" || environment == "" {
		r.Status, r.Detail = applypath.Claimed, "pass --repo and --environment to read the environment's protection rule"
		return r
	}
	rulesOf := deps.rules
	if rulesOf == nil {
		rulesOf = func() (applypath.RuleLister, string, error) { return appFromEnv(deps.env) }
	}
	lister, appID, err := rulesOf()
	if err != nil {
		r.Status, r.Detail = applypath.Claimed, "the GitHub App: "+err.Error()
		return r
	}
	return applypath.EnvironmentRule(ctx, lister, appID, strings.ToLower(repo), environment)
}

// appFromEnv is the GitHub App from the core's own settings: its id and private key (the webhook secret is not needed
// to read). No id or key: no App.
func appFromEnv(env func(string) string) (applypath.RuleLister, string, error) {
	id, key := env("CLEARANCE_GITHUB_APP_ID"), env("CLEARANCE_GITHUB_APP_KEY_FILE")
	if id == "" || key == "" {
		return nil, "", nil
	}
	api := env("CLEARANCE_GITHUB_API")
	if api == "" {
		api = githubapp.API
	}
	app, err := githubapp.New(githubapp.Config{AppID: id, KeyFile: key, Comments: "off", API: api}, nil, nil, nil, nil)
	if err != nil {
		return nil, "", err
	}
	return app, id, nil
}

// doctorRoleTrust is the apply role's trust policy, read with iam:GetRole (D-11 a).
func doctorRoleTrust(ctx context.Context, deps doctorGateDeps, role, readRole, repo, environment string, stderr io.Writer) applypath.Result {
	if role == "" {
		return applypath.RoleTrustCheck(ctx, nil, "", repo, environment)
	}
	trustOf := deps.trust
	if trustOf == nil {
		trustOf = func(ctx context.Context, readRole string) (applypath.TrustReader, error) {
			return awsiam.New(ctx, readRole)
		}
	}
	tr, err := trustOf(ctx, readRole)
	if err != nil {
		fmt.Fprintln(stderr, "doctor gate: AWS:", err)
		tr = nil
	}
	return applypath.RoleTrustCheck(ctx, tr, role, repo, environment)
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
