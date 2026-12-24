// Command db-migration-gate is the Go form of the Flyway migration gate (package dbgate): it describes the pending
// migrations, registers the change with Clearance, waits for the people its tier needs, and only then runs
// `flyway migrate`.
//
//	db-migration-gate -url $CLEARANCE_URL -token-file /path/token -provider db-migration-go -outbox /var/lib/gate/outbox \
//	    -dir db -scope db-main -env prod -app billing -repo owner/name -head <sha> -proposer user:dana -check ci=pass
//
// Flyway takes its connection from FLYWAY_URL, FLYWAY_USER and FLYWAY_PASSWORD; other Flyway configuration is refused. Without -token-file
// the gate signs in with the job's GitHub Actions OIDC token.
//
// Exit status: 0 applied, 1 not cleared, refused or failed, 2 a usage error, 3 no decision (the wait ended first).
// -dry-run prints the change description and stops: nothing is sent.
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

	"github.com/jfillman/clearance/examples/gates/db-migration/internal/dbgate"
	"github.com/jfillman/clearance/sdk/gate"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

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

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("db-migration-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", os.Getenv("CLEARANCE_URL"), "Clearance's gateway")
	tokenFile := fs.String("token-file", "", "a file with a bearer token Clearance accepts (default: the job's GitHub Actions OIDC token)")
	provider := fs.String("provider", "db-migration-go", "the registered provider the gate reports as")
	outbox := fs.String("outbox", "", "the outbox directory (required unless -dry-run)")
	dir := fs.String("dir", ".", "the directory that holds migrations/")
	flyway := fs.String("flyway", "flyway", "the Flyway command")
	scope := fs.String("scope", "", "the database (required)")
	env := fs.String("env", "", "the environment (required)")
	app := fs.String("app", "", "the app (required)")
	repo := fs.String("repo", os.Getenv("GITHUB_REPOSITORY"), "owner/name")
	head := fs.String("head", os.Getenv("GITHUB_SHA"), "the commit")
	proposer := fs.String("proposer", "", "who proposed the change (user:<name>, required unless -dry-run)")
	wait := fs.Duration("wait", 10*time.Minute, "how long to wait for a decision (it does not bound the migration)")
	dry := fs.Bool("dry-run", false, "print the change description and stop")
	cs := checks{}
	fs.Var(cs, "check", "a check result, name=state (repeatable)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *scope == "" || *env == "" || *app == "" || *repo == "" || *head == "" ||
		(!*dry && (*outbox == "" || *proposer == "" || *url == "")) {
		fmt.Fprintln(stderr, "db-migration-gate: -scope, -env, -app, -repo and -head are required, and without -dry-run -url, -outbox and -proposer")
		return 2
	}
	// ApplyContext is the interrupt-only context: -wait never reaches a migration that has started.
	cfg := dbgate.Config{Dir: *dir, Flyway: *flyway, Provider: *provider, ApplyContext: ctx,
		Target:     gate.Target{Scope: *scope, Environment: strings.ToLower(*env), App: *app},
		Source:     gate.Source{Repo: strings.ToLower(*repo), Commit: *head},
		Provenance: gate.Provenance{Proposer: *proposer, Checks: cs}}
	if *dry {
		g, err := dbgate.New(cfg, new(gate.Runner))
		if err != nil {
			fmt.Fprintln(stderr, "db-migration-gate:", err)
			return 2
		}
		d, err := g.Describe(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "db-migration-gate:", err)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(d); err != nil {
			fmt.Fprintln(stderr, "db-migration-gate:", err)
			return 1
		}
		return 0
	}
	r, err := gate.New(gate.Config{
		Core:      gate.ClientOptions{BaseURL: *url, Provider: *provider, Token: signIn(*tokenFile)},
		OutboxDir: *outbox, Outage: dbgate.Outage,
	})
	if err != nil {
		fmt.Fprintln(stderr, "db-migration-gate:", err)
		return 2
	}
	g, err := dbgate.New(cfg, r)
	if err != nil {
		fmt.Fprintln(stderr, "db-migration-gate:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, *wait) // bounds the wait only
	defer cancel()
	// Print the change's id and tier as soon as it is registered, so a person (or a script) can find it while it
	// holds. Registering is idempotent: Run registers the same description again and gets the same change.
	d, err := g.Describe(ctx)
	if err == nil {
		var ch *gate.Change
		if ch, err = r.Register(ctx, &d, cfg.Provenance); err == nil {
			fmt.Fprintf(stdout, "%s %s tier %d\n", ch.ID, ch.State, ch.Tier)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "db-migration-gate:", err)
		return 1
	}
	res, err := r.Run(ctx, g)
	switch {
	case errors.Is(err, gate.ErrNoDecision):
		fmt.Fprintln(stderr, "db-migration-gate: no decision:", err)
		return 3
	case err != nil:
		fmt.Fprintln(stderr, "db-migration-gate:", err)
		return 1
	case !res.Proceed:
		fmt.Fprintf(stdout, "%s %s: not applied\n", res.Change.ID, res.State)
		return 1
	}
	fmt.Fprintf(stdout, "%s cleared tier %d: applied\n", res.Grant.ChangeID, res.Grant.Tier)
	return 0
}

func signIn(tokenFile string) gate.TokenSource {
	if tokenFile != "" {
		return gate.ServiceAccountToken(tokenFile)
	}
	return gate.GitHubActionsToken("clearance")
}
