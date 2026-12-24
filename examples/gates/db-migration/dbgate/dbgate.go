// Package dbgate is the Flyway database-migration gate written in Go on the gate SDK (sdk/gate): the same gate as
// gate.yaml, for the team that has outgrown a configuration file. It describes the same change (one item per statement
// of a pending migration, bound to the migration files), so for the same migrations its root is the CLI gate's, and
// com.example.db-migration (pack.json) tiers it the same way. What a Go gate adds is what a file cannot say: here, that
// a migration is never applied while Clearance cannot be reached (the outage table holds every tier), and that Apply
// proves the migrations are still the ones that were cleared before it runs `flyway migrate`.
//
// What it is built on is only the SDK: gate.Runner registers the change and waits for people, verifies the clearance
// token against the core's keys, calls Apply only for a cleared change, and sends the outcome through its outbox.
package dbgate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/jfillman/clearance/examples/gates/db-migration/scan"
	"github.com/jfillman/clearance/sdk/gate"
)

// Kind is the subject kind the signed pack defines.
const Kind = "com.example.db-migration"

// Config is what the gate is given.
type Config struct {
	// Dir holds the migrations directory (Dir/migrations/*.sql): the files that are bound.
	Dir string
	// Flyway is the Flyway command (default "flyway"). Flyway reads its connection from FLYWAY_* in the environment.
	Flyway string
	// Describe and Migrate run Flyway; nil runs it. Tests replace them.
	Describe scan.Runner
	Migrate  func(ctx context.Context) error

	// Provider is the registered provider name (CLEARANCE_PROVIDERS) and its version.
	Provider, Version string
	// Target is the database: Scope (the database), Environment, App.
	Target gate.Target
	// Source is the repository and the commit the migrations are at.
	Source gate.Source
	// Provenance is who proposed the change and what the checks said.
	Provenance gate.Provenance
}

// Gate is the migration gate. Build it with New, give it to Runner.Run.
type Gate struct {
	cfg    Config
	runner *gate.Runner
	held   *gate.Description // what Describe described for Run: the change that was registered
}

// New returns the gate; r reports its outcome.
func New(cfg Config, r *gate.Runner) (*Gate, error) {
	if cfg.Dir == "" || cfg.Provider == "" || r == nil {
		return nil, errors.New("dbgate: Dir, Provider and a Runner are required")
	}
	if cfg.Flyway == "" {
		cfg.Flyway = "flyway"
	}
	if cfg.Version == "" {
		cfg.Version = "1.0.0"
	}
	g := &Gate{cfg: cfg, runner: r}
	if g.cfg.Migrate == nil {
		g.cfg.Migrate = func(ctx context.Context) error {
			_, err := scan.Exec(ctx, g.cfg.Flyway, []string{"migrate"})
			return err
		}
	}
	return g, nil
}

// Outage is the outage table a migration gate wants: hold every tier while Clearance cannot be reached. The SDK's
// baseline would let a tier 0 or 1 change land and record it afterwards; a migration is not a thing to take back.
var Outage = map[int]gate.OutageAction{0: gate.OutageHold, 1: gate.OutageHold, 2: gate.OutageHold, 3: gate.OutageHold}

// Describe is the change: every statement of every pending migration as an item, bound to the migration files. It
// describes once: the first description is the change that is registered and cleared, and every later call answers
// with it. Apply is what looks again.
func (g *Gate) Describe(ctx context.Context) (gate.Description, error) {
	if g.held != nil {
		return *g.held, nil
	}
	d, err := g.describe(ctx)
	if err != nil {
		return d, err
	}
	g.held = &d
	return d, nil
}

// describe reads the migrations now.
func (g *Gate) describe(ctx context.Context) (gate.Description, error) {
	out, err := scan.Describe(ctx, g.cfg.Describe, g.cfg.Flyway, filepath.Join(g.cfg.Dir, "migrations"))
	if err != nil {
		return gate.Description{}, err
	}
	items := make([]gate.Item, 0, len(out.Statements))
	for _, s := range out.Statements {
		items = append(items, gate.Item{Type: s.Type, ID: s.ID, Op: s.Op, Attrs: map[string]any{"change": s.Change, "migration": s.Migration}})
	}
	files, err := g.filesDigest()
	if err != nil {
		return gate.Description{}, err
	}
	facts := map[string]any{"bind": map[string]any{"files": files}}
	root, err := gate.Root(items, facts)
	if err != nil {
		return gate.Description{}, err
	}
	d := gate.Description{
		Subject:     gate.Subject{Kind: Kind, Version: 1, RootFn: gate.RootMerkle1, Root: root, Facts: facts},
		Target:      g.cfg.Target,
		Items:       items,
		Source:      g.cfg.Source,
		DescribedBy: gate.DescribedBy{Provider: g.cfg.Provider, Version: g.cfg.Version},
	}
	return d, nil
}

// filesDigest is bind.files as the CLI gate computes it: the sha256 of the canonical JSON of {path: sha256 of the
// file} over migrations/*.sql, the paths slash-separated and relative to Dir.
func (g *Gate) filesDigest() (string, error) {
	paths, err := filepath.Glob(filepath.Join(g.cfg.Dir, "migrations", "*.sql"))
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", errors.New("dbgate: migrations/*.sql matches no file")
	}
	slices.Sort(paths)
	files := map[string]any{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		rel, err := filepath.Rel(g.cfg.Dir, p)
		if err != nil {
			return "", err
		}
		files[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
	}
	c, err := gate.Canonical(files)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// Provenance is who proposed the change and the checks' verdicts.
func (g *Gate) Provenance(context.Context) (gate.Provenance, error) { return g.cfg.Provenance, nil }

// Apply runs only for a change the core cleared with a token that verified. It describes the migrations again and
// refuses unless they are exactly what was cleared; then it migrates and reports the outcome.
func (g *Gate) Apply(ctx context.Context, gr gate.Grant) error {
	if gr.Degraded || gr.Claims == nil {
		return errors.New("dbgate: no clearance token: a migration is not applied without one")
	}
	if g.held == nil {
		return errors.New("dbgate: Apply before Describe")
	}
	held := *g.held
	now, err := g.describe(ctx)
	if err != nil {
		return fmt.Errorf("dbgate: describing the migrations again: %w", err)
	}
	if now.Subject.Root != held.Subject.Root {
		return fmt.Errorf("dbgate: the migrations changed since the hold (root %s, cleared %s): not applied", now.Subject.Root, held.Subject.Root)
	}
	if err := g.cfg.Migrate(ctx); err != nil {
		if rerr := g.runner.Outcome(ctx, gate.OutcomeReport{ChangeID: gr.ChangeID, Description: &held, Applied: false, Result: "failed",
			Extra: map[string]any{"mode": "go"}}); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return fmt.Errorf("dbgate: flyway migrate: %w", err)
	}
	return g.runner.Outcome(ctx, gate.OutcomeReport{ChangeID: gr.ChangeID, Description: &held, Applied: true, Extra: map[string]any{"mode": "go"}})
}
