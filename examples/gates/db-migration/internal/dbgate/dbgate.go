// Package dbgate is the Flyway database-migration gate written in Go on the gate SDK (sdk/gate): the same gate as
// gate.yaml, for the team that has outgrown a configuration file. It describes the same change (one item per statement
// of a pending migration, bound to the migration files), so for the same migrations its root is the CLI gate's, and
// com.example.db-migration (pack.json) tiers it the same way. What a Go gate adds is what a file cannot say: here, that
// a migration is never applied while Clearance cannot be reached (the outage table holds every tier), and that Apply
// proves the migrations are still the ones that were cleared, and gives `flyway migrate` only the copy it proved.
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
	"time"

	"github.com/jfillman/clearance/examples/gates/db-migration/internal/scan"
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
	// Exec runs Flyway; nil runs it. Tests replace it.
	Exec scan.Runner
	// ApplyContext bounds Apply: the migration and its report. The context given to Runner.Run bounds the wait for
	// people and must not stop a migration that has started, so Apply uses this one instead (nil: no bound).
	ApplyContext context.Context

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
	return &Gate{cfg: cfg, runner: r}, nil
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
	work, err := os.MkdirTemp("", "dbm-describe")
	if err != nil {
		return gate.Description{}, err
	}
	defer os.RemoveAll(work)
	d, err := g.describe(ctx, filepath.Join(work, checkedDir))
	if err != nil {
		return d, err
	}
	g.held = &d
	return d, nil
}

// checkedDir is the name of the snapshot's directory: the bound paths are the CLI gate's (gate.yaml's bind.files).
const checkedDir = "checked"

// describe snapshots the migrations into checked and describes that copy.
func (g *Gate) describe(ctx context.Context, checked string) (gate.Description, error) {
	out, err := scan.Describe(ctx, g.cfg.Exec, g.cfg.Flyway, filepath.Join(g.cfg.Dir, "migrations"), checked)
	if err != nil {
		return gate.Description{}, err
	}
	items := make([]gate.Item, 0, len(out.Statements))
	for _, s := range out.Statements {
		items = append(items, gate.Item{Type: s.Type, ID: s.ID, Op: s.Op, Attrs: map[string]any{"change": s.Change, "migration": s.Migration}})
	}
	files, err := filesDigest(checked)
	if err != nil {
		return gate.Description{}, err
	}
	facts := map[string]any{"bind": map[string]any{"files": files}}
	root, err := gate.Root(items, facts)
	if err != nil {
		return gate.Description{}, err
	}
	return gate.Description{
		Subject:     gate.Subject{Kind: Kind, Version: 1, RootFn: gate.RootMerkle1, Root: root, Facts: facts},
		Target:      g.cfg.Target,
		Items:       items,
		Source:      g.cfg.Source,
		DescribedBy: gate.DescribedBy{Provider: g.cfg.Provider, Version: g.cfg.Version},
	}, nil
}

// filesDigest is bind.files as the CLI gate computes it: the sha256 of the canonical JSON of {path: sha256 of the
// file} over checked/*.sql, the paths "checked/<name>".
func filesDigest(checked string) (string, error) {
	paths, err := filepath.Glob(filepath.Join(checked, "*.sql"))
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", errors.New("dbgate: checked/*.sql matches no file")
	}
	slices.Sort(paths)
	files := map[string]any{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		files[checkedDir+"/"+filepath.Base(p)] = hex.EncodeToString(sum[:])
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

// reportTimeout bounds the sending of the outcome; a report not sent waits in the outbox.
const reportTimeout = time.Minute

// Apply runs only for a change the core cleared with a token that verified. It takes a new snapshot of the migrations,
// refuses unless it describes exactly what was cleared, migrates from that snapshot and reports the outcome. ctx is
// the wait's: it does not bound the migration (Config.ApplyContext does).
func (g *Gate) Apply(ctx context.Context, gr gate.Grant) error {
	if gr.Degraded || gr.Claims == nil {
		return errors.New("dbgate: no clearance token: a migration is not applied without one")
	}
	if g.held == nil {
		return errors.New("dbgate: Apply before Describe")
	}
	held := *g.held
	actx := g.cfg.ApplyContext
	if actx == nil {
		actx = context.WithoutCancel(ctx)
	}
	work, err := os.MkdirTemp("", "dbm-apply")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	checked := filepath.Join(work, checkedDir)
	now, err := g.describe(actx, checked)
	if err != nil {
		return fmt.Errorf("dbgate: describing the migrations again: %w", err)
	}
	if now.Subject.Root != held.Subject.Root {
		return fmt.Errorf("dbgate: the migrations changed since the hold (root %s, cleared %s): not applied", now.Subject.Root, held.Subject.Root)
	}
	rep := gate.OutcomeReport{ChangeID: gr.ChangeID, Description: &held, Applied: true, Extra: map[string]any{"mode": "go"}}
	merr := scan.Migrate(actx, g.cfg.Exec, g.cfg.Flyway, checked)
	if merr != nil {
		rep.Applied, rep.Result = false, "failed"
		merr = fmt.Errorf("dbgate: flyway migrate: %w", merr)
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(actx), reportTimeout)
	defer cancel()
	return errors.Join(merr, g.runner.Outcome(rctx, rep))
}
