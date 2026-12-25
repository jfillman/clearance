// Package packs loads a deployment's kind packs (SDK-2, D-1) from configuration and keeps them current:
//
//	CLEARANCE_KIND_PACKS         comma-separated entries: a pack file (its Sigstore bundle beside it, <file>.sigstore.json),
//	                             or source:<name>, a source of CLEARANCE_BUNDLE_SOURCES (its bundle at the same location
//	                             with .sigstore.json appended). Unset: only the kinds built into the core
//	CLEARANCE_KIND_SIGNERS       a JSON list of {"publicKeyFile": "..."} or {"identity": "...", "issuer": "..."}: who may
//	                             sign a pack (exact values; no patterns). Required with CLEARANCE_KIND_PACKS
//	CLEARANCE_KIND_TRUSTED_ROOT  a Sigstore trusted-root.json for keyless signers (required with one)
//
// At start every pack must verify against a listed signer and parse (kinds.LoadPack), and no two kinds may share a
// name (kinds.NewSet): anything else fails the start, so a pack that is unsigned, signed by someone not listed, claims a
// reserved name or collides is never in force. A source that does not answer within CLEARANCE_BUNDLE_SOURCE_WAIT is
// the bundle rule: the core starts without that pack's kinds (a change of one is refused DG-UNBOUND, never cleared)
// and Watch keeps fetching it. After the start Watch re-reads every entry: a pack that verifies and parses replaces its
// last good copy; an entry that does not answer, or answers with a document that does not verify or parse, is logged
// and its last good copy stays in force; a pack that holds an older version of a kind than the one in force is a
// rollback, logged and refused; a set whose kinds would collide is logged and the set in force stays. A restart
// forgets what was in force: the start loads what the entries hold.
package packs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/internal/bundles"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/kinds"
)

// EnvVars are the variables FromEnv reads.
var EnvVars = []string{"CLEARANCE_KIND_PACKS", "CLEARANCE_KIND_SIGNERS", "CLEARANCE_KIND_TRUSTED_ROOT"}

// SourcePrefix marks an entry read through a bundle source.
const SourcePrefix = "source:"

// BundleSuffix is what a pack's Sigstore bundle adds to the pack's file name or URL path.
const BundleSuffix = ".sigstore.json"

// Interval is how often Watch re-reads the packs (tests shorten it).
var Interval = 60 * time.Second

// Config is the kind pack configuration.
type Config struct {
	Entries     []string
	Signers     []kinds.Signer
	TrustedRoot string
	// Sources are the policy configuration's sources (CLEARANCE_BUNDLE_SOURCES) and its wait.
	Sources bundles.Config
}

// FromEnv reads the configuration; sources are the policy bundles' (bundles.FromEnv).
func FromEnv(get func(string) string, sources bundles.Config) (Config, error) {
	cfg := Config{Sources: sources, TrustedRoot: strings.TrimSpace(get("CLEARANCE_KIND_TRUSTED_ROOT"))}
	for _, e := range strings.Split(get("CLEARANCE_KIND_PACKS"), ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		if slices.Contains(cfg.Entries, e) {
			return cfg, fmt.Errorf("CLEARANCE_KIND_PACKS: %s is listed twice", e)
		}
		if name, ok := strings.CutPrefix(e, SourcePrefix); ok {
			if _, known := sources.Sources[name]; !known || name == "" {
				return cfg, fmt.Errorf("CLEARANCE_KIND_PACKS: %s: no CLEARANCE_BUNDLE_SOURCES entry %q", e, name)
			}
		}
		cfg.Entries = append(cfg.Entries, e)
	}
	var err error
	if cfg.Signers, err = kinds.ParseSigners(get("CLEARANCE_KIND_SIGNERS")); err != nil {
		return cfg, fmt.Errorf("CLEARANCE_KIND_SIGNERS: %w", err)
	}
	if len(cfg.Entries) > 0 && len(cfg.Signers) == 0 {
		return cfg, errors.New("CLEARANCE_KIND_PACKS needs CLEARANCE_KIND_SIGNERS: an unsigned or unlisted pack never loads")
	}
	return cfg, nil
}

// Loader holds the kinds in force and reloads them.
type Loader struct {
	cfg   Config
	trust *kinds.Trust
	log   *slog.Logger
	read  func(string) ([]byte, error)

	mu   sync.Mutex             // Watch's state: the last good pack per entry
	last map[string]*kinds.Pack // entry -> last good pack
	set  atomic.Pointer[kinds.Set]
}

// Kind is the loaded kind of a name, from the set in force. A nil Loader has none.
func (l *Loader) Kind(name string) (*kinds.Loaded, bool) {
	if l == nil {
		return nil, false
	}
	return l.set.Load().Kind(name)
}

// Set is the set in force.
func (l *Loader) Set() *kinds.Set {
	if l == nil {
		return nil
	}
	return l.set.Load()
}

// Unloaded is the entries with no pack in force, in configuration order: a source: entry that has not answered.
func (l *Loader) Unloaded() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, e := range l.cfg.Entries {
		if l.last[e] == nil {
			out = append(out, e)
		}
	}
	return out
}

// Load reads and verifies every pack for the start: any pack that does not verify, parse or fit with the others is
// the whole load's error. A source that does not answer within the wait is left out (logged) for Watch.
func Load(ctx context.Context, cfg Config, log *slog.Logger) (*Loader, error) {
	if log == nil {
		log = slog.Default()
	}
	l := &Loader{cfg: cfg, log: log, read: os.ReadFile, last: map[string]*kinds.Pack{}}
	l.set.Store(&kinds.Set{})
	if len(cfg.Entries) == 0 {
		return l, nil
	}
	trust, err := kinds.NewTrust(cfg.Signers, cfg.TrustedRoot, l.read)
	if err != nil {
		return nil, fmt.Errorf("CLEARANCE_KIND_SIGNERS: %w", err)
	}
	l.trust = trust
	for _, e := range cfg.Entries {
		p, err := l.fetch(ctx, e, cfg.Sources.Wait)
		var unavailable *decide.SourceUnavailable
		if errors.As(err, &unavailable) {
			log.ErrorContext(ctx, "kind pack source unavailable: its kinds are not loaded (a change of one is refused) until it answers",
				"pack", e, "error", err.Error())
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("CLEARANCE_KIND_PACKS: %w", err)
		}
		l.last[e] = p
	}
	set, err := l.assemble()
	if err != nil {
		return nil, fmt.Errorf("CLEARANCE_KIND_PACKS: %w", err)
	}
	l.set.Store(set)
	for _, p := range set.Packs() {
		logLoaded(ctx, log, p)
	}
	return l, nil
}

func logLoaded(ctx context.Context, log *slog.Logger, p *kinds.Pack) {
	names := make([]string, 0, len(p.Kinds))
	for _, k := range p.Kinds {
		names = append(names, fmt.Sprintf("%s v%d", k.Name, k.Version))
	}
	log.InfoContext(ctx, "kind pack loaded", "pack", p.Source, "digest", p.Digest, "signer", p.Signer.String(),
		"kinds", strings.Join(names, ", "))
}

// fetch reads one entry and its bundle, then verifies and parses it.
func (l *Loader) fetch(ctx context.Context, entry string, wait time.Duration) (*kinds.Pack, error) {
	var raw, bundle []byte
	var where string
	if name, ok := strings.CutPrefix(entry, SourcePrefix); ok {
		var err error
		if raw, where, err = bundles.FetchSource(ctx, l.cfg.Sources, name, "", wait, l.log); err != nil {
			return nil, fmt.Errorf("%s: %w", entry, err)
		}
		if bundle, _, err = bundles.FetchSource(ctx, l.cfg.Sources, name, BundleSuffix, wait, l.log); err != nil {
			var unavailable *decide.SourceUnavailable
			if errors.As(err, &unavailable) {
				return nil, fmt.Errorf("%s: its bundle: %w", entry, err)
			}
			bundle = nil // no bundle answered: unsigned, refused by Verify below
		}
		where = entry + " (" + where + ")"
	} else {
		var err error
		if raw, err = l.read(entry); err != nil {
			return nil, err
		}
		if bundle, err = l.read(entry + BundleSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s: its bundle: %w", entry, err)
		}
		where = entry
	}
	return kinds.LoadPack(where, raw, bundle, l.trust)
}

// assemble is the set of every entry's last good pack, in configuration order.
func (l *Loader) assemble() (*kinds.Set, error) {
	var ps []*kinds.Pack
	for _, e := range l.cfg.Entries {
		if p := l.last[e]; p != nil {
			ps = append(ps, p)
		}
	}
	return kinds.NewSet(ps)
}

// Refresh re-reads every entry once (no retry) and puts the result in force: Watch's step. It reports whether the
// set in force changed.
func (l *Loader) Refresh(ctx context.Context) bool {
	if l == nil || len(l.cfg.Entries) == 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	next := map[string]*kinds.Pack{}
	for e, p := range l.last {
		next[e] = p
	}
	changed := false
	for _, e := range l.cfg.Entries {
		p, err := l.fetch(ctx, e, 0)
		if err != nil {
			msg := "kind pack could not be read; the last good copy stays in force"
			var unavailable *decide.SourceUnavailable
			if !errors.As(err, &unavailable) && !errors.Is(err, os.ErrNotExist) {
				msg = "kind pack refused after the start; the last good copy stays in force"
			}
			l.log.ErrorContext(ctx, msg, "pack", e, "error", err.Error())
			continue
		}
		if prev := next[e]; prev != nil && prev.Digest == p.Digest {
			continue
		}
		if rerr := rollback(l.set.Load(), p); rerr != nil {
			l.log.ErrorContext(ctx, "kind pack rollback refused; the version in force stays", "pack", e, "digest", p.Digest,
				"error", rerr.Error())
			continue
		}
		next[e] = p
		changed = true
	}
	if !changed {
		return false
	}
	prev := l.last
	l.last = next
	set, err := l.assemble()
	if err != nil {
		l.last = prev
		l.log.ErrorContext(ctx, "kind packs refused after the start: the set in force stays", "error", err.Error())
		return false
	}
	l.set.Store(set)
	for _, p := range set.Packs() {
		logLoaded(ctx, l.log, p)
	}
	l.log.InfoContext(ctx, "kind packs reloaded", "kinds", strings.Join(set.Names(), ", "))
	return true
}

// rollback refuses a pack that would put an older version of a kind in force than the set in force holds: a
// validly signed old pack (one with a rule since tightened) must not replace its successor. The same version again,
// under another digest, is a re-release and is taken.
func rollback(inForce *kinds.Set, p *kinds.Pack) error {
	for _, k := range p.Kinds {
		if cur, ok := inForce.Kind(k.Name); ok && k.Version < cur.Version {
			return fmt.Errorf("%s v%d is older than v%d in force (from %s)", k.Name, k.Version, cur.Version, cur.Pack.Source)
		}
	}
	return nil
}

// Watch refreshes the packs every Interval until ctx ends.
func (l *Loader) Watch(ctx context.Context) {
	if l == nil || len(l.cfg.Entries) == 0 {
		return
	}
	t := time.NewTicker(Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.Refresh(ctx)
		}
	}
}
