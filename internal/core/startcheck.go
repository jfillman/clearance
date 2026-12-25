package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

// The comparison with the witnesses at start (ledger.StartCheck), as the core acts on it. It runs in pg.Open, after the
// migrations and the chain's verification and before everything else a start writes or signs. Then the core is one of three:
//
//   - open: every witness confirmed the chain, or the comparison is not possible, or a witness is silent and the core may
//     start without it. Loops keeps asking the silent ones.
//   - in chain-suspect: a witness cosigned records the chain lacks, or another tree. The log is not opened: no key is minted,
//     nothing is signed and no witness is asked again. A finding that comes later puts an open core in chain-suspect too, and
//     stops the log's signer and its requests.
//   - held (CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START, a witness is silent): the core serves reads, and no part that writes
//     exists yet: its store refuses writes for good, the log is not opened and no loop runs. When the last witness has
//     answered, Opened wires a second core over the same database and the listeners change to it.

// heldStore is the database of a held core: reads work, and every write is refused for as long as this value is used. The core
// that takes over uses the store itself, so a request that began on the held core can never write past the wait.
type heldStore struct {
	*pg.Store
	check *ledger.StartCheck
}

var (
	_ store.Store        = heldStore{}
	_ store.WriteHolder  = heldStore{}
	_ store.SuspectGuard = heldStore{}
)

func (h heldStore) WritesHeld() []string { return h.check.Unconfirmed() }

func (h heldStore) refuse() error {
	if sp := h.ChainSuspect(); sp != nil {
		return fmt.Errorf("%w (record %d: %s)", store.ErrChainSuspect, sp.Seq, sp.Reason)
	}
	return store.ErrWritesHeld
}

// Atomic refuses the write.
func (h heldStore) Atomic(context.Context, func(tx store.Tx) error) error { return h.refuse() }

// UnlessSuspect refuses fn: it signs something.
func (h heldStore) UnlessSuspect(func() error) error { return h.refuse() }

// WriteCheckpoint refuses to sign and to write.
func (h heldStore) WriteCheckpoint(context.Context, evidence.Checkpoint, pg.CheckpointSigner) error {
	return h.refuse()
}

// WriteStartCheckpoint refuses to sign and to write.
func (h heldStore) WriteStartCheckpoint(context.Context, pg.CheckpointSigner) (bool, error) {
	return false, h.refuse()
}

// PutLedgerCheckpoint refuses the write.
func (h heldStore) PutLedgerCheckpoint(context.Context, store.LedgerCheckpoint) error {
	return h.refuse()
}

// MarkCheckpointed refuses the write.
func (h heldStore) MarkCheckpointed(context.Context, int64, int) (int, error) { return 0, h.refuse() }

// compareStore is what the comparison reads.
type compareStore interface {
	Head(ctx context.Context) (seq int64, hash string, err error)
	store.Ledger
}

// compare asks the witnesses about st's last witnessed checkpoint. enter puts the store in chain-suspect.
func compare(ctx context.Context, cfg Config, st compareStore, enter func(*evidence.BadRecord), log *slog.Logger) (*ledger.StartCheck, error) {
	seq, _, err := st.Head(ctx)
	if err != nil {
		return nil, fmt.Errorf("core: reading the chain's head: %w", err)
	}
	var held *store.LedgerCheckpoint
	switch cp, err := st.LedgerCheckpoint(ctx); {
	case err == nil:
		held = &cp
	case !errors.Is(err, store.ErrNotFound):
		return nil, fmt.Errorf("core: reading the witnessed checkpoint: %w", err)
	}
	check, err := ledger.NewStartCheck(cfg.Ledger.Log, seq+1, held, log, func(f ledger.StartFinding) {
		enter(&evidence.BadRecord{Seq: f.Seq, Reason: f.Reason})
		cfg.Progress.setSuspect()
		log.ErrorContext(ctx, "ledger: this chain does not continue from what a witness cosigned: the core is in chain-suspect, every write is refused and /readyz answers 503; "+
			"see docs/backup.md, Restoring", "seq", f.Seq, "reason", f.Reason)
	})
	if err != nil {
		return nil, fmt.Errorf("core: the evidence ledger: %w", err)
	}
	check.Ask(ctx)
	return check, ctx.Err()
}

// Held says that the core waits for its witnesses and refuses every write.
func (c *Core) Held() bool { return c.held }

// Opened waits until every witness has answered and returns the core that takes over: the same database, with everything
// that writes. It returns nil when ctx ends first, or when a witness made a finding: then this core stays, in chain-suspect.
// This core must not be closed after another has taken over; closing that one closes the database.
func (c *Core) Opened(ctx context.Context) (*Core, error) {
	c.check.Run(ctx)
	if ctx.Err() != nil || c.check.Finding() != nil {
		return nil, nil
	}
	hs, ok := c.Store.(heldStore)
	if !ok {
		return nil, errors.New("core: only a held core opens")
	}
	c.log.InfoContext(ctx, "ledger: every witness has answered; the core opens for writes")
	n := &Core{Config: c.Config, Store: hs.Store, Engine: c.Engine, Kinds: c.Kinds, clock: c.clock, log: c.log, closeFn: c.closeFn,
		progress: c.progress, check: c.check}
	hs.Begin(ctx)
	if err := n.finish(ctx); err != nil {
		return nil, err
	}
	if c.Server != nil {
		c.Server.StopStatements()
	}
	return n, nil
}

// logHeld says why the core serves reads only.
func (c *Core) logHeld(ctx context.Context) {
	c.log.WarnContext(ctx, "ledger: CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START is set and not every witness has answered: the core refuses writes and /readyz answers 503; "+
		"it keeps asking, and opens by itself", "witnesses", strings.Join(c.check.Unconfirmed(), ", "))
}
