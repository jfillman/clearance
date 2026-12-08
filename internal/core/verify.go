package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store/pg"
)

// Background verification (FS-5). The core starts from a signed checkpoint and verifies only the records after it, so the
// whole chain is re-verified here, after the core serves: once soon after the start and then every VerifyInterval.

const (
	// DefaultVerifyInterval is CLEARANCE_VERIFY_INTERVAL's default.
	DefaultVerifyInterval = 24 * time.Hour
	// MinVerifyInterval is the shortest CLEARANCE_VERIFY_INTERVAL: a pass reads the whole chain.
	MinVerifyInterval = time.Hour
	// verifyRetry is how soon a pass that could not read the chain (a database error, not a finding) is tried again.
	verifyRetry = 10 * time.Minute
)

// verifyFirstDelay is how long after the loop starts the first pass runs after a start from genesis: after the core serves,
// not on top of its start.
var verifyFirstDelay = time.Minute

// ParseVerifyInterval parses CLEARANCE_VERIFY_INTERVAL: a Go duration from MinVerifyInterval up; "" is the default.
func ParseVerifyInterval(v string) (time.Duration, error) {
	if v == "" {
		return DefaultVerifyInterval, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < MinVerifyInterval {
		return 0, fmt.Errorf("CLEARANCE_VERIFY_INTERVAL: %q is not a Go duration of at least %s (default %s)", v, MinVerifyInterval, DefaultVerifyInterval)
	}
	return d, nil
}

// chainVerifier is the store that can verify its own chain in the background and refuse writes when that fails (the
// Postgres store; the in-memory store has no stored rows to alter and does not implement it).
type chainVerifier interface {
	VerifyChain(ctx context.Context) (evidence.Checkpoint, error)
	WriteCheckpoint(ctx context.Context, cp evidence.Checkpoint, sg pg.CheckpointSigner) error
	EnterChainSuspect(bad *evidence.BadRecord)
}

// checkpointSigner is the key a checkpoint is signed with: the ledger log key when the ledger is on, else the signing key.
// nil: the core holds neither, and no checkpoint can be written.
func (c *Core) checkpointSigner() pg.CheckpointSigner {
	switch {
	case c.Ledger != nil:
		return ledgerCheckpointSigner{c.Ledger.CheckpointSigner()}
	case c.Config.Signer != nil:
		return fileCheckpointSigner{c.Config.Signer}
	}
	return nil
}

// verifyOnce runs one background pass: it verifies the chain up to the count it holds now, on the read pool and without the
// writer lock. A clean pass writes a checkpoint (with a key) and advances the gauges. A bad record puts the store in
// chain-suspect, logs at error level and sets the gauge; a failed read is logged and returns false so the caller retries
// soon. It reports whether the pass reached a verdict.
func (c *Core) verifyOnce(ctx context.Context) bool {
	v, ok := c.Store.(chainVerifier)
	if !ok {
		return true
	}
	start := time.Now()
	cp, err := v.VerifyChain(ctx)
	if err == nil && c.Ledger != nil {
		// FS-6: the ledger's full entry audit and its witnessed-root comparison, which a start from a checkpoint leaves out.
		err = c.verifyLedger(ctx)
	}
	var bad *evidence.BadRecord
	switch {
	case errors.As(err, &bad):
		v.EnterChainSuspect(bad)
		c.progress.setSuspect()
		c.log.ErrorContext(ctx, "store: the evidence chain failed a full verification: the core is in chain-suspect, every write is refused and /readyz answers 503; a restart does not clear it: only clearance chain clear-suspect does, after an investigation",
			"seq", bad.Seq, "reason", bad.Reason)
		return true
	case err != nil:
		if ctx.Err() == nil {
			c.log.WarnContext(ctx, "store: a background chain verification could not read the chain; it will try again", "error", err, "retry_in", verifyRetry.String())
		}
		return false
	}
	c.progress.setVerified(cp.Count, c.clock())
	c.log.InfoContext(ctx, "store: background chain verification passed", "records", cp.Count, "took", time.Since(start).Round(time.Millisecond).String())
	if cp.Count == 0 {
		return true
	}
	sg := c.checkpointSigner()
	if sg == nil {
		return true // no key: the pass still ran and still guards the chain; there is nothing to sign
	}
	switch err := v.WriteCheckpoint(ctx, cp, sg); {
	case errors.Is(err, pg.ErrCheckpointExists):
		// The chain did not grow since the checkpoint at this count; that row is kept.
		c.log.InfoContext(ctx, "store: a verified checkpoint already exists at this count and was kept", "count", cp.Count)
	case err != nil:
		c.log.WarnContext(ctx, "store: the verified checkpoint was not written", "error", err)
	}
	return true
}

// verifyLedger is the ledger's part of a background pass. An altered volume entry, a chain that no longer hashes to the root a
// witness signed and a chain shorter than the last witnessed checkpoint are findings, returned as a *evidence.BadRecord; any
// other error is a failed read.
func (c *Core) verifyLedger(ctx context.Context) error {
	err := c.Ledger.VerifyAgainstChain(ctx)
	var ar *ledger.AlteredRow
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ar):
		return &evidence.BadRecord{Seq: ar.Seq, Reason: fmt.Sprintf("the evidence ledger's entry differs from the chain's hash (chain %s, ledger %s)", ar.Chain, ar.Ledger)}
	case errors.Is(err, ledger.ErrRootMismatch), errors.Is(err, ledger.ErrChainBehind):
		// The seq is the last record of the tree the finding compared (its own count, carried with it), not of a checkpoint
		// read now, which may have advanced since.
		seq := int64(0)
		if f := (*ledger.Finding)(nil); errors.As(err, &f) && f.Size > 0 {
			seq = f.Size - 1
		}
		return &evidence.BadRecord{Seq: seq, Reason: err.Error()}
	}
	return err
}

// firstDelay is how long the loop waits before its first pass: none when the open started from a checkpoint, because that
// open checked only the checkpoint's head and the records after it, so an edit of an older record (the case this pass exists
// for) is not yet seen, and the core would accept writes until the pass; after a start from genesis the chain was just verified.
func (c *Core) firstDelay() time.Duration {
	if s, ok := c.Store.(interface{ StartedFrom() pg.StartInfo }); ok && s.StartedFrom().FromCheckpoint {
		return 0
	}
	return verifyFirstDelay
}

// runVerifier is the verifier loop: a first pass soon after the start, then one every VerifyInterval, until ctx ends or the
// store is chain-suspect (it does not clear, so another pass would only repeat the finding). A core that started in
// chain-suspect (an uncleared marker, CF-7) runs no pass.
func (c *Core) runVerifier(ctx context.Context) {
	if _, ok := c.Store.(chainVerifier); !ok {
		return
	}
	every := c.Config.VerifyInterval
	if every <= 0 {
		every = DefaultVerifyInterval
	}
	if c.progress.suspect.Load() {
		return // CF-7: the core started in chain-suspect from an uncleared marker; a pass would only repeat the finding
	}
	wait := c.firstDelay()
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if c.progress.suspect.Load() {
			return
		}
		wait = every
		if !c.verifyOnce(ctx) {
			wait = min(verifyRetry, every)
		}
	}
}
