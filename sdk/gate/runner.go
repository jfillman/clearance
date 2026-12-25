package gate

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

// OutageAction is what a gate does with a change while it cannot reach the core (docs/gate.md, The outage policy).
type OutageAction string

const (
	// OutageAllowAndRecord lets the change land and records what was done (deploy.degraded) once the core answers.
	OutageAllowAndRecord OutageAction = "allow-and-record"
	// OutageHold lands nothing until the core is back.
	OutageHold OutageAction = "hold"
)

// baselineOutage is the platform baseline by tier: allow-and-record for tiers 0 and 1, hold for 2 and 3. A tier the
// gate cannot know is held.
var baselineOutage = map[int]OutageAction{0: OutageAllowAndRecord, 1: OutageAllowAndRecord, 2: OutageHold, 3: OutageHold}

// DefaultIssuer is the clearance tokens' iss when the core sets no CLEARANCE_TOKEN_ISSUER.
const DefaultIssuer = "clearance"

// ErrNoDecision is a wait the caller's context ended before the core decided: nothing was decided, and nothing may
// land. It wraps the context's error.
var ErrNoDecision = errors.New("gate: no decision")

// Config configures a Runner.
type Config struct {
	// Core is the client's options: BaseURL, Token (a sign-in from this package), Provider (required: the registered
	// provider the gate's reports are written as), and the outage policy's timeouts, retries and breaker.
	Core ClientOptions
	// OutboxDir is the durable outbox's directory, required: it must exist and be writable. It cannot be disabled. It
	// must outlive the job (a volume, or a CI cache the next run restores): a report not sent yet waits only there.
	OutboxDir string
	// Issuer is the tokens' iss the gate accepts; default DefaultIssuer.
	Issuer string
	// Outage is the gate's action per tier while the core is unreachable. It may only tighten the baseline
	// (allow-and-record for tiers 0 and 1, hold for 2 and 3): allow-and-record for tier 2 or 3 is refused. A change's
	// own outage action from the core tightens it again. With a pinned key or RequireToken every tier holds, unless
	// the gate already holds a valid signed token for that exact change, and allow-and-record for any tier is refused:
	// without the token the tier is only the core's word.
	Outage map[int]OutageAction
	// Now is the clock (tests); default time.Now.
	Now func() time.Time

	// TrustedKeys and TrustedThumbprints pin the core's token signing key (Beta, SDK-19, docs/gate/trust-model.md).
	// With either set, VerifyToken and VerifyFeed accept a signature only from a pinned key: a key in TrustedKeys is
	// used directly (LoadTrustedKeys reads them from a PEM or JWKS file), and a key fetched from GET /v1/keys only when
	// its RFC 7638 thumbprint, recomputed from the key, is in TrustedThumbprints. A token or feed signed by any other
	// key, even one the core serves, fails with ErrUnpinnedKey. A pin also requires a token, as RequireToken does: a
	// substituted core must not pass by sending none. With neither set the gate trusts the keys the core it calls
	// serves. To rotate, pin the old and the new thumbprint, then drop the old. With either set, every tier holds while
	// the core is unreachable, unless the gate already holds a valid signed token for that exact change (Outage).
	TrustedKeys        []*ecdsa.PublicKey
	TrustedThumbprints []string
	// RequireToken says a cleared change may land only with a token that verifies (against the pin, when one is set;
	// a pin implies RequireToken, and false does not undo that): no token, an unverifiable one or one from an unpinned
	// key refuses, and every tier holds while the core is unreachable, unless the gate already holds a valid signed
	// token for that exact change (Outage). Run and VerifyToken already refuse a cleared change without a verified
	// token; a gate that can otherwise proceed on the change's state alone (a CLI gate on a core that has no signing
	// key) reads this through Runner.RequireToken. Beta, SDK-19.
	RequireToken bool
}

// Runner puts changes through the core for one gate. It is safe for concurrent use.
type Runner struct {
	core     *client.Client
	provider string
	issuer   string
	outage   map[int]OutageAction
	now      func() time.Time
	box      *outbox
	keys     *keyCache
	pin      *token.Pin // nil: the core's own keys are trusted
	require  bool
	cooldown time.Duration // the client's breaker cooldown (finalFlush)
}

// New checks cfg, opens the outbox and builds the client. It makes no call to the core: call Flush (Run does) to
// send what a previous run left in the outbox.
func New(cfg Config) (*Runner, error) {
	if cfg.Core.Provider == "" {
		return nil, errors.New("gate: Core.Provider is required (the registered provider the gate reports as)")
	}
	pin, err := token.NewPin(cfg.TrustedKeys, cfg.TrustedThumbprints)
	if err != nil {
		return nil, fmt.Errorf("gate: TrustedKeys and TrustedThumbprints: %w", err)
	}
	// A gate that accepts only a verified token cannot let a change through on a tier no token has signed: whoever
	// answers for the core could name a low tier and then stop answering.
	require := cfg.RequireToken || pin != nil
	out := map[int]OutageAction{}
	for t, a := range baselineOutage {
		if require {
			a = OutageHold
		}
		out[t] = a
	}
	for t, a := range cfg.Outage {
		base, known := baselineOutage[t]
		switch {
		case !known:
			return nil, fmt.Errorf("gate: Outage names tier %d (tiers are 0 to 3)", t)
		case a != OutageHold && a != OutageAllowAndRecord:
			return nil, fmt.Errorf("gate: Outage[%d] is %q (hold or allow-and-record)", t, a)
		case base == OutageHold && a != OutageHold:
			return nil, fmt.Errorf("gate: Outage[%d] may only tighten the baseline (hold)", t)
		case require && a != OutageHold:
			return nil, fmt.Errorf("gate: Outage[%d] is %q, but a pinned key or RequireToken holds every tier while the core is unreachable, unless the gate already holds a valid signed token for that exact change: set it to hold or leave it out", t, a)
		}
		out[t] = a
	}
	box, err := openOutbox(cfg.OutboxDir)
	if err != nil {
		return nil, err
	}
	c, err := client.New(cfg.Core)
	if err != nil {
		return nil, err
	}
	r := &Runner{core: c, provider: cfg.Core.Provider, issuer: cfg.Issuer, outage: out, now: cfg.Now, box: box,
		pin: pin, require: require, cooldown: cfg.Core.BreakerCooldown}
	if r.cooldown <= 0 {
		r.cooldown = client.DefaultBreakerCooldown
	}
	if r.issuer == "" {
		r.issuer = DefaultIssuer
	}
	if r.now == nil {
		r.now = time.Now
	}
	r.keys = &keyCache{fetch: r.fetchKeys, now: r.now}
	return r, nil
}

// outageAction is the action for a change of tier while the core is unreachable: hold for an unknown tier (-1), else
// the stricter of the gate's configured action for the tier and the change's own (changeAction, "" when not known).
func (r *Runner) outageAction(tier int, changeAction string) OutageAction {
	a, known := r.outage[tier]
	if !known || changeAction == string(OutageHold) {
		return OutageHold
	}
	if changeAction != "" && changeAction != string(OutageAllowAndRecord) {
		return OutageHold // an action this gate does not know holds
	}
	return a
}

// Register describes nothing itself: it registers d with p through POST /v1/clearances and returns the change. It
// retries through a core outage until ctx ends (registering is idempotent).
func (r *Runner) Register(ctx context.Context, d *Description, p Provenance) (*Change, error) {
	ch, _, err := r.register(ctx, d, p)
	return ch, err
}

func (r *Runner) register(ctx context.Context, d *Description, p Provenance) (*Change, time.Time, error) {
	req, err := changeRequest(d, p)
	if err != nil {
		return nil, time.Time{}, err
	}
	var since time.Time
	for n := 0; ; n++ {
		ch, err := r.core.RegisterChange(ctx, req)
		switch {
		case err == nil:
			if !since.IsZero() {
				_ = r.Flush(ctx) // the core is back: send what waited
			}
			return ch, time.Time{}, nil
		case busy(err):
			since = time.Time{} // the core answered (busy, it wrote nothing): it is reachable
		case ctx.Err() != nil:
			return nil, since, fmt.Errorf("%w: %w", ErrNoDecision, ctx.Err())
		case !errors.Is(err, client.ErrCoreUnavailable):
			return nil, time.Time{}, err
		case since.IsZero():
			since = r.now()
		}
		if !pause(ctx, n) {
			return nil, since, fmt.Errorf("%w: %w", ErrNoDecision, ctx.Err())
		}
	}
}

// Wait waits for changeID to leave the holding state and returns its answer, with its token when it is cleared. Any
// transport failure or core outage is waited out and the long-poll resumed; a long-poll that ends with no change is
// asked again. Only the core decides: when ctx ends first the error is ErrNoDecision.
func (r *Runner) Wait(ctx context.Context, changeID string) (*ClearanceAnswer, error) {
	a, _, err := r.wait(ctx, changeID, "holding", nil)
	if err != nil {
		return nil, err
	}
	return &a.ClearanceAnswer, nil
}

// wait long-polls until the state is not known ("": reads the decided change once). stop, when set, is asked at each
// attempt that failed because the core was unreachable, with the time it became unreachable and the last answer the
// core gave (nil when none); true ends the wait with since set and no answer. since is also set when ctx ends during
// an outage. An answer from the core (a 429 or one that does not decode included) ends the outage.
func (r *Runner) wait(ctx context.Context, id, known string, stop func(since time.Time, last *client.WaitAnswer) bool) (*client.WaitAnswer, time.Time, error) {
	var since time.Time
	var last *client.WaitAnswer
	var tokenErr error
	for n := 0; ; {
		var a *client.WaitAnswer
		var err error
		if known == "" { // the change is decided: read its answer and token
			var c *client.ClearanceAnswer
			if c, err = r.core.Clearance(ctx, id); err == nil {
				a = &client.WaitAnswer{ClearanceAnswer: *c, Changed: true}
			}
		} else {
			a, err = r.core.Wait(ctx, id, known, client.MaxWait)
		}
		// A response that came back is classified before ctx is looked at: a 429 or an answer that did not decode
		// means the core was reached, even when ctx ended just after it, so no outage is reported for it.
		if errors.Is(err, client.ErrRateLimited) || errors.Is(err, client.ErrBadResponse) || busy(err) {
			since = time.Time{} // the core answered: it is reachable, and the change is still what it said
		}
		switch {
		case err == nil:
			n = 0
			last, tokenErr = a, nil
			if !since.IsZero() {
				since = time.Time{}
				_ = r.Flush(ctx)
			}
			if a.State != known || known == "" {
				return a, time.Time{}, nil
			}
			continue // the long-poll ended with nothing new: a timeout is not a decision
		case ctx.Err() != nil:
			return nil, since, noDecision(ctx, tokenErr)
		case busy(err): // a 503 with Retry-After: the core answered that it is busy, which is not an outage
		case errors.Is(err, client.ErrCoreUnavailable):
			if since.IsZero() {
				since = r.now()
			}
			if stop != nil && stop(since, last) {
				return nil, since, nil
			}
		case errors.Is(err, client.ErrRateLimited) || errors.Is(err, client.ErrBadResponse):
		case errors.Is(err, client.ErrToken):
			tokenErr = err // the gate's own credential failed: nothing was sent, and nothing is known about the core
		default:
			return nil, time.Time{}, err // a 4xx: the change is unknown or not this caller's
		}
		if !pause(ctx, n) {
			return nil, since, noDecision(ctx, tokenErr)
		}
		n++
	}
}

// noDecision is ErrNoDecision for a wait ctx ended, naming the gate's own credential failure when that was the last
// thing that stopped it (a broken token file is then visible, not just a timeout).
func noDecision(ctx context.Context, tokenErr error) error {
	if tokenErr != nil {
		return fmt.Errorf("%w: %w (last attempt: %w)", ErrNoDecision, ctx.Err(), tokenErr)
	}
	return fmt.Errorf("%w: %w", ErrNoDecision, ctx.Err())
}

// busy is the core's 503 with a Retry-After: it is reachable and shed the request before acting on it. The client
// has already waited it out within its retries; it is an answer, not an outage, so the outage rule does not start.
func busy(err error) bool {
	var u *client.UnavailableError
	return errors.As(err, &u) && u.RetryAfter > 0
}

// pause waits before retry n: 100 ms doubling to 5 s, with jitter. False when ctx ended.
func pause(ctx context.Context, n int) bool {
	d := 100 * time.Millisecond << min(n, 6)
	d = min(d, 5*time.Second)
	d = d/2 + rand.N(d/2+1)
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run puts one change through: it sends what the outbox holds, describes the change, registers it, waits for the
// core's decision, verifies the token of a cleared change and, when g is an Applier, applies it. While the core cannot
// be reached it follows the outage rule: an unknown tier is held, and so is every tier of a gate that pins the core's
// key or requires a token, unless it already holds a valid signed token for that exact change; any other known tier
// gets its OutageAction. A gate holds such a token when the core answered with it before it went silent: Run then goes
// ahead if the token verifies without the core (a key in TrustedKeys, or keys read in the last five minutes) and
// refuses if it does not. A Runner keeps no token from one Run to the next. A change allowed under the rule is applied
// as a degraded Grant and a deploy.degraded allow report is put in the outbox; a held change whose ctx ends while the
// core is still unreachable gets a deploy.degraded deny report. A held change returns ErrNoDecision when ctx ends:
// nothing may land.
//
// Before it returns, Run tries once more, for a few seconds and whether or not ctx has ended, to send what the outbox
// holds (a deploy.degraded report of this run included); what it cannot send stays in OutboxDir, which must
// outlive the job for the report to reach the core (docs/gate-sdk.md).
func (r *Runner) Run(ctx context.Context, g Gate) (*Result, error) {
	res, err := r.run(ctx, g)
	r.finalFlush(ctx)
	return res, err
}

// finalFlushWait bounds Run's last flush, the wait for the breaker included. It is above the client's default cooldown
// (5 s), so that the probe fits, and below the 7.5 s after which GitHub sends a cancelled job's process its second
// signal (the kill comes 2.5 s later).
const finalFlushWait = 7 * time.Second

// finalFlush is a bounded, best-effort Flush that runs even when ctx has ended; nothing to send costs one ReadDir. After
// an outage the client's breaker is usually still open and sends nothing, also when the core is back: it then waits
// until the breaker lets a call through and flushes again. Any other failure, that call's included, ends it.
func (r *Runner) finalFlush(ctx context.Context) {
	if names, err := r.box.pending(); err != nil || len(names) == 0 {
		return
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalFlushWait)
	defer cancel()
	for {
		err := r.Flush(fctx) // best effort: a report not sent waits in the outbox for the next Run or Flush
		var u *client.UnavailableError
		if !errors.As(err, &u) || u.Reason != client.ReasonBreakerOpen || r.cooldown >= finalFlushWait {
			return
		}
		for first := true; first || r.core.BreakerState() == client.BreakerOpen; first = false {
			select {
			case <-fctx.Done():
				return
			case <-time.After(finalFlushPoll):
			}
		}
	}
}

// finalFlushPoll is how often finalFlush looks at the breaker.
const finalFlushPoll = 50 * time.Millisecond

func (r *Runner) run(ctx context.Context, g Gate) (*Result, error) {
	_ = r.Flush(ctx) // replay at start: what cannot be sent yet stays for the next flush, what is refused goes to rejected/
	d, err := g.Describe(ctx)
	if err != nil {
		return nil, fmt.Errorf("gate: Describe: %w", err)
	}
	p, err := g.Provenance(ctx)
	if err != nil {
		return nil, fmt.Errorf("gate: Provenance: %w", err)
	}
	ch, since, err := r.register(ctx, &d, p)
	if err != nil {
		if !since.IsZero() { // the core was never reached: the tier is unknown, the change was held
			if qerr := r.degraded(&d, p, nil, -1, "deny", since); qerr != nil {
				return nil, errors.Join(err, qerr)
			}
		}
		return nil, err
	}
	res := &Result{Change: ch}
	known := ""
	if ch.State == "holding" {
		known = "holding"
	}
	allowed, tier := false, ch.Tier
	ans, since, err := r.wait(ctx, ch.ID, known, func(_ time.Time, last *client.WaitAnswer) bool {
		var state, action string
		state, tier, action = latest(ch, last)
		// Only a change the core has not refused may land under the rule: holding, or cleared with no token read yet.
		allowed = (state == "holding" || state == "cleared") && r.outageAction(tier, action) == OutageAllowAndRecord
		return allowed
	})
	switch {
	case err != nil:
		if !since.IsZero() {
			if qerr := r.degraded(&d, p, ch, tier, "deny", since); qerr != nil {
				return res, errors.Join(err, qerr)
			}
		}
		return res, err
	case allowed:
		if err := r.degraded(&d, p, ch, tier, "allow", since); err != nil {
			return res, err // not recorded durably: do not land it
		}
		res.Proceed = true
		res.Grant = &Grant{ChangeID: ch.ID, Tier: tier, Degraded: true}
		return r.apply(ctx, g, res)
	}
	res.State = ans.State
	if ans.State != "cleared" {
		return res, nil
	}
	claims, err := r.VerifyToken(ctx, ch.ID, &d, ans.Token)
	if err != nil {
		return res, err
	}
	// The tier a gate acts on is the signed one. The core fixes a change's tier when it clears it, so its answer says
	// the same; one that does not is not granted.
	if claims.Tier != ans.Tier {
		return res, fmt.Errorf("gate: change %s: the core answered tier %d but its token is signed for tier %d: not granted", ch.ID, ans.Tier, claims.Tier)
	}
	res.Proceed = true
	res.Grant = &Grant{ChangeID: ch.ID, Tier: claims.Tier, Claims: claims, Token: ans.Token}
	return r.apply(ctx, g, res)
}

// latest is what the core last said of a change: its state and tier from the last answer (the registration's when
// there was none), and the change's own outage action, which holds only for the tier it was registered at.
func latest(ch *Change, last *client.WaitAnswer) (state string, tier int, action string) {
	state, tier, action = ch.State, ch.Tier, ch.Outage
	if last != nil {
		state, tier = last.State, last.Tier
		if tier != ch.Tier {
			action = "" // re-classified since it registered: its own action was for the other tier
		}
	}
	return state, tier, action
}

func (r *Runner) apply(ctx context.Context, g Gate, res *Result) (*Result, error) {
	a, ok := g.(Applier)
	if !ok {
		return res, nil
	}
	if err := a.Apply(ctx, *res.Grant); err != nil {
		return res, fmt.Errorf("gate: Apply: %w", err)
	}
	res.Applied = true
	return res, nil
}
