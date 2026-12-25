package ledger

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// The ledger's states, in Status.State.
const (
	// StateCurrent: every chain record is under a witnessed checkpoint.
	StateCurrent = "current"
	// StateCheckpointing: records are waiting for the next checkpoint, within the time one takes.
	StateCheckpointing = "checkpointing"
	// StateWitnessUnavailable: every witness failed to answer its last request (down, timing out, 5xx).
	StateWitnessUnavailable = "witness-unavailable"
	// StateWitnessRejected: a witness refused a checkpoint (a log that was truncated, rewritten or forked, or a key it
	// does not trust). Nothing is published until it accepts one.
	StateWitnessRejected = "witness-rejected"
	// StateStalled: records have waited longer than StallAfter for a witnessed checkpoint, whatever the cause.
	StateStalled = "stalled"
)

// Config is the service's configuration.
type Config struct {
	Log LogConfig
	// Minted, when set, says the log key is minted by the core (CLEARANCE_LEDGER_KEY_SOURCE=minted): Log.Key is filled
	// in by EnsureKey before Open.
	Minted *Minted
	// Tier3Wait is the outage knob: while evidence cannot be checkpointed, a tier 3 change waits (Hold). The
	// zero value is off; the core's environment turns it on by default.
	Tier3Wait bool
	// StallAfter is how long records may wait for a witnessed checkpoint before the ledger counts as stalled
	// (default: three checkpoint intervals and one witness timeout).
	StallAfter time.Duration
	// PollEvery is how often new chain records are added and new checkpoints looked for (default 1s).
	PollEvery time.Duration
	// Records is where the service appends a record of each move into, between or out of the unhealthy states (ActionState),
	// and Version the core version those records name. Nil: none is written.
	Records Recorder
	Version string
	// RequireWitnessAtStart (CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START): after a start the core refuses writes until every
	// witness has answered the comparison at start. The core enforces it; Open does not read it.
	RequireWitnessAtStart bool
	// Check is the comparison this start made with the witnesses (StartCheck): a witness that has not answered is asked before
	// it is sent a checkpoint, and after a finding nothing is signed. Nil: no comparison.
	Check *StartCheck
}

// WitnessStatus is the last thing a witness did.
type WitnessStatus struct {
	URL    string `json:"url"`
	State  string `json:"state"` // ok | unavailable | rejected | unknown
	Detail string `json:"detail,omitempty"`
	At     string `json:"at,omitempty"`
}

// Status is the ledger as the core reports it (GET /readyz, "ledger").
type Status struct {
	Enabled bool   `json:"enabled"`
	Origin  string `json:"origin,omitempty"`
	State   string `json:"state,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Chain is the number of chain records, Ledger how many of them the log holds, Witnessed how many are under a
	// witnessed checkpoint (assurance checkpointed).
	Chain     int64 `json:"chain"`
	Ledger    int64 `json:"ledger"`
	Witnessed int64 `json:"witnessed"`
	// Tier3Wait is the outage knob; Holding is whether a tier 3 change would wait right now.
	Tier3Wait bool            `json:"tier3_wait"`
	Holding   bool            `json:"holding"`
	Witnesses []WitnessStatus `json:"witnesses,omitempty"`
	// Comparison is whether the witnesses confirmed, after this start, that the chain holds every record they cosigned.
	Comparison *Comparison `json:"comparison,omitempty"`
}

// Service runs the ledger beside the chain: it adds each new record's hash to the log, records the checkpoints the
// witnesses countersigned, and says whether evidence can be checkpointed.
type Service struct {
	cfg   Config
	chain Chain
	st    store.Ledger
	clock func() time.Time
	log   *slog.Logger
	lg    *Log

	mu        sync.Mutex
	chainN    int64
	ledgerN   int64
	witnessed int64
	progress  time.Time // when records last started waiting or a checkpoint last advanced
	witness   map[string]WitnessStatus
	feedErr   string
	obsErr    string // the last checkpoint attempt's failure ("" when it did not fail)
	marked    int64  // the records below this are known marked checkpointed in the store (drain)
	markErr   string
	// lastWitnessed is when the last witnessed checkpoint was stored (its At), read from the store at Open; zero: none.
	lastWitnessed time.Time

	// failures counts checkpoint failures by reason, in failureReasons order (clearance_ledger_checkpoint_failures_total).
	failures [len(failureReasons)]atomic.Int64

	// The state the last ledger.state record (or a healthy round) left, when a record was last tried, and why it failed
	// (recordState).
	noted   string
	notedAt time.Time
	noteErr string

	closeOnce sync.Once
}

// Open brings the ledger up (OpenLog), then checks it against the last checkpoint a witness signed, which the
// store holds: the chain must still hold at least that many records and must hash to that checkpoint's root. A
// chain that does not is refused here, so the core does not start serving evidence a witness has already seen
// differently. A lost or empty volume is rebuilt from the chain first (OpenLog) and held to the same test.
func Open(ctx context.Context, cfg Config, chain Chain, st store.Ledger, clock func() time.Time, log *slog.Logger) (*Service, error) {
	if clock == nil {
		clock = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.PollEvery <= 0 {
		cfg.PollEvery = time.Second
	}
	if cfg.Log.CheckpointInterval <= 0 {
		cfg.Log.CheckpointInterval = DefaultCheckpointInterval
	}
	if cfg.Log.WitnessTimeout <= 0 {
		cfg.Log.WitnessTimeout = DefaultWitnessTimeout
	}
	if cfg.StallAfter <= 0 {
		cfg.StallAfter = 3*cfg.Log.CheckpointInterval + cfg.Log.WitnessTimeout
	}
	s := &Service{cfg: cfg, chain: chain, st: st, clock: clock, log: log, witness: map[string]WitnessStatus{}}
	base := cfg.Log.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: 30 * time.Second}
	}
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	if cfg.Check != nil {
		rt = transport{next: rt, check: cfg.Check}
		if s.cfg.Log.Key.Signer != nil {
			s.cfg.Log.Key.Signer = stoppableSigner{Signer: s.cfg.Log.Key.Signer, check: cfg.Check}
		}
	}
	obs := *base
	obs.Transport = observer{next: rt, s: s}
	s.cfg.Log.HTTPClient = &obs

	seq, _, err := chain.Head(ctx)
	if err != nil {
		return nil, err
	}
	held, err := st.LedgerCheckpoint(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	have := err == nil
	if have && held.Size > seq+1 {
		return nil, fmt.Errorf("%w: a witness signed a checkpoint of %d records and the chain holds %d: the chain was truncated or restored from an older copy",
			ErrChainBehind, held.Size, seq+1)
	}
	s.lg, err = OpenLog(ctx, s.cfg.Log, chain)
	if err != nil {
		return nil, err
	}
	if have {
		// From a verified checkpoint the root over every leaf is the background pass's (VerifyAgainstChain); otherwise it is
		// checked here, as before.
		if s.cfg.Log.AuditFrom <= 0 {
			if err := s.checkWitnessedRoot(ctx, held); err != nil {
				_ = s.closeLog()
				return nil, err
			}
		}
		s.witnessed, s.lastWitnessed = held.Size, held.At
	}
	s.chainN, s.progress = seq+1, clock()
	if have && s.chainN > held.Size && !held.At.IsZero() {
		// Records have waited since the last stored checkpoint at the latest, not since this process started: a stall
		// that outlived a restart keeps its age.
		s.progress = held.At
	}
	s.ledgerN, _ = s.lg.Size(ctx)
	return s, nil
}

// checkWitnessedRoot is the test that the chain's first held.Size records still hash to the root a witness signed.
func (s *Service) checkWitnessedRoot(ctx context.Context, held store.LedgerCheckpoint) error {
	roots, err := Roots(ctx, s.chain, held.Size)
	if err != nil {
		return err
	}
	return witnessedRootErr(roots[0], held)
}

// witnessedRootErr is ErrRootMismatch, as a *Finding, unless root (the chain's for held.Size records) is held's.
func witnessedRootErr(root []byte, held store.LedgerCheckpoint) error {
	if hex.EncodeToString(root) != held.Root {
		return &Finding{Size: held.Size, Err: fmt.Errorf("%w: the chain's first %d records hash to %s, the checkpoint a witness signed says %s",
			ErrRootMismatch, held.Size, hex.EncodeToString(root), held.Root)}
	}
	return nil
}

// VerifyAgainstChain is the ledger's part of the background verification (FS-5, FS-6): it audits every entry the volume holds
// against the chain from record 0 (*AlteredRow names the first that differs), compares the volume's tree root, read from its
// hash tiles at the size it audited, with the chain's root at that size, and compares the chain's root at the last witnessed
// checkpoint with that checkpoint's (ErrRootMismatch): the tests a start from a verified checkpoint leaves out. A chain shorter
// than the volume or than the checkpoint is ErrChainBehind. Root and length findings are *Finding, with the count they
// concern. Any other error is a failed read, not a finding. It reads the chain from record 0 twice and takes no lock.
func (s *Service) VerifyAgainstChain(ctx context.Context) error {
	size, vroot, err := s.lg.auditVolume(ctx, s.chain)
	if err != nil {
		var ar *AlteredRow
		if !errors.As(err, &ar) && size > 0 {
			// The volume's size was read before the head and the chain only grows: a head below it is a chain that lost records.
			if seq, _, herr := s.chain.Head(ctx); herr == nil && seq+1 < size {
				return &Finding{Size: size, Err: fmt.Errorf("%w: the volume holds %d records and the chain %d", ErrChainBehind, size, seq+1)}
			}
		}
		return err
	}
	// One consistent point: the audit and the volume's root are bounded by the volume's size read before them, the witnessed
	// root by the checkpoint read here, and the chain's head is read after both. The chain only grows and the ledger and the
	// checkpoints trail it, so a volume or a checkpoint that advances during the pass is never ahead of the head read last:
	// only a chain that is really shorter than a checkpoint is behind. Reading the head first would make normal growth look
	// like a short chain the other way.
	held, err := s.st.LedgerCheckpoint(ctx)
	haveHeld := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	sizes := []int64{size}
	if haveHeld {
		seq, _, err := s.chain.Head(ctx)
		if err != nil {
			return err
		}
		if held.Size > seq+1 {
			return &Finding{Size: held.Size, Err: fmt.Errorf("%w: a witness signed a checkpoint of %d records and the chain holds %d", ErrChainBehind, held.Size, seq+1)}
		}
		switch {
		case held.Size < size:
			sizes = []int64{held.Size, size}
		case held.Size > size:
			sizes = []int64{size, held.Size}
		}
	}
	roots, err := Roots(ctx, s.chain, sizes...) // one pass for both sizes
	if err != nil {
		return err
	}
	at := func(n int64) []byte {
		if sizes[0] == n {
			return roots[0]
		}
		return roots[1]
	}
	if haveHeld {
		if err := witnessedRootErr(at(held.Size), held); err != nil {
			return err
		}
	}
	if !bytes.Equal(vroot, at(size)) {
		return &Finding{Size: size, Err: fmt.Errorf("%w: the volume's root for %d records, from its hash tiles, differs from the chain's", ErrRootMismatch, size)}
	}
	return nil
}

func (s *Service) closeLog() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Close(ctx)
}

// Log is the underlying log.
func (s *Service) Log() *Log { return s.lg }

// Run adds records and records checkpoints until ctx ends, then closes the log.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.PollEvery)
	defer t.Stop()
	for {
		s.Step(ctx)
		select {
		case <-ctx.Done():
			if err := s.closeLog(); err != nil {
				s.log.Warn("ledger: closing", "error", err.Error())
			}
			return
		case <-t.C:
		}
	}
}

// Step does one round: add the chain's new records to the log, then record the newest witnessed checkpoint
// and, when it moved, the ledger's state.
func (s *Service) Step(ctx context.Context) {
	if err := s.feed(ctx); err != nil && ctx.Err() == nil {
		s.mu.Lock()
		changed := s.feedErr != err.Error()
		s.feedErr = err.Error()
		s.mu.Unlock()
		if changed {
			s.log.Error("ledger: adding records failed", "error", err.Error())
		}
	} else if err == nil {
		s.mu.Lock()
		s.feedErr = ""
		s.mu.Unlock()
	}
	if err := s.observe(ctx); err != nil && ctx.Err() == nil {
		s.mu.Lock()
		s.obsErr = err.Error()
		s.mu.Unlock()
		s.log.Error("ledger: recording a checkpoint failed", "error", err.Error())
	} else if err == nil {
		s.mu.Lock()
		s.obsErr = ""
		s.mu.Unlock()
	}
	s.drain(ctx)
	s.recordState(ctx)
}

// markBatch is how many records one MarkCheckpointed call marks, markBudget how many calls one round makes: a large
// backlog under a new checkpoint drains over a few rounds without holding up the feed.
var (
	markBatch  = store.MarkBatch
	markBudget = 20
)

// drain marks the records under the witnessed checkpoint checkpointed in the store, at most markBudget batches a round.
// The checkpoint itself is already stored (observe), and the gate settles from it, so a record that still reads
// recorded-not-checkpointed meanwhile only under-claims.
func (s *Service) drain(ctx context.Context) {
	s.mu.Lock()
	below, done := s.witnessed, s.marked
	s.mu.Unlock()
	if done >= below {
		return
	}
	for i := 0; i < markBudget; i++ {
		n, err := s.st.MarkCheckpointed(ctx, below, markBatch)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.countFailure(failMark)
			s.mu.Lock()
			changed := s.markErr != err.Error()
			s.markErr = err.Error()
			s.mu.Unlock()
			if changed {
				s.log.Error("ledger: marking records checkpointed failed", "error", err.Error())
			}
			return
		}
		if n < markBatch {
			s.mu.Lock()
			s.marked, s.markErr = max(s.marked, below), ""
			s.mu.Unlock()
			return
		}
	}
}

func (s *Service) feed(ctx context.Context) error {
	seq, _, err := s.chain.Head(ctx)
	if err != nil {
		return err
	}
	n := seq + 1
	have, err := s.lg.Size(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.chainN == s.witnessed && n > s.witnessed {
		s.progress = s.clock() // records began to wait
	}
	s.chainN, s.ledgerN = n, have
	s.mu.Unlock()
	if have > n {
		return fmt.Errorf("%w: %d against %d", ErrChainBehind, have, n)
	}
	for have < n {
		var hashes [][]byte
		err := eachHash(ctx, s.chain, have, min(n, have+batchSize), func(_ int64, h []byte) error {
			hashes = append(hashes, h)
			return nil
		})
		if err != nil {
			return err
		}
		if err := s.lg.Add(ctx, hashes, have); err != nil {
			return err
		}
		have += int64(len(hashes))
		s.mu.Lock()
		s.ledgerN = have
		s.mu.Unlock()
	}
	return nil
}

func (s *Service) observe(ctx context.Context) error {
	cp, ok, err := s.lg.Latest(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	witnessed := s.witnessed
	s.mu.Unlock()
	if !ok || !cp.Witnessed || cp.Size <= witnessed {
		return nil
	}
	at := s.clock().UTC()
	err = s.st.PutLedgerCheckpoint(ctx, store.LedgerCheckpoint{Origin: cp.Origin, Size: cp.Size,
		Root: hex.EncodeToString(cp.Root), Note: cp.Note, At: at})
	if err != nil {
		if ctx.Err() == nil {
			s.countFailure(failStore)
		}
		return err
	}
	s.mu.Lock()
	s.witnessed, s.progress, s.lastWitnessed = cp.Size, s.clock(), at
	s.mu.Unlock()
	s.log.Info("ledger: checkpoint witnessed", "size", cp.Size, "witnesses", cp.Cosigned)
	return nil
}

// Status is the ledger's state now.
func (s *Service) Status(_ context.Context) Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Enabled: true, Origin: s.lg.origin, Chain: s.chainN, Ledger: s.ledgerN, Witnessed: s.witnessed,
		Tier3Wait: s.cfg.Tier3Wait}
	if s.cfg.Check != nil {
		cmp := s.cfg.Check.Comparison()
		st.Comparison = &cmp
	}
	failing, rejected := 0, ""
	for _, w := range s.witness {
		st.Witnesses = append(st.Witnesses, w)
		switch w.State {
		case "unavailable":
			failing++
		case "rejected":
			rejected = w.URL + ": " + w.Detail
		}
	}
	sort.Slice(st.Witnesses, func(i, j int) bool { return st.Witnesses[i].URL < st.Witnesses[j].URL })
	pending := s.chainN - s.witnessed
	waited := s.clock().Sub(s.progress)
	switch {
	case rejected != "":
		st.State, st.Detail = StateWitnessRejected, "a witness refused the log's checkpoint ("+rejected+"): the log it holds is not the one it cosigned"
	case len(s.witness) > 0 && failing == len(s.witness):
		st.State, st.Detail = StateWitnessUnavailable, "no witness answered the log's last checkpoint request"
	case pending > 0 && waited > s.cfg.StallAfter:
		st.State = StateStalled
		st.Detail = fmt.Sprintf("%d records have waited %s for a witnessed checkpoint", pending, waited.Truncate(time.Second))
		if s.feedErr != "" {
			st.Detail += " (" + s.feedErr + ")"
		}
		if s.obsErr != "" {
			st.Detail += " (recording a checkpoint: " + s.obsErr + ")"
		}
	case pending > 0:
		st.State = StateCheckpointing
	default:
		st.State = StateCurrent
	}
	st.Holding = s.cfg.Tier3Wait && (st.State == StateWitnessRejected || st.State == StateWitnessUnavailable || st.State == StateStalled)
	return st
}

// Hold is gate.EvidenceGate: whether a tier 3 change waits because the evidence cannot be checkpointed, and why.
func (s *Service) Hold(ctx context.Context) (bool, string) {
	st := s.Status(ctx)
	if !st.Holding {
		return false, ""
	}
	return true, st.State + ": " + st.Detail
}

// observer reports each witness request's outcome to the service.
type observer struct {
	next http.RoundTripper
	s    *Service
}

func (o observer) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := o.next.RoundTrip(r)
	u := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
	w := WitnessStatus{URL: u, At: o.s.clock().UTC().Format(time.RFC3339)}
	switch {
	case err != nil:
		w.State, w.Detail = "unavailable", "request failed"
	case resp.StatusCode == http.StatusOK:
		w.State = "ok"
	case resp.StatusCode == http.StatusConflict && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/x.tlog.size"):
		// The witness is telling the log its size, part of a normal exchange (the log's idea of it was stale)...
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		size, perr := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
		o.s.mu.Lock()
		have := o.s.ledgerN
		o.s.mu.Unlock()
		if perr != nil || size <= have {
			return resp, err
		}
		// ...unless it has cosigned a bigger tree than this log holds: the log was truncated.
		w.State, w.Detail = "rejected", fmt.Sprintf("the witness cosigned a tree of %d records, this log holds %d: it was truncated", size, have)
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout:
		w.State, w.Detail = "unavailable", fmt.Sprintf("HTTP %d", resp.StatusCode)
	default:
		w.State, w.Detail = "rejected", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, rejectionReason(resp.StatusCode))
	}
	o.s.mu.Lock()
	o.s.witness[u] = w
	o.s.mu.Unlock()
	// A witness that missed the round's deadline (WitnessTimeout) failed; a request cancelled (the core stopping, or the
	// round ending once the policy was met by other witnesses) did not.
	if !errors.Is(r.Context().Err(), context.Canceled) {
		switch w.State {
		case "unavailable":
			o.s.countFailure(failWitnessUnavailable)
		case "rejected":
			o.s.countFailure(failWitnessRejected)
		}
	}
	return resp, err
}

func rejectionReason(code int) string {
	switch code {
	case http.StatusConflict:
		return "the log's tree is not the one the witness cosigned"
	case http.StatusUnprocessableEntity:
		return "the consistency proof does not verify"
	case http.StatusForbidden:
		return "no log signature verifies under a key the witness trusts"
	case http.StatusNotFound:
		return "the witness does not know this log"
	case http.StatusBadRequest:
		return "the checkpoint is older than the witness's"
	}
	return "refused"
}

// Close stops the log (Run does it itself when its context ends).
func (s *Service) Close(ctx context.Context) error {
	var err error
	s.closeOnce.Do(func() { err = s.lg.Close(ctx) })
	return err
}
