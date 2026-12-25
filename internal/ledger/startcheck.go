package ledger

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	f_log "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/store"
)

// The comparison at start. A database restored to an older copy is consistent with itself, so nothing in it says that records
// are missing. The witnesses know: they cosigned the checkpoints over those records. So a core with the ledger on asks every
// witness of its policy, before it writes or signs anything, whether the last witnessed checkpoint in the database is still
// the latest one the witness holds (ProbeWitness, the question `clearance restore verify` asks).
//
// A limit: the size a witness answers with is not signed. Whoever can answer in a witness's place can make a core refuse
// writes; no answer can make a core accept a record or a checkpoint it would otherwise refuse.

// The states of the comparison (Comparison.State).
const (
	// ComparisonConfirmed: every witness answered, and none of them cosigned more than the chain holds.
	ComparisonConfirmed = "confirmed"
	// ComparisonUnconfirmed: at least one witness has not answered yet (Comparison.Unconfirmed names them).
	ComparisonUnconfirmed = "unconfirmed"
	// ComparisonNotPossible: the database holds no witnessed checkpoint, so there is nothing to ask about.
	ComparisonNotPossible = "not-possible"
)

// Comparison is what GET /readyz says of the comparison at start.
type Comparison struct {
	State string `json:"state" enum:"confirmed,unconfirmed,not-possible"`
	// Unconfirmed names the witnesses that have not answered, as the witness policy names them.
	Unconfirmed []string `json:"unconfirmed,omitempty"`
}

// StartFinding is a chain that does not continue from what a witness cosigned: Seq is the first record concerned.
type StartFinding struct {
	Seq    int64
	Reason string
}

// maxAskEvery is the longest wait between two rounds of asking the witnesses that have not answered.
const maxAskEvery = 10 * time.Second

// StartCheck is the comparison of one start. It is safe for concurrent use.
type StartCheck struct {
	// chain is the chain's length when the core started, before its first write. Every answer is compared with it, however
	// late it comes: the records this process wrote since are not the ones a witness saw.
	chain    int64
	held     store.LedgerCheckpoint
	possible bool
	// unusable says why the stored checkpoint cannot be sent ("" when it can): no witness can then confirm it.
	unusable string

	client    *http.Client
	timeout   time.Duration
	every     time.Duration
	log       *slog.Logger
	onFinding func(StartFinding)

	witnesses []*askedWitness
	finding   atomic.Pointer[StartFinding]
}

type askedWitness struct {
	PolicyWitness
	answered atomic.Bool
	// turn is held while the witness is asked, and while a checkpoint of this process is on its way to a witness that has not
	// answered: so an answer is never about a checkpoint that is still in flight.
	turn chan struct{}
	// The two below are guarded by turn. sent holds the sizes of this process's own checkpoints whose outcome at this witness
	// is not known: it may have cosigned them, so such a size in its answer is no finding. last is the last line logged.
	sent map[uint64]bool
	last string
}

// NewStartCheck prepares the comparison for a chain of chain records whose database holds the witnessed checkpoint held (nil:
// none). Nothing is sent before Ask. onFinding is called once, with the first finding, before Ask returns or a checkpoint of
// this process passes.
func NewStartCheck(cfg LogConfig, chain int64, held *store.LedgerCheckpoint, log *slog.Logger, onFinding func(StartFinding)) (*StartCheck, error) {
	if log == nil {
		log = slog.Default()
	}
	ws, err := PolicyWitnesses(cfg.Policy)
	if err != nil {
		return nil, err
	}
	c := &StartCheck{chain: chain, client: cfg.HTTPClient, timeout: cfg.WitnessTimeout, every: cfg.CheckpointInterval, log: log, onFinding: onFinding}
	if c.timeout <= 0 {
		c.timeout = DefaultWitnessTimeout
	}
	if c.client == nil {
		c.client = &http.Client{Timeout: c.timeout}
	}
	if c.every <= 0 || c.every > maxAskEvery {
		c.every = maxAskEvery
	}
	if held == nil {
		// The first start with the ledger on looks the same as a restored backup from before the first checkpoint.
		if chain > 0 {
			log.Warn("ledger: the chain has records and the database holds no witnessed checkpoint, so the witnesses cannot be asked whether records are missing: "+
				"expected at the first start with the ledger on; after a restore, stop the core and run clearance restore verify with a newer checkpoint of this log (--checkpoint)", "records", chain)
		} else {
			log.Info("ledger: the database holds no witnessed checkpoint, so the witnesses cannot be asked whether records are missing")
		}
		return c, nil
	}
	c.held, c.possible, c.unusable = *held, true, HeldNoteProblem(*held)
	if c.unusable != "" {
		log.Error("ledger: the stored witnessed checkpoint is inconsistent, so no witness can be asked about it", "problem", c.unusable)
	}
	for _, w := range ws {
		c.witnesses = append(c.witnesses, &askedWitness{PolicyWitness: w, turn: make(chan struct{}, 1), sent: map[uint64]bool{}})
	}
	return c, nil
}

// Finding is the first finding, or nil.
func (c *StartCheck) Finding() *StartFinding { return c.finding.Load() }

// Unconfirmed names the witnesses that have not answered.
func (c *StartCheck) Unconfirmed() []string {
	var out []string
	for _, w := range c.witnesses {
		if !w.answered.Load() {
			out = append(out, w.Name)
		}
	}
	return out
}

// Comparison is the comparison as /readyz reports it.
func (c *StartCheck) Comparison() Comparison {
	if !c.possible {
		return Comparison{State: ComparisonNotPossible}
	}
	if names := c.Unconfirmed(); len(names) > 0 || c.Finding() != nil {
		return Comparison{State: ComparisonUnconfirmed, Unconfirmed: names}
	}
	return Comparison{State: ComparisonConfirmed}
}

// settled says that there is nothing left to ask.
func (c *StartCheck) settled() bool { return c.Finding() != nil || len(c.Unconfirmed()) == 0 }

// Ask asks every witness that has not answered, at once and each within the witness timeout. It returns when all are done, or
// at the first finding: one from one witness is enough.
func (c *StartCheck) Ask(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for _, w := range c.witnesses {
		if w.answered.Load() {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w.take(ctx) != nil {
				return
			}
			defer w.release()
			c.ask(ctx, w)
			if c.Finding() != nil {
				cancel()
			}
		}()
	}
	wg.Wait()
}

// Run asks again, until every witness has answered, there is a finding or ctx ends.
func (c *StartCheck) Run(ctx context.Context) {
	t := time.NewTicker(c.every)
	defer t.Stop()
	for !c.settled() {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Ask(ctx)
		}
	}
}

func (w *askedWitness) take(ctx context.Context) error {
	select {
	case w.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *askedWitness) release() { <-w.turn }

// say logs what a witness answered, once for as long as it answers the same.
func (c *StartCheck) say(level slog.Level, w *askedWitness, msg string, args ...any) {
	line := msg + fmt.Sprint(args...)
	if line == w.last {
		return
	}
	w.last = line
	c.log.Log(context.Background(), level, "ledger: comparison at start: "+msg, append([]any{"witness", w.Name, "url", w.URL}, args...)...)
}

// ask asks one witness and acts on its answer. It reports whether the witness could be reached: a witness that is down, times
// out or answers 5xx could not. Called with the witness's turn held.
func (c *StartCheck) ask(ctx context.Context, w *askedWitness) (reached bool) {
	if w.answered.Load() {
		return true
	}
	if c.unusable != "" {
		return true // nothing to send; the checkpoints of this process go on as before
	}
	pctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	res, err := ProbeWitness(pctx, c.client, w.PolicyWitness, c.held.Note)
	if err != nil {
		if ctx.Err() == nil {
			c.say(slog.LevelWarn, w, "the witness did not answer; the core keeps asking", "error", err.Error())
		}
		return false
	}
	switch res.Verdict {
	case ProbeSame, ProbeAhead:
		if c.chain >= 0 && res.Size <= uint64(c.chain) { // compared unsigned: a size past int64 is past any chain
			if res.Verdict == ProbeSame {
				c.say(slog.LevelInfo, w, "the witness holds the same checkpoint", "size", res.Size)
			} else {
				c.say(slog.LevelInfo, w, "the witness cosigned more than the stored checkpoint, and the chain holds that many records; the next checkpoint proves the rest or is refused",
					"size", res.Size, "stored", c.held.Size, "chain", c.chain)
			}
			w.answered.Store(true)
			return true
		}
		if w.sent[res.Size] {
			c.say(slog.LevelWarn, w, "the witness may hold a checkpoint this core sent it after the start; the next checkpoint settles it", "size", res.Size)
			return true
		}
		c.found(w, StartFinding{Seq: c.chain, Reason: fmt.Sprintf(
			"core start: witness %s cosigned %d records and the chain held %d when the core started: records from %d on are missing, so the next record would fork from what the witness saw",
			w.Name, res.Size, c.chain, c.chain)})
	case ProbeFork:
		c.found(w, StartFinding{Seq: max(c.held.Size-1, 0), Reason: fmt.Sprintf(
			"core start: witness %s cosigned a different tree of %d records than the database's checkpoint", w.Name, c.held.Size)})
	case ProbeBehind:
		c.say(slog.LevelWarn, w, "the witness holds fewer records than the stored checkpoint: its state was lost or restored from an older copy",
			"size", res.Size, "stored", c.held.Size)
		w.answered.Store(true)
	default:
		c.say(slog.LevelWarn, w, "the witness did not answer the question; the core keeps asking", "detail", res.Detail)
		return !unavailable(res.Status)
	}
	return true
}

// unavailable is an HTTP status that says the witness is not there now, not that it refuses.
func unavailable(status int) bool {
	return status >= 500 || status == http.StatusTooManyRequests || status == http.StatusRequestTimeout
}

func (c *StartCheck) found(w *askedWitness, f StartFinding) {
	c.say(slog.LevelError, w, "the chain does not continue from what the witness cosigned", "seq", f.Seq, "reason", f.Reason)
	if c.finding.CompareAndSwap(nil, &f) && c.onFinding != nil {
		c.onFinding(f)
	}
}

// errStopped is what the log's signer and its requests to the witnesses return after a finding.
var errStopped = errors.New("ledger: a witness cosigned records this chain does not hold: nothing more is signed or sent")

// transport stands before the log's requests to the witnesses. A witness that has not answered is asked first, so it never
// receives a checkpoint of this process before the comparison, and after a finding no witness receives one.
type transport struct {
	next  http.RoundTripper
	check *StartCheck
}

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := t.check
	if c.Finding() != nil {
		return nil, errStopped
	}
	var refused []*askedWitness // asked, in reach, and no answer to the question
	for _, w := range c.witnesses {
		if w.answered.Load() || w.URL != r.URL.String() {
			continue
		}
		if err := w.take(r.Context()); err != nil {
			return nil, err
		}
		defer w.release()
		if !c.ask(r.Context(), w) {
			return nil, fmt.Errorf("ledger: witness %s has not answered the comparison at start", w.Name)
		}
		if !w.answered.Load() {
			refused = append(refused, w)
		}
	}
	if c.Finding() != nil {
		return nil, errStopped
	}
	if len(refused) == 0 {
		return t.next.RoundTrip(r)
	}
	return t.settle(r, refused)
}

// settle sends a checkpoint of this process to a witness that refused the question, as before the comparison existed: a
// witness that no longer trusts the retired key the stored checkpoint is signed with still takes a new one. A cosignature on
// it is an answer: the witness gives one only to a tree that continues from the one it holds.
func (t transport) settle(r *http.Request, ws []*askedWitness) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Body = io.NopCloser(bytes.NewReader(raw))
	_, signed, _ := bytes.Cut(raw, []byte("\n\n")) // the old size and the proof, then the signed checkpoint
	text, _, _ := bytes.Cut(signed, []byte("\n\n"))
	text = append(bytes.Clone(text), '\n')
	var cp f_log.Checkpoint
	if _, err := cp.Unmarshal(text); err != nil {
		return t.next.RoundTrip(r) // not a checkpoint: nothing a witness would cosign
	}
	before := make([]bool, len(ws)) // an earlier send of this size, whose answer was lost: a refusal now says nothing about it
	for i, w := range ws {
		before[i] = w.sent[cp.Size]
		w.sent[cp.Size] = true
	}
	resp, err := t.next.RoundTrip(r)
	if err != nil || unavailable(resp.StatusCode) {
		return resp, err // the witness may have cosigned it all the same
	}
	if resp.StatusCode != http.StatusOK {
		for i, w := range ws {
			if !before[i] {
				delete(w.sent, cp.Size)
			}
			if resp.StatusCode == http.StatusUnprocessableEntity {
				// A witness compares the old size first and answers 409 with its own, so one that lost only its answer sends no
				// 422. A 422 says that the proof from the size it holds does not verify: its tree is not this log's, and none of
				// the checkpoints sent may excuse it. ProbeWitness carries no proof, so a 422 to it has no meaning: refused.
				clear(w.sent)
			}
		}
		return resp, nil
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeAnswer))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(answer))
	if err != nil {
		return nil, err
	}
	for _, w := range ws {
		if cp.Origin == t.check.held.Origin && cosignatureProblem(w.Key, text, answer) == "" {
			t.check.say(slog.LevelInfo, w, "the witness cosigned a new checkpoint of this log, which continues from the one it held", "size", cp.Size)
			w.answered.Store(true)
		}
	}
	return resp, nil
}

// stoppableSigner is the log's signer until there is a finding.
type stoppableSigner struct {
	note.Signer
	check *StartCheck
}

func (s stoppableSigner) Sign(msg []byte) ([]byte, error) {
	if s.check.Finding() != nil {
		return nil, errStopped
	}
	return s.Signer.Sign(msg)
}

// HeldNoteProblem compares a stored checkpoint's note with its row: the size, root and origin the row says are the ones the
// note (which is what the witnesses are sent) carries. "" when they agree.
func HeldNoteProblem(held store.LedgerCheckpoint) string {
	text, _, ok := bytes.Cut(held.Note, []byte("\n\n"))
	if !ok {
		return "its note is not a signed note"
	}
	var c f_log.Checkpoint
	if _, err := c.Unmarshal(append(bytes.Clone(text), '\n')); err != nil {
		return "its note: " + err.Error()
	}
	switch {
	case held.Size < 0 || c.Size != uint64(held.Size):
		return fmt.Sprintf("the note is of %d records, the row says %d", c.Size, held.Size)
	case hex.EncodeToString(c.Hash) != held.Root:
		return fmt.Sprintf("the note's root is %s, the row says %s", base64.StdEncoding.EncodeToString(c.Hash), held.Root)
	case held.Origin != "" && c.Origin != held.Origin:
		return fmt.Sprintf("the note is of log %q, the row says %q", c.Origin, held.Origin)
	}
	return ""
}

// cosignatureProblem says why answer is not a cosignature by key over the checkpoint text ("" when it is one).
func cosignatureProblem(key note.Verifier, text, answer []byte) string {
	n, err := note.Open(append(append(append([]byte{}, text...), '\n'), answer...), note.VerifierList(key))
	if err != nil {
		return "its 200 answer carries no cosignature that verifies under the policy's key: " + err.Error()
	}
	if n.Text != string(text) {
		return "its 200 answer signs a text other than the checkpoint sent"
	}
	for _, s := range n.Sigs {
		if s.Name == key.Name() && s.Hash == key.KeyHash() {
			return ""
		}
	}
	return "its 200 answer carries no cosignature of its key"
}

// Held is the ledger's status in a core that has not opened its log: it waits for the witnesses, or one of them made a
// finding. Nothing is added to the log, signed or sent.
type Held struct {
	Check     *StartCheck
	Tier3Wait bool
}

// Status is the status /readyz reports.
func (h Held) Status(context.Context) Status {
	cmp := h.Check.Comparison()
	st := Status{Enabled: true, Origin: h.Check.held.Origin, State: StateWitnessUnavailable, Chain: h.Check.chain, Witnessed: h.Check.held.Size,
		Tier3Wait: h.Tier3Wait, Holding: h.Tier3Wait, Comparison: &cmp,
		Detail: "the log is not opened"}
	if len(cmp.Unconfirmed) > 0 {
		st.Detail += ": no answer yet to the comparison at start from " + strings.Join(cmp.Unconfirmed, ", ")
	}
	return st
}
