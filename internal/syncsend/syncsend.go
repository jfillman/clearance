// Package syncsend is the sender of the sync protocol (docs/sync.md, C-26): it mirrors this core's sealed evidence chain
// to a receiver, in batches, over POST /v1/sync/records and POST /v1/sync/checkpoints.
//
// It is off unless configured (CLEARANCE_SYNC_SEND), and it only ever reads: the chain is the queue, so nothing it does
// can slow or block a decision or a record write. What it sends is read back from the local store and checked with the
// receiver's own verifier (pkg/syncverify) before it leaves, so it can never send what the local chain does not hold, a
// proof that does not link, or a record the receiver would call broken.
//
// A stream registered with binding checkpoint takes, with every batch, a signed checkpoint of this core's ledger (size
// M) and an RFC 6962 consistency proof from the batch's end N to M. A batch therefore ends at N <= M and a backlog far
// beyond the batch limit still drains in bounded batches.
//
// The sender authenticates with a bearer token it reads from a file on every request (a projected, audience-bound
// ServiceAccount token that the kubelet rotates). It never logs, stores or reports the token.
package syncsend

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// The bindings a stream is registered with (docs/sync.md, Binding a continuation to its sender).
const (
	BindingCheckpoint = "checkpoint"
	BindingNone       = "none"
)

// Defaults and ceilings of Config.
const (
	DefaultMaxRecords = syncverify.DefaultMaxRecords
	DefaultMaxBody    = 4 << 20
	CeilingMaxBody    = 16 << 20
	DefaultInterval   = 5 * time.Second
	DefaultMaxBackoff = 15 * time.Minute
	DefaultTimeout    = 30 * time.Second
	DefaultTokenFile  = "/var/run/secrets/clearance-sync/token"
	// maxRetryAfter bounds a Retry-After the sender will honour: a receiver cannot park the sender for days.
	maxRetryAfter = time.Hour
	// maxResponse bounds what is read of any answer.
	maxResponse = 1 << 20
)

// The sender's states, in Status.State.
const (
	// StateCurrent: the receiver holds every record the sender may send.
	StateCurrent = "current"
	// StateSending: a backlog is being sent.
	StateSending = "sending"
	// StateWaitingCheckpoint: the receiver holds every record under the ledger's latest signed checkpoint, and the chain
	// has more: a batch of a checkpoint stream cannot go before the next checkpoint covers it.
	StateWaitingCheckpoint = "waiting-for-checkpoint"
	// StateBackoff: the last attempt failed in a way a retry can mend (a 429 or 503, a network error, a token that
	// could not be read); the sender is waiting to try again.
	StateBackoff = "backoff"
	// StateStopped: the receiver refused with a code a retry cannot mend, or the sender's own check did. The sender
	// sends nothing more until the core restarts; StoppedCode says why.
	StateStopped = "stopped"
)

// Config is the sender's settings.
type Config struct {
	// URL is the receiver's base URL (https, or http on a loopback address); the routes are under /v1/sync/.
	URL string
	// Stream is the stream id the receiver registered this chain under.
	Stream string
	// Binding is BindingCheckpoint (the default) or BindingNone.
	Binding string
	// TokenFile is read on every request (default DefaultTokenFile).
	TokenFile string
	// CursorFile, when set, keeps the receiver's head after each acknowledged batch, so a sender whose receiver cannot be
	// asked can resume. The receiver's own answer always wins over it.
	CursorFile string
	// MaxRecords is records per batch (default DefaultMaxRecords, at most the verifier's ceiling).
	MaxRecords int
	// MaxRecordBytes is the largest canonical record the sender will send (default the protocol ceiling, 256 KiB). A record
	// above it stops the sender with a reason; a receiver with a smaller limit refuses what it cannot take.
	MaxRecordBytes int
	// MaxBody is the largest request body the sender will make (default DefaultMaxBody, at most CeilingMaxBody). A 413
	// lowers it to what the receiver says its limit is.
	MaxBody int
	// Interval is how long an idle sender waits before looking for new records (default DefaultInterval).
	Interval time.Duration
	// MaxBackoff bounds the exponential back-off between failed attempts (default DefaultMaxBackoff).
	MaxBackoff time.Duration
	// Timeout bounds one request (default DefaultTimeout).
	Timeout time.Duration
}

// Chain is the part of the store the sender reads.
type Chain interface {
	Head(ctx context.Context) (seq int64, hash string, err error)
	Records(ctx context.Context, from int64, limit int) ([]store.Record, error)
}

// Ledger is the part of the evidence ledger a checkpoint stream needs: its latest signed checkpoint and the consistency
// proof to it (*ledger.Log).
type Ledger interface {
	Latest(ctx context.Context) (cp ledger.Checkpoint, ok bool, err error)
	ConsistencyTo(ctx context.Context, n int64) (ledger.Consistency, error)
}

// Options are what a Sender needs beyond its settings.
type Options struct {
	Chain  Chain
	Ledger Ledger // nil: the ledger is off (BindingNone only)
	// HTTPClient sends the requests (default: a client that follows no redirect).
	HTTPClient *http.Client
	Clock      func() time.Time
	Log        *slog.Logger
	// Halted, when it returns true, stops the sender for good: a witness made a finding, so this chain is a second history
	// and no receiver may get more of it. It is asked before every request, also between two batches of one backlog.
	Halted func() bool
}

// Status is the sender as /readyz reports it ("sync"). It names no token, no URL and no record content.
type Status struct {
	Enabled bool   `json:"enabled"`
	Stream  string `json:"stream"`
	Binding string `json:"binding"`
	State   string `json:"state"`
	// Chain is how many records this core's chain holds, Sent how many the receiver holds (its head count), and
	// Attested how many of them a verified checkpoint of ours covers, as the receiver last said.
	Chain    int64 `json:"chain"`
	Sent     int64 `json:"sent"`
	Attested int64 `json:"attested"`
	// LagRecords is the records the receiver does not hold yet; LagSeconds how long it has been behind (0 when it is not).
	LagRecords int64 `json:"lag_records"`
	LagSeconds int64 `json:"lag_seconds"`
	// Counters, since the core started.
	Batches   int64 `json:"batches"`
	Records   int64 `json:"records"`
	Throttled int64 `json:"throttled"` // 429 and 503 answers honoured
	Halvings  int64 `json:"halvings"`  // 413 answers that halved the batch
	Retries   int64 `json:"retries"`   // failed attempts that were tried again
	Refusals  int64 `json:"refusals"`  // answers that stopped the sender
	// LastSuccess is when the receiver last acknowledged a batch (RFC 3339), empty before the first.
	LastSuccess string `json:"last_success,omitempty"`
	// LastError is the last failure, in words that name no token and no record content.
	LastError string `json:"last_error,omitempty"`
	// StoppedCode and StoppedMessage say why the sender stopped (State stopped).
	StoppedCode    string `json:"stopped_code,omitempty"`
	StoppedMessage string `json:"stopped_message,omitempty"`
}

// Sender mirrors the chain. Build it with New and run it with Run (or drive it with Step).
type Sender struct {
	cfg  Config
	opt  Options
	http *http.Client
	log  *slog.Logger
	clk  func() time.Time
	lim  syncverify.Limits

	mu sync.Mutex // guards st
	st Status

	// The rest belongs to whoever calls Step (one goroutine).
	known       bool                    // head is the receiver's, checked against the local chain
	head        syncverify.Head         // what the receiver holds
	acc         *syncverify.Accumulator // the tree over the first head.Count records (checkpoint binding)
	cap         int                     // records per batch right now (halved by a 413)
	maxBody     int
	failures    int       // consecutive failed attempts
	gaps        int       // consecutive 409 gap answers
	behindSince time.Time // when the receiver first fell behind and has not caught up
	cpSent      int64     // size of the last checkpoint sent alone (BindingNone)
}

// New checks cfg and returns the sender.
func New(cfg Config, opt Options) (*Sender, error) {
	cfg, err := cfg.Resolved()
	if err != nil {
		return nil, err
	}
	if opt.Chain == nil {
		return nil, errors.New("syncsend: no chain to read")
	}
	if cfg.Binding == BindingCheckpoint && opt.Ledger == nil {
		return nil, errors.New("syncsend: binding checkpoint needs the evidence ledger (a checkpoint stream is bound by the log's signed checkpoint); turn the ledger on, or register the stream with binding none")
	}
	if opt.HTTPClient == nil {
		opt.HTTPClient = &http.Client{}
	}
	hc := *opt.HTTPClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // the token goes nowhere else
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	s := &Sender{cfg: cfg, opt: opt, http: &hc, log: opt.Log, clk: opt.Clock, cap: cfg.MaxRecords, maxBody: cfg.MaxBody,
		lim: syncverify.Limits{MaxRecords: cfg.MaxRecords, MaxRecordBytes: cfg.MaxRecordBytes}.Defaulted()}
	s.st = Status{Enabled: true, Stream: cfg.Stream, Binding: cfg.Binding, State: StateSending}
	return s, nil
}

// streamID is the schema's stream id (contract/sync.schema.json, $defs.streamId).
var streamID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Resolved returns cfg with its defaults and the refusal of anything unsafe or silly.
func (c Config) Resolved() (Config, error) {
	if c.Binding == "" {
		c.Binding = BindingCheckpoint
	}
	if c.Binding != BindingCheckpoint && c.Binding != BindingNone {
		return c, fmt.Errorf("syncsend: binding is %s or %s, not %q", BindingCheckpoint, BindingNone, c.Binding)
	}
	if !streamID.MatchString(c.Stream) {
		return c, errors.New("syncsend: the stream is a short token of letters, digits, dot, underscore and hyphen (at most 64)")
	}
	u, err := url.Parse(c.URL)
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(c.URL, "#"):
		return c, errors.New("syncsend: the URL is the receiver's base URL, with a host and no credentials, query or fragment")
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return c, errors.New("syncsend: the URL is https (http only on a loopback address): the token goes over it")
	}
	c.URL = strings.TrimRight(c.URL, "/")
	if c.TokenFile == "" {
		c.TokenFile = DefaultTokenFile
	}
	if c.MaxRecords == 0 {
		c.MaxRecords = DefaultMaxRecords
	}
	if c.MaxRecords < 1 || c.MaxRecords > syncverify.CeilingMaxRecords {
		return c, fmt.Errorf("syncsend: records per batch is 1 to %d", syncverify.CeilingMaxRecords)
	}
	if c.MaxRecordBytes == 0 {
		c.MaxRecordBytes = syncverify.CeilingMaxRecordBytes // the most any receiver accepts; a smaller receiver refuses what it cannot take
	}
	if c.MaxRecordBytes < 1 || c.MaxRecordBytes > syncverify.CeilingMaxRecordBytes {
		return c, fmt.Errorf("syncsend: the record limit is 1 to %d bytes", syncverify.CeilingMaxRecordBytes)
	}
	if c.MaxBody == 0 {
		c.MaxBody = DefaultMaxBody
	}
	if c.MaxBody < 64<<10 || c.MaxBody > CeilingMaxBody {
		return c, fmt.Errorf("syncsend: the body limit is 65536 to %d bytes", CeilingMaxBody)
	}
	if c.Interval == 0 {
		c.Interval = DefaultInterval
	}
	if c.Interval < time.Second || c.Interval > time.Hour {
		return c, errors.New("syncsend: the interval is 1s to 1h")
	}
	if c.MaxBackoff == 0 {
		c.MaxBackoff = DefaultMaxBackoff
	}
	if c.MaxBackoff < time.Second || c.MaxBackoff > 6*time.Hour {
		return c, errors.New("syncsend: the maximum back-off is 1s to 6h")
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Timeout < time.Second || c.Timeout > 10*time.Minute {
		return c, errors.New("syncsend: the request timeout is 1s to 10m")
	}
	return c, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Status is the sender now.
func (s *Sender) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if !s.behindSince.IsZero() && st.LagRecords > 0 {
		st.LagSeconds = int64(s.clk().Sub(s.behindSince) / time.Second)
	}
	return st
}

func (s *Sender) update(fn func(*Status)) {
	s.mu.Lock()
	fn(&s.st)
	s.mu.Unlock()
}

// Run sends until ctx ends or the sender stops on a refusal.
func (s *Sender) Run(ctx context.Context) {
	for {
		delay, done := s.Step(ctx)
		if done {
			return
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// act is what a round of work says to Step.
type act int

const (
	actMore act = iota // progress: go on at once
	actIdle            // caught up: wait Interval
	actWait            // a failure to retry after the delay
	actStop            // refused: stop
)

type outcome struct {
	act   act
	delay time.Duration
}

// Step sends until the receiver holds all it may, or a request fails. It returns how long to wait before the next Step, and
// done when the sender has stopped for good (a refusal) or ctx ended. It is for one goroutine at a time.
func (s *Sender) Step(ctx context.Context) (delay time.Duration, done bool) {
	for {
		if ctx.Err() != nil {
			return 0, true
		}
		if s.halted() {
			s.stop(CodeChainSuspect, "a witness cosigned records this chain does not hold: nothing more is sent")
			return 0, true
		}
		var o outcome
		if !s.known {
			o = s.resume(ctx)
		} else {
			o = s.sendBatch(ctx)
		}
		switch o.act {
		case actMore:
			continue
		case actIdle:
			return s.cfg.Interval, false
		case actWait:
			if s.halted() {
				continue // it stops now, not after the delay
			}
			return o.delay, false
		default:
			return 0, true
		}
	}
}

// CodeChainSuspect is the stop code after a witness's finding (Options.Halted).
const CodeChainSuspect = "chain-suspect"

func (s *Sender) halted() bool { return s.opt.Halted != nil && s.opt.Halted() }

// fail records a failure a retry can mend and returns the delay to wait: retryAfter if the receiver gave one, else
// 1s * 2^(n-1) capped at MaxBackoff.
func (s *Sender) fail(msg string, retryAfter time.Duration) outcome {
	s.failures++
	d := retryAfter
	if d <= 0 {
		d = time.Second
		for i := 1; i < s.failures && d < s.cfg.MaxBackoff; i++ {
			d *= 2
		}
		d = min(d, s.cfg.MaxBackoff)
	}
	s.update(func(st *Status) { st.State, st.LastError = StateBackoff, msg; st.Retries++ })
	s.log.Warn("sync: the sender will retry", "error", msg, "after", d.String())
	return outcome{act: actWait, delay: d}
}

// stop records a refusal the sender cannot mend and ends it.
func (s *Sender) stop(code, msg string) outcome {
	s.update(func(st *Status) {
		st.State, st.StoppedCode, st.StoppedMessage, st.LastError = StateStopped, code, msg, code+": "+msg
		st.Refusals++
	})
	s.log.Error("sync: the sender stopped", "code", code, "reason", msg)
	return outcome{act: actStop}
}

// token reads the bearer token, fresh, from the file.
func (s *Sender) token() (string, error) {
	raw, err := os.ReadFile(s.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("reading the token file: %w", errors.Unwrap(err))
	}
	t := strings.TrimSpace(string(raw))
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("the token file holds no token")
	}
	return t, nil
}

// answer is one HTTP answer.
type answer struct {
	status     int
	retryAfter time.Duration
	body       []byte
}

// apiError is the body of a non-200 answer (docs/sync.md, Errors).
type apiError struct {
	Error      string           `json:"error"`
	Code       string           `json:"code"`
	RetryAfter int64            `json:"retry_after"`
	MaxBody    int              `json:"max_body"`
	Head       *syncverify.Head `json:"head"`
}

func (a answer) apiError() apiError {
	var e apiError
	_ = json.Unmarshal(a.body, &e)
	e.Code = knownCode(e.Code)
	return e
}

// knownCode is code if it is in the protocol's vocabulary, else "": a receiver's text never becomes the sender's status.
func knownCode(code string) string {
	if slices.Contains(syncverify.Codes, code) {
		return code
	}
	return ""
}

// do sends one request. A failure to read the token or to reach the receiver is err (retryable); any HTTP answer is an
// answer.
func (s *Sender) do(ctx context.Context, method, path string, body []byte) (answer, error) {
	tok, err := s.token()
	if err != nil {
		return answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.cfg.URL+path, rd)
	if err != nil {
		return answer{}, errors.New("the request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.halted() { // a finding made while the batch was built: Step stops the sender
		return answer{}, errors.New("a witness made a finding: the request was not sent")
	}
	resp, err := s.http.Do(req)
	if err != nil {
		// The cause names the receiver's address; /readyz is read without authentication, so only a class of failure
		// reaches the status. The detail stays in the log.
		s.log.Debug("sync: request failed", "error", err.Error())
		return answer{}, errors.New("the receiver could not be reached (" + reachClass(err) + ")")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return answer{}, errors.New("the receiver's answer could not be read (" + reachClass(err) + ")")
	}
	a := answer{status: resp.StatusCode, body: b}
	if v := resp.Header.Get("Retry-After"); v != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			a.retryAfter = seconds(n)
		}
	}
	if a.retryAfter == 0 && (a.status == http.StatusTooManyRequests || a.status == http.StatusServiceUnavailable) {
		a.retryAfter = seconds(a.apiError().RetryAfter)
	}
	return a, nil
}

// reachClass names why a request failed without the address it failed against.
func reachClass(err error) string {
	var ne net.Error
	var cv *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timed out"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(err, &cv):
		return "certificate not trusted"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET):
		return "connection closed"
	}
	return "connection failed"
}

// internal fails a round for a cause that is not the receiver's (the chain, the ledger): the status says what failed, the log says why.
func (s *Sender) internal(public string, err error) outcome {
	s.log.Warn("sync: "+public, "error", err.Error())
	return s.fail(public, 0)
}

// transient says whether a status is one a retry can mend, which a refusal is not.
func transient(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || status == http.StatusUnauthorized ||
		status >= 500
}

// cursorFallback is the cursor when the receiver cannot be asked. It is a hint, and only a stream with no binding may send
// from it (a replayed overlap is skipped by the receiver). A checkpoint stream never sends a batch that may start behind the
// receiver's held head: the receiver binds a batch by the root of its first N records, and a stale cursor would make that
// the wrong prefix, so it waits for a successful stream read (and for any Retry-After on it).
func (s *Sender) cursorFallback() (syncverify.Head, bool) {
	if s.cfg.Binding != BindingNone {
		return syncverify.Head{}, false
	}
	return s.readCursor()
}

// resume learns where the receiver is (GET /v1/sync/streams/{id}), or falls back to the cursor when it cannot be asked.
func (s *Sender) resume(ctx context.Context) outcome {
	a, err := s.do(ctx, http.MethodGet, "/v1/sync/streams/"+url.PathEscape(s.cfg.Stream), nil)
	switch {
	case err != nil:
		if h, ok := s.cursorFallback(); ok {
			s.log.Warn("sync: the receiver cannot be asked; resuming from the cursor", "error", err.Error())
			return s.adopt(ctx, h)
		}
		return s.fail(err.Error(), 0) // do's errors name a class of failure, never an address
	case a.status == http.StatusOK:
		var st struct {
			Stream        string          `json:"stream"`
			Head          syncverify.Head `json:"head"`
			AttestedCount int64           `json:"attested_count"`
		}
		if err := json.Unmarshal(a.body, &st); err != nil || st.Stream != s.cfg.Stream || st.Head.Count < 0 || !syncverify.IsHash(st.Head.Hash) ||
			(st.Head.Count == 0) != (st.Head.Hash == syncverify.Genesis) {
			return s.fail("the receiver's stream state is not what the protocol says", 0)
		}
		s.update(func(x *Status) { x.Attested = s.clampAttested(st.AttestedCount, st.Head.Count) })
		return s.adopt(ctx, st.Head)
	case transient(a.status):
		// A receiver that said how long to wait is waited for: the cursor is the fallback for one that cannot answer, not a
		// way past a Retry-After.
		if h, ok := s.cursorFallback(); ok && a.status != http.StatusUnauthorized && a.retryAfter == 0 {
			s.log.Warn("sync: the receiver cannot answer; resuming from the cursor", "status", a.status)
			return s.adopt(ctx, h)
		}
		return s.fail(fmt.Sprintf("the receiver answered %d to the stream read", a.status), a.retryAfter)
	default:
		e := a.apiError()
		code := e.Code
		if code == "" {
			code = "refused-" + strconv.Itoa(a.status)
		}
		return s.stop(code, fmt.Sprintf("the stream read was refused with %d", a.status))
	}
}

// adopt takes h as the receiver's head after checking it against the local chain: the receiver cannot hold more than this
// core wrote, and the record at its head must be the one this chain has there. A head that is not on this chain is a fork,
// and the sender stops rather than send a continuation of another chain.
func (s *Sender) adopt(ctx context.Context, h syncverify.Head) outcome {
	if h.Count < 0 || !syncverify.IsHash(h.Hash) {
		return s.stop(CodeBadAnswer, "the receiver's head is not a head")
	}
	seq, _, err := s.opt.Chain.Head(ctx)
	if err != nil {
		return s.internal("the chain could not be read", err)
	}
	local := seq + 1
	if h.Count > local {
		return s.stop(syncverify.CodeFork, fmt.Sprintf("the receiver holds %d records of this stream and this chain holds %d", h.Count, local))
	}
	var acc *syncverify.Accumulator
	if s.cfg.Binding == BindingCheckpoint {
		acc, err = syncverify.NewAccumulator(syncverify.Frontier{})
		if err != nil {
			return s.internal("the Merkle accumulator could not be started", err)
		}
	}
	last := syncverify.Genesis
	for from := int64(0); from < h.Count; {
		if acc == nil && h.Count-from > 1 {
			from = h.Count - 1 // nothing to accumulate: read the one record at the head
		}
		recs, err := s.opt.Chain.Records(ctx, from, int(min(h.Count-from, 500)))
		if err != nil || len(recs) == 0 {
			return s.fail("the chain could not be read at record "+strconv.FormatInt(from, 10), 0)
		}
		for _, r := range recs {
			hash, _ := r["hash"].(string)
			if acc != nil {
				if err := acc.Add(hash); err != nil {
					return s.stop("chain-broken", fmt.Sprintf("record %d has no hash the tree can hold", from))
				}
			}
			last = hash
			from++
			if from >= h.Count {
				break
			}
		}
	}
	if last != h.Hash {
		return s.stop(syncverify.CodeFork, fmt.Sprintf("the receiver's record %d is not the one this chain holds", h.Count-1))
	}
	s.head, s.acc, s.known, s.gaps = h, acc, true, 0
	s.update(func(st *Status) { st.Chain, st.Sent, st.LagRecords = local, h.Count, local-h.Count })
	return outcome{act: actMore}
}

// stopSelfCheck stops the sender on a refusal of its own check, which is never a thing to retry.
func (s *Sender) stopSelfCheck(f *syncverify.Failure) outcome {
	msg := "the sender's own check of the batch refused it, so nothing was sent: " + f.Message
	if f.Code == syncverify.CodeInvalidRecord {
		msg += fmt.Sprintf(" (the sender's record limit is %d bytes: CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES, at most %d, and the receiver's must be as large)",
			s.lim.MaxRecordBytes, syncverify.CeilingMaxRecordBytes)
	}
	return s.stop(f.Code, msg)
}

// CodeBadAnswer is the stop code for an answer whose numbers cannot be true (outside the batch, negative, past the chain).
const CodeBadAnswer = "bad-receiver-answer"

// clampAttested bounds a receiver-reported attested count to what it can be: from 0 to the records it holds.
func (s *Sender) clampAttested(n, held int64) int64 { return max(0, min(n, held)) }

// seconds is a receiver-supplied number of seconds as a wait: negative is none, and a huge one is the cap, without the
// multiplication that would overflow.
func seconds(n int64) time.Duration {
	if n <= 0 {
		return 0
	}
	if n >= int64(maxRetryAfter/time.Second) {
		return maxRetryAfter
	}
	return time.Duration(n) * time.Second
}

// forgetHead drops what the sender believes the receiver holds, so the next round asks the receiver.
func (s *Sender) forgetHead() { s.known, s.acc = false, nil }

// batchRequest is POST /v1/sync/records.
type batchRequest struct {
	Stream     string            `json:"stream"`
	From       int64             `json:"from"`
	PrevHash   string            `json:"prev_hash"`
	Records    []json.RawMessage `json:"records"`
	Checkpoint *batchCheckpoint  `json:"checkpoint,omitempty"`
}

type batchCheckpoint struct {
	Note             string   `json:"note"`
	ConsistencyProof []string `json:"consistency_proof"`
}

func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// sendBatch sends the next batch, or says the receiver is caught up.
func (s *Sender) sendBatch(ctx context.Context) outcome {
	seq, _, err := s.opt.Chain.Head(ctx)
	if err != nil {
		return s.internal("the chain could not be read", err)
	}
	local := seq + 1
	limit := local // the end of what may be sent: the chain, or for a checkpoint stream its latest signed checkpoint
	if s.cfg.Binding == BindingCheckpoint {
		cp, ok, err := s.opt.Ledger.Latest(ctx)
		if err != nil {
			return s.internal("the ledger's latest checkpoint could not be read", err)
		}
		if !ok {
			limit = 0
		} else if cp.Size > local {
			return s.fail(fmt.Sprintf("the ledger holds %d records and the chain %d", cp.Size, local), 0)
		} else {
			limit = cp.Size
		}
	}
	s.noteLag(local)
	if s.head.Count >= limit {
		return s.caughtUp(ctx, local)
	}
	n := int(min(int64(s.cap), limit-s.head.Count))
	recs, err := s.opt.Chain.Records(ctx, s.head.Count, n)
	if err != nil || len(recs) != n {
		return s.internal("the chain could not be read at record "+strconv.FormatInt(s.head.Count, 10), errors.Join(err, fmt.Errorf("%d of %d records", len(recs), n)))
	}
	// Fill the batch by bytes: the records, then room for the checkpoint and proof.
	reserve := 1024 + syncverify.DefaultMaxNoteBytes + 128*68
	raws := make([]json.RawMessage, 0, n)
	var used int
	for _, r := range recs {
		c, err := canon.Canonical(r)
		if err != nil {
			return s.stop(syncverify.CodeInvalidRecord, "a record of this chain is not canonicalizable")
		}
		// The estimate trims a batch, never the first record: one record is built into a request and the exact encoded
		// size decides whether it fits (below).
		if len(raws) > 0 && used+len(c)+1+reserve > s.maxBody {
			break
		}
		raws = append(raws, c)
		used += len(c) + 1
	}
	recs = recs[:len(raws)]
	end := s.head.Count + int64(len(raws))

	req := batchRequest{Stream: s.cfg.Stream, From: s.head.Count, PrevHash: s.head.Hash, Records: raws}
	lastHash, _ := recs[len(recs)-1]["hash"].(string)

	// The self-check: the receiver's own verifier, on what is about to leave.
	parsed := make([]map[string]any, len(raws))
	for i, raw := range raws {
		m, f := syncverify.ParseRecord(i, raw, s.lim)
		if f != nil {
			return s.stopSelfCheck(f)
		}
		parsed[i] = m
	}
	if _, f := syncverify.VerifyBatch(s.head, syncverify.Batch{From: s.head.Count, PrevHash: s.head.Hash, Records: parsed}, nil, s.lim); f != nil {
		return s.stopSelfCheck(f)
	}
	if s.cfg.Binding == BindingCheckpoint {
		c, err := s.opt.Ledger.ConsistencyTo(ctx, end)
		if err != nil {
			return s.internal("the consistency proof could not be built", err)
		}
		if c.Checkpoint.Size > local {
			return s.fail(fmt.Sprintf("the ledger holds %d records and the chain %d", c.Checkpoint.Size, local), 0)
		}
		hashes := make([]string, len(recs))
		for i, r := range recs {
			hashes[i], _ = r["hash"].(string)
		}
		cp := syncverify.Checkpoint{Origin: c.Checkpoint.Origin, Size: c.Checkpoint.Size, Root: c.Checkpoint.Root, Note: c.Checkpoint.Note}
		if _, f := syncverify.VerifyBinding(s.acc, hashes, cp, c.Hashes); f != nil {
			return s.stopSelfCheck(f)
		}
		proof := make([]string, len(c.Hashes))
		for i, h := range c.Hashes {
			proof[i] = hex.EncodeToString(h)
		}
		req.Checkpoint = &batchCheckpoint{Note: string(c.Checkpoint.Note), ConsistencyProof: proof}
	}
	body, err := encode(req)
	if err != nil {
		return s.stop(syncverify.CodeInvalidRecord, "the batch could not be encoded")
	}
	if len(body) > s.maxBody {
		if len(raws) == 1 {
			return s.stop(syncverify.CodeTooLarge, fmt.Sprintf("record %d alone does not fit the %d byte request limit", s.head.Count, s.maxBody))
		}
		s.cap = len(raws) / 2
		return outcome{act: actMore}
	}

	a, err := s.do(ctx, http.MethodPost, "/v1/sync/records", body)
	if err != nil {
		// The batch may have been committed and only its answer lost: the head is no longer known. The next attempt reads
		// the receiver's head first and never resends from the old one.
		s.forgetHead()
		return s.fail(err.Error(), 0)
	}
	switch {
	case a.status == http.StatusOK:
		return s.acked(ctx, a, end, lastHash, hashesOf(recs), len(raws))
	case a.status == http.StatusTooManyRequests || a.status == http.StatusServiceUnavailable:
		s.update(func(st *Status) { st.Throttled++ })
		return s.fail(fmt.Sprintf("the receiver answered %d", a.status), a.retryAfter)
	case a.status == http.StatusRequestEntityTooLarge:
		e := a.apiError()
		if e.MaxBody >= 64<<10 && e.MaxBody < s.maxBody {
			s.maxBody = e.MaxBody
		}
		if len(raws) == 1 {
			return s.stop(syncverify.CodeTooLarge, fmt.Sprintf("record %d alone is over the receiver's request limit", s.head.Count))
		}
		s.cap = max(1, len(raws)/2)
		s.update(func(st *Status) { st.Halvings++ })
		return outcome{act: actMore}
	case a.status == http.StatusConflict && a.apiError().Code == syncverify.CodeGap:
		return s.rewind(ctx, a.apiError())
	case transient(a.status):
		if a.status != http.StatusTooManyRequests { // a 5xx or 408 does not say the batch was not committed
			s.forgetHead()
		}
		return s.fail(fmt.Sprintf("the receiver answered %d", a.status), a.retryAfter)
	default:
		e := a.apiError()
		code := e.Code
		if code == "" {
			code = "refused-" + strconv.Itoa(a.status)
		}
		return s.stop(code, fmt.Sprintf("the batch from %d was refused with %d", s.head.Count, a.status))
	}
}

func hashesOf(recs []store.Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i], _ = r["hash"].(string)
	}
	return out
}

// acked takes the receiver's 200 and moves the head.
func (s *Sender) acked(ctx context.Context, a answer, end int64, lastHash string, hashes []string, sent int) outcome {
	var r struct {
		Stream        string          `json:"stream"`
		Accepted      int             `json:"accepted"`
		Skipped       int             `json:"skipped"`
		Head          syncverify.Head `json:"head"`
		AttestedCount int64           `json:"attested_count"`
		Stopped       *struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			Retryable bool   `json:"retryable"`
		} `json:"stopped"`
	}
	if err := json.Unmarshal(a.body, &r); err != nil || r.Stream != s.cfg.Stream {
		return s.fail("the receiver's answer is not what the protocol says", 0)
	}
	if r.Stopped != nil {
		// Only a stream with no binding keeps a valid prefix; a checkpoint batch is all or nothing, so a partial answer to one
		// is not trusted and the head is read again.
		if s.cfg.Binding != BindingNone {
			s.forgetHead()
			return s.fail("the receiver answered a checkpoint batch with a partial result", 0)
		}
		// The count is checked before any arithmetic or index: a receiver may send any integer. It can hold nothing of this
		// batch (the head is unchanged) or a prefix of it, and nothing else.
		if r.Head.Count < s.head.Count || r.Head.Count > end {
			return s.stop(CodeBadAnswer, "the receiver's head after a partial batch is outside the batch")
		}
		if k := r.Head.Count - s.head.Count; k > 0 {
			// The head is the sender's own record there, or it is not taken.
			if r.Head.Hash != hashes[k-1] {
				return s.stop(syncverify.CodeFork, "the receiver's head after a partial batch is not this chain's record")
			}
			s.moveHead(r.Head, nil, s.clampAttested(r.AttestedCount, r.Head.Count), int(k))
		}
		// The receiver's words stay out of the status and the log: its code, if it is one of the protocol's, and ours.
		code := knownCode(r.Stopped.Code)
		if code == "" {
			code = "refused"
		}
		if r.Stopped.Retryable {
			return s.fail("the receiver stopped the batch ("+code+")", a.retryAfter)
		}
		return s.stop(code, "the receiver stopped the batch at one of its records")
	}
	if r.Head.Count > end {
		// A receiver that already held records past this batch (a replay from a cursor) skips the overlap and answers its
		// own head: take it, once it is checked against this chain.
		if !syncverify.IsHash(r.Head.Hash) {
			return s.fail("the receiver's answer is not what the protocol says", 0)
		}
		o := s.adopt(ctx, r.Head)
		if o.act == actMore {
			s.writeCursor(r.Head)
			s.update(func(st *Status) {
				st.Attested, st.LastSuccess, st.LastError = s.clampAttested(r.AttestedCount, r.Head.Count), s.clk().UTC().Format(time.RFC3339), ""
			})
		}
		return o
	}
	if r.Head.Count != end || r.Head.Hash != lastHash {
		return s.stop(syncverify.CodeFork, fmt.Sprintf("the receiver's head after the batch is %d records, not the %d sent", r.Head.Count, end))
	}
	s.moveHead(r.Head, hashes, s.clampAttested(r.AttestedCount, r.Head.Count), sent)
	return outcome{act: actMore}
}

// moveHead advances the head over the records the receiver now holds. hashes are those records' hashes, nil when the
// receiver kept only a prefix (the tree is then rebuilt on the next resume).
func (s *Sender) moveHead(h syncverify.Head, hashes []string, attested int64, sent int) {
	if hashes == nil {
		s.known, s.acc = false, nil // read the receiver's head again, rebuild the tree from the chain
	} else {
		for _, x := range hashes {
			if s.acc != nil {
				_ = s.acc.Add(x)
			}
		}
	}
	s.head, s.failures, s.gaps = h, 0, 0
	s.cap = min(s.cfg.MaxRecords, max(s.cap, 1)*2) // after a halving, grow back
	s.writeCursor(h)
	now := s.clk().UTC()
	s.update(func(st *Status) {
		st.Batches++
		st.Records += int64(sent)
		st.Sent, st.Attested, st.LastSuccess, st.LastError = h.Count, attested, now.Format(time.RFC3339), ""
		st.State = StateSending
	})
}

// rewind answers a 409 gap: the receiver says what it holds, and the sender goes back to it (after the same check as at
// the start).
func (s *Sender) rewind(ctx context.Context, e apiError) outcome {
	s.gaps++
	if s.gaps > 3 || e.Head == nil || e.Head.Count < 0 || !syncverify.IsHash(e.Head.Hash) {
		// Start over: ask the receiver where it is after the wait, instead of sending from the same stale head.
		s.known, s.acc, s.gaps = false, nil, 0
		return s.fail("the receiver keeps answering gap", 0)
	}
	s.log.Warn("sync: the receiver holds less than the sender thought; rewinding", "held", e.Head.Count)
	gaps := s.gaps
	o := s.adopt(ctx, *e.Head)
	s.gaps = gaps
	return o
}

// noteLag records how far behind the receiver is.
func (s *Sender) noteLag(local int64) {
	s.mu.Lock() // behindSince is read by Status, from the /readyz handler: it and the counts change together
	defer s.mu.Unlock()
	lag := local - s.head.Count
	if lag > 0 && s.behindSince.IsZero() {
		s.behindSince = s.clk()
	}
	if lag <= 0 {
		s.behindSince = time.Time{}
	}
	s.st.Chain, s.st.Sent, s.st.LagRecords = local, s.head.Count, max(lag, 0)
}

// caughtUp is the end of a pass: the receiver holds all the sender may send. A stream with no binding is also given the
// ledger's latest checkpoint, when it covers records the receiver holds, so the receiver can attest them.
func (s *Sender) caughtUp(ctx context.Context, local int64) outcome {
	if s.cfg.Binding == BindingNone && s.opt.Ledger != nil {
		if o, sent := s.sendCheckpoint(ctx); sent && o.act != actIdle {
			return o
		}
	}
	state := StateCurrent
	if s.head.Count < local {
		state = StateWaitingCheckpoint
	}
	s.update(func(st *Status) {
		st.State = state
		if state == StateCurrent {
			st.LastError = ""
		}
	})
	s.failures = 0
	return outcome{act: actIdle}
}

// sendCheckpoint posts the ledger's latest checkpoint alone (POST /v1/sync/checkpoints) when it is larger than the last one
// sent and no larger than what the receiver holds. sent is whether a request was made.
func (s *Sender) sendCheckpoint(ctx context.Context) (outcome, bool) {
	cp, ok, err := s.opt.Ledger.Latest(ctx)
	if err != nil || !ok || cp.Size <= s.cpSent || cp.Size > s.head.Count {
		return outcome{act: actIdle}, false
	}
	body, err := encode(map[string]string{"stream": s.cfg.Stream, "note": string(cp.Note)})
	if err != nil {
		return outcome{act: actIdle}, false
	}
	a, err := s.do(ctx, http.MethodPost, "/v1/sync/checkpoints", body)
	switch {
	case err != nil:
		return s.fail(err.Error(), 0), true
	case a.status == http.StatusOK:
		s.cpSent = cp.Size
		var r struct {
			AttestedCount int64 `json:"attested_count"`
		}
		if json.Unmarshal(a.body, &r) == nil { // a 200 is committed either way; only a readable count is reported
			s.update(func(st *Status) { st.Attested = s.clampAttested(r.AttestedCount, s.head.Count) })
		}
		return outcome{act: actIdle}, true
	case a.status == http.StatusConflict && a.apiError().Code == syncverify.CodeAheadOfRecords:
		// The receiver holds fewer records than the sender thought (restored from an older copy): take its head, check it
		// against the chain, and send what it lacks before the checkpoint is tried again.
		h := a.apiError().Head
		if h == nil || h.Count < 0 || h.Count >= cp.Size || !syncverify.IsHash(h.Hash) {
			return s.fail("the receiver's ahead-of-records answer has no head below the checkpoint", 0), true
		}
		return s.adopt(ctx, *h), true
	case a.status == http.StatusConflict && a.apiError().Code == syncverify.CodeCheckpointStale:
		s.cpSent = cp.Size
		return outcome{act: actIdle}, true
	case a.status == http.StatusTooManyRequests || transient(a.status):
		return s.fail(fmt.Sprintf("the receiver answered %d to the checkpoint", a.status), a.retryAfter), true
	default:
		code := a.apiError().Code
		if code == "" {
			code = "refused-" + strconv.Itoa(a.status)
		}
		return s.stop(code, fmt.Sprintf("the checkpoint was refused with %d", a.status)), true
	}
}

// cursor is the file CursorFile holds.
type cursor struct {
	Stream string `json:"stream"`
	Count  int64  `json:"count"`
	Hash   string `json:"hash"`
}

func (s *Sender) readCursor() (syncverify.Head, bool) {
	if s.cfg.CursorFile == "" {
		return syncverify.Head{}, false
	}
	raw, err := os.ReadFile(s.cfg.CursorFile)
	if err != nil {
		return syncverify.Head{}, false
	}
	var c cursor
	if json.Unmarshal(raw, &c) != nil || c.Stream != s.cfg.Stream || c.Count < 0 || !syncverify.IsHash(c.Hash) ||
		(c.Count == 0) != (c.Hash == syncverify.Genesis) {
		return syncverify.Head{}, false
	}
	return syncverify.Head{Count: c.Count, Hash: c.Hash}, true
}

// writeCursor keeps h, atomically. A cursor that cannot be written costs nothing but the fallback.
func (s *Sender) writeCursor(h syncverify.Head) {
	if s.cfg.CursorFile == "" {
		return
	}
	raw, _ := json.Marshal(cursor{Stream: s.cfg.Stream, Count: h.Count, Hash: h.Hash})
	dir := filepath.Dir(s.cfg.CursorFile)
	f, err := os.CreateTemp(dir, ".sync-cursor-*")
	if err != nil {
		s.log.Warn("sync: the cursor could not be written", "error", errors.Unwrap(err))
		return
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(raw)
	if cerr := f.Close(); werr != nil || cerr != nil { // always closed, even when the write failed
		s.log.Warn("sync: the cursor could not be written")
		return
	}
	if err := os.Rename(f.Name(), s.cfg.CursorFile); err != nil {
		s.log.Warn("sync: the cursor could not be written")
	}
}
