package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// SyncEntriesPath is POST /v1/sync/entries (docs/sync.md, C-24): the route a registered appender records batches of
// claimed audit.event entries on. It exists only when the receiver is on (Options.SyncReceive); off, it is a 404 like any
// path the core does not serve. It is described by contract/sync.schema.json, not by the core's route table, because it
// is not always there.
const SyncEntriesPath = "/v1/sync/entries"

// ToolSyncRefused is the record the core writes when an authenticated appender's request is refused (docs/sync.md, What a
// refusal records): at most one per (provider, code) per refusal interval, counting the repeats it left out in the next.
const ToolSyncRefused = "sync.refused"

// syncRefusedVerified: who sent the request (the authenticated principal), when, and what the core itself found. The
// reason is the core's own words, never the entry's content.
var syncRefusedVerified = union(evidence.ProviderVerified, "ts", "tool", "principal", "sync")

// SyncEntriesRequest is POST /v1/sync/entries's body: the envelope is decoded strictly, each entry on its own
// (syncverify.ParseEntry), so an entry's unknown field is an entry-level refusal and never a batch-wide 400.
type SyncEntriesRequest struct {
	Provider string            `json:"provider"`
	Entries  []json.RawMessage `json:"entries"`
}

// SyncAcked is one acked entry: its place in the request and the record it is (or already was) in the chain.
type SyncAcked struct {
	Index     int    `json:"index"`
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	Duplicate bool   `json:"duplicate"`
}

// SyncStopped is the first entry that was not acked; nothing after it was stored.
type SyncStopped struct {
	Index     int    `json:"index"`
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
	Message   string `json:"message"`
}

// SyncHead is the chain's head after the batch.
type SyncHead struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// SyncEntriesResponse is the 200 of POST /v1/sync/entries.
type SyncEntriesResponse struct {
	Acked     int          `json:"acked"`
	Entries   []SyncAcked  `json:"entries"`
	Stopped   *SyncStopped `json:"stopped"`
	Head      SyncHead     `json:"head"`
	Assurance string       `json:"assurance"`
}

// syncError is the body of a batch-level refusal (the schema's error).
type syncError struct {
	Error      string `json:"error"`
	Code       string `json:"code,omitempty"`
	RetryAfter *int   `json:"retry_after,omitempty"`
	MaxBody    int    `json:"max_body,omitempty"`
	// Head is the stream's held head on a 409 gap, fork or ahead-of-records, so the sender can rewind. Index and Seq name
	// the record a refusal of a mirror batch is about.
	Head  *SyncStreamHead `json:"head,omitempty"`
	Index *int            `json:"index,omitempty"`
	Seq   *int64          `json:"seq,omitempty"`
}

// syncReceiver is the receiver's state: its resolved settings, limiter, counters and the refusal records it has written.
type syncReceiver struct {
	cfg     syncrecv.Config
	limiter *syncrecv.Limiter
	stats   *syncrecv.Stats

	refMu   sync.Mutex
	refused map[string]*refusalState

	witness *witnessCache // C-25a: which stored notes were re-verified against the witness keys
}

// refusalState is the last time a (provider, code) wrote a sync.refused record and how many it left out since.
type refusalState struct {
	last       time.Time
	suppressed int
}

func newSyncReceiver(cfg syncrecv.Config) (*syncReceiver, error) {
	cfg, err := cfg.Resolved()
	if err != nil {
		return nil, err
	}
	return &syncReceiver{cfg: cfg, limiter: syncrecv.NewLimiter(cfg), stats: syncrecv.NewStats(cfg.MaxQueue),
		refused: map[string]*refusalState{}, witness: newWitnessCache()}, nil
}

// appenders are the registered providers the principal matches that may append (route and kind).
func (s *Server) appenders(principal string) []*Provider {
	var out []*Provider
	for i := range s.opt.Providers {
		if p := &s.opt.Providers[i]; p.mayAppend() && p.matches(principal) {
			out = append(out, p)
		}
	}
	return out
}

func syncFail(w http.ResponseWriter, status int, e syncError) {
	w.Header().Set("Cache-Control", "no-store")
	if e.RetryAfter != nil {
		w.Header().Set("Retry-After", strconv.Itoa(*e.RetryAfter))
	}
	writeJSON(w, status, e)
}

func retryIn(n int) *int { return &n }

// syncEntries is POST /v1/sync/entries. The order is the contract's: the caller is authenticated (the middleware, 401), is
// a registered appender (403, nothing spent and nothing written), is within its rate and the writer queue (429, nothing
// stored), sends JSON within the body limit (415, 413), a well-formed envelope (400) naming a provider it may act as (403),
// and then each entry is checked in order; the longest valid prefix is appended in one transaction.
func (s *Server) syncEntries(w http.ResponseWriter, r *http.Request) {
	rcv := s.sync
	st := &rcv.stats.Entries
	p, ok := authn.From(r.Context())
	if !ok { // the middleware refuses a request with no token first; the access log counts that
		syncFail(w, http.StatusUnauthorized, syncError{Error: "a bearer token is required"})
		return
	}
	cands := s.appenders(p.ID)
	if len(cands) == 0 {
		st.Count(syncrecv.ResultForbidden)
		syncFail(w, http.StatusForbidden, syncError{Error: p.ID + " is not a registered appender of " + SyncEntriesPath})
		return
	}
	fallback := cands[0].Name // the provider a refusal is recorded under until the envelope names one
	body, now, leave, ok := s.syncIntake(w, r, p, st, rcv.cfg.MaxBody, nil, func(ctx context.Context, now time.Time) {
		s.refuseSync(ctx, p.ID, fallback, syncverify.CodeTooLarge, 0, now)
	})
	if !ok {
		return
	}
	defer leave()
	ctx := r.Context()
	badRequest := func(msg string) {
		st.Count(syncrecv.ResultBadRequest)
		s.refuseSync(ctx, p.ID, fallback, syncverify.CodeInvalidRequest, 0, now)
		syncFail(w, http.StatusBadRequest, syncError{Error: msg, Code: syncverify.CodeInvalidRequest})
	}
	req, bad := decodeBatch(body, rcv.cfg.MaxEntries)
	if bad != "" {
		badRequest(bad)
		return
	}
	var prov *Provider
	for _, c := range cands {
		if c.Name == req.Provider {
			prov = c
		}
	}
	if prov == nil { // nothing is written: the caller is not who it says it appends as
		st.Count(syncrecv.ResultForbidden)
		syncFail(w, http.StatusForbidden, syncError{Error: p.ID + " may not append as the provider the request names"})
		return
	}

	valid, stop := checkEntries(req.Entries, rcv.cfg.Limits())

	res, err := s.appendEntries(ctx, prov, valid, now)
	if err != nil {
		s.log.ErrorContext(ctx, "sync entries: the batch could not be recorded", "error", err.Error())
		st.Count(syncrecv.ResultUnavailable)
		syncFail(w, http.StatusServiceUnavailable, syncError{Error: "the batch could not be recorded: nothing was acked; send it again",
			Code: syncverify.CodeStoreUnavailable, RetryAfter: retryIn(1)})
		return
	}
	out := SyncEntriesResponse{Acked: len(res.acked), Entries: res.acked, Head: res.head, Assurance: res.assurance}
	if out.Entries == nil {
		out.Entries = []SyncAcked{}
	}
	switch {
	case res.stop != nil: // an entry the chain refused, before any it would have skipped
		out.Stopped = &SyncStopped{Index: res.stop.Index, Code: res.stop.Code, Retryable: res.stop.Retryable, Message: res.stop.Message}
	case stop != nil && len(res.acked) == len(valid):
		out.Stopped = &SyncStopped{Index: stop.Index, Code: stop.Code, Retryable: stop.Retryable, Message: stop.Message}
	}
	dup := 0
	for _, a := range res.acked {
		if a.Duplicate {
			dup++
		}
	}
	st.Batch(len(req.Entries), len(res.acked), dup)
	if out.Stopped != nil {
		st.Count(syncrecv.ResultStopped)
		if !out.Stopped.Retryable {
			s.refuseSync(ctx, p.ID, prov.Name, out.Stopped.Code, out.Stopped.Index, now)
		}
	} else {
		st.Count(syncrecv.ResultOK)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// syncIntake is the front of every sync write route (entries, records, checkpoints): an authenticated caller who may use
// the route (the route checks that first) spends a request from its rate, takes a place in the writer queue (both 429,
// nothing stored), sends application/json (415) within maxBody (413, with max_body), and has its body read with its byte
// budget charged as it is read. It writes the refusal itself and returns ok false, or the body, the time and the function
// that gives the queue place back. tooLarge records the refusal of an oversized body (a request over the limit is
// refused whether the length was declared or only read).
func (s *Server) syncIntake(w http.ResponseWriter, r *http.Request, p authn.Principal, st *syncrecv.RouteStats, maxBody int,
	may func() bool, tooLarge func(ctx context.Context, now time.Time)) (body []byte, now time.Time, leave func(), ok bool) {
	rcv := s.sync
	now = s.opt.Clock()
	if ok, wait := rcv.limiter.Request(p.ID, now); !ok {
		st.Count(syncrecv.ResultRateLimited)
		syncFail(w, http.StatusTooManyRequests, syncError{Error: "over this caller's request rate", RetryAfter: retryIn(wait)})
		return nil, now, nil, false
	}
	if !rcv.stats.Enter() {
		st.Count(syncrecv.ResultBusy)
		syncFail(w, http.StatusTooManyRequests, syncError{Error: "the writer queue is full", RetryAfter: retryIn(1)})
		return nil, now, nil, false
	}
	leave = rcv.stats.Leave
	fail := func() { leave(); ok = false }
	if may != nil && !may() { // it has answered
		fail()
		return nil, now, nil, false
	}
	ctx := r.Context()
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		st.Count(syncrecv.ResultUnsupported)
		syncFail(w, http.StatusUnsupportedMediaType, syncError{Error: "the body is application/json"})
		fail()
		return nil, now, nil, false
	}
	big := func() {
		st.Count(syncrecv.ResultTooLarge)
		tooLarge(ctx, now)
		syncFail(w, http.StatusRequestEntityTooLarge, syncError{Error: "the request is over the body limit", Code: syncverify.CodeTooLarge, MaxBody: maxBody})
		fail()
	}
	if r.ContentLength > int64(maxBody) {
		big()
		return nil, now, nil, false
	}
	if r.ContentLength > 0 {
		if ok, wait := rcv.limiter.Bytes(p.ID, int(r.ContentLength), s.opt.Clock()); !ok {
			st.Count(syncrecv.ResultRateLimited)
			syncFail(w, http.StatusTooManyRequests, syncError{Error: "over this caller's byte rate", RetryAfter: retryIn(wait)})
			fail()
			return nil, now, nil, false
		}
	}
	var src io.Reader = http.MaxBytesReader(w, r.Body, int64(maxBody))
	var metered *rateReader
	if r.ContentLength <= 0 { // no declared length (chunked): each read is charged as it is made, so an empty budget reads nothing
		metered = &rateReader{r: src, charge: func(n int) (bool, int) { return rcv.limiter.Bytes(p.ID, n, s.opt.Clock()) },
			has: func() (bool, int) { return rcv.limiter.HasBytes(p.ID, s.opt.Clock()) }}
		src = metered
	}
	body, err := io.ReadAll(src)
	var mbe *http.MaxBytesError
	switch {
	case metered != nil && metered.limited:
		st.Count(syncrecv.ResultRateLimited)
		syncFail(w, http.StatusTooManyRequests, syncError{Error: "over this caller's byte rate", RetryAfter: retryIn(metered.wait)})
		fail()
		return nil, now, nil, false
	case errors.As(err, &mbe):
		big()
		return nil, now, nil, false
	case err != nil:
		st.Count(syncrecv.ResultBadRequest)
		syncFail(w, http.StatusBadRequest, syncError{Error: "the body could not be read", Code: syncverify.CodeInvalidRequest})
		fail()
		return nil, now, nil, false
	}
	return body, now, leave, true
}

// decodeBatch reads the envelope: exactly one JSON object with the members provider and entries (the names are exact:
// encoding/json would match "Provider" to a struct field, and the schema does not) and nothing else, and 1 to maxEntries
// entries. The entries stay raw: each is decoded on its own by checkEntries. A refusal is the reason for a batch-level 400.
func decodeBatch(body []byte, maxEntries int) (SyncEntriesRequest, string) {
	var v SyncEntriesRequest
	const shape = "the envelope is {provider, entries}: "
	dec := json.NewDecoder(bytes.NewReader(body))
	var members map[string]json.RawMessage
	if err := dec.Decode(&members); err != nil || members == nil {
		return v, shape + "a JSON object"
	}
	if _, err := dec.Token(); err != io.EOF {
		return v, shape + "trailing data after the JSON value"
	}
	for k := range members {
		if k != "provider" && k != "entries" {
			return v, shape + "a member other than provider and entries (the names are exact)"
		}
	}
	if err := json.Unmarshal(members["provider"], &v.Provider); err != nil || v.Provider == "" {
		return v, shape + "provider is a string"
	}
	if err := json.Unmarshal(members["entries"], &v.Entries); err != nil {
		return v, shape + "entries is a list"
	}
	if n := len(v.Entries); n < 1 || n > maxEntries {
		return v, fmt.Sprintf("entries holds 1 to %d entries, not %d", maxEntries, n)
	}
	return v, ""
}

// checkEntries checks the entries in request order and returns the longest valid prefix and the first failure, if any
// (the entry at index len(valid)): a malformed entry, an unknown field, a wrong type, a kind that is not audit.event, a key
// that repeats an earlier one of the batch. It writes nothing; nothing after the first failure is looked at, because the
// receiver never skips an entry to take a later one.
func checkEntries(entries []json.RawMessage, lim syncverify.Limits) ([]syncverify.Entry, *syncverify.Failure) {
	valid := make([]syncverify.Entry, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, raw := range entries {
		e, f := syncverify.ParseEntry(i, raw, lim)
		if f == nil && seen[e.Key] {
			f = &syncverify.Failure{Index: i, Seq: -1, Code: syncverify.CodeInvalidEntry, Message: "the key repeats an earlier entry of this batch"}
		}
		if f != nil {
			return valid, f
		}
		seen[e.Key] = true
		valid = append(valid, e)
	}
	return valid, nil
}

// batchResult is what appendEntries committed: the acked entries, the head after them, the assurance of the last, and the
// entry the chain stopped at (a key held for another body, an entry the seal refused), if any.
type batchResult struct {
	acked     []SyncAcked
	head      SyncHead
	assurance string
	stop      *syncverify.Failure
}

// appendEntries appends the valid prefix in one transaction. For each entry the idempotency check is the store's
// EventRecord on (provider, audit.event, provider, key), made inside the transaction the append is in: the store's single
// writer holds it, so the check and the append are one step. A held key whose stored body equals the entry's is acked as a
// duplicate and appends nothing; a held key with another body stops the batch there (key-reused), and the entries before
// it are still committed. An error is the commit failing or the store being unavailable: nothing was acked.
func (s *Server) appendEntries(ctx context.Context, prov *Provider, entries []syncverify.Entry, now time.Time) (batchResult, error) {
	var res batchResult
	if len(entries) == 0 {
		// Nothing to write (the first entry was refused): the answer still carries the head, read once.
		seq, hash, err := s.opt.Store.Head(ctx)
		if err != nil {
			return res, err
		}
		res.head = SyncHead{Seq: seq, Hash: hash}
		res.assurance = s.headAssurance(ctx, s.opt.Store, seq)
		return res, nil
	}
	ts := evidence.ISO(now)
	wr := prov.Writer()
	wr.Verified = recordVerified
	err := s.opt.Store.Atomic(ctx, func(tx store.Tx) error {
		res = batchResult{}
		if err := appendLoop(ctx, tx, prov, entries, ts, wr, &res); err != nil {
			return err
		}
		// The head as this transaction leaves it: the fallback if the read after the commit fails, so the head is never
		// older than a record this answer acks.
		seq, hash, err := tx.Head(ctx)
		if err != nil {
			return err
		}
		res.head = SyncHead{Seq: seq, Hash: hash}
		return nil
	})
	if err != nil {
		return batchResult{}, err
	}
	// Read after the commit: the head is the chain's now (another writer's record may be after this batch's, and the
	// batch's own records are named by seq and hash above).
	if seq, hash, err := s.opt.Store.Head(ctx); err == nil {
		res.head = SyncHead{Seq: seq, Hash: hash}
	} else {
		// The batch is committed and acked; a head that cannot be read is not a reason to deny it.
		s.log.WarnContext(ctx, "sync entries: the head could not be read after the commit", "error", err.Error())
	}
	if n := len(res.acked); n > 0 {
		res.assurance = store.AssuranceRecorded
		if res.acked[n-1].Duplicate {
			res.assurance = s.headAssurance(ctx, s.opt.Store, res.acked[n-1].Seq)
		}
	} else {
		res.assurance = s.headAssurance(ctx, s.opt.Store, res.head.Seq)
	}
	return res, nil
}

// appendLoop is the transaction's body: the entries in order, a duplicate acked, a new key appended, and the first entry
// that cannot be taken ends it (res.stop) with the prefix still to commit.
func appendLoop(ctx context.Context, tx store.Tx, prov *Provider, entries []syncverify.Entry, ts string, wr evidence.Writer, res *batchResult) error {
	for i, e := range entries {
		ev := auditEvent(prov.Name, e, ts)
		prior, err := tx.EventRecord(ctx, prov.Name, syncverify.KindAuditEvent, prov.Name, e.Key, false)
		switch {
		case err == nil:
			if !sameEntry(prior, e) {
				res.stop = &syncverify.Failure{Index: i, Seq: -1, Code: syncverify.CodeKeyReused,
					Message: "the key is held for a different record"}
				return nil
			}
			ref := refOf(prior)
			res.acked = append(res.acked, SyncAcked{Index: i, Seq: ref.Seq, Hash: ref.Hash, Duplicate: true})
		case errors.Is(err, store.ErrNotFound):
			rec, err := tx.Append(ctx, ev, wr)
			if errors.Is(err, evidence.ErrInvalid) || errors.Is(err, evidence.ErrNotStorable) || errors.Is(err, evidence.ErrEnvelopeField) {
				// The seal refused it before anything was written: the entry is refused, the prefix still commits.
				res.stop = &syncverify.Failure{Index: i, Seq: -1, Code: syncverify.CodeInvalidEntry, Message: "the entry cannot be recorded as sent"}
				return nil
			}
			if err != nil {
				return err
			}
			ref := refOf(rec)
			res.acked = append(res.acked, SyncAcked{Index: i, Seq: ref.Seq, Hash: ref.Hash})
		default:
			return err
		}
	}
	return nil
}

// headAssurance is the assurance state of the record at seq; a state that cannot be read is never claimed as checkpointed.
func (s *Server) headAssurance(ctx context.Context, rd store.Reader, seq int64) string {
	if seq < 0 {
		return "not-recorded"
	}
	a, err := rd.Assurance(ctx, seq)
	if err != nil || !evidenceAssurance(a) {
		return store.AssuranceRecorded
	}
	return a
}

func evidenceAssurance(a string) bool {
	for _, v := range evidence.Assurance {
		if v == a {
			return true
		}
	}
	return false
}

// auditEvent is the entry as the chain holds it: tool audit.event, the provider's name and the key as source (so the
// de-duplication of POST /v1/records, provider and kind and source.name and source.event_id, is the idempotency check),
// the sender's time as source.sent_at, and the claimed fields in one object, audit. Its ts is the receive time.
func auditEvent(provider string, e syncverify.Entry, ts string) store.Event {
	return store.Event{"ts": ts, "tool": syncverify.KindAuditEvent, "boundary": "deployment",
		"source":            map[string]any{"name": provider, "event_id": e.Key, "sent_at": e.TS},
		evidence.AuditField: e.Record}
}

// sameEntry says whether the stored record is this entry: the sender's time and every claimed field equal.
// A retry of a queued entry is the same bytes, so an equal body is a duplicate; any difference is a key reused for another body.
func sameEntry(stored store.Record, e syncverify.Entry) bool {
	src, _ := stored["source"].(map[string]any)
	if sent, _ := src["sent_at"].(string); sent != e.TS {
		return false
	}
	a, err1 := canon.Canonical(stored[evidence.AuditField])
	b, err2 := canon.Canonical(e.Record)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// refuseSync records an authenticated appender's refusal in the chain: at most one record per (provider, code) per
// refusal interval, in a transaction of its own, counting the refusals it left out in the next record. A request that
// writes nothing (a 429, a caller that is not the provider it names) is not recorded, and neither is one that carried no
// token: the middleware refused it before this runs.
func (s *Server) refuseSync(ctx context.Context, principal, provider, code string, index int, now time.Time) {
	reason := refusalReason(code)
	s.recordRefusal(ctx, principal, provider+"|"+code, code, now, func(carried int) map[string]any {
		return map[string]any{"route": "entries", "provider": provider, "code": code, "index": json.Number(strconv.Itoa(index)),
			"reason": reason, "suppressed": json.Number(strconv.Itoa(carried))}
	})
}

// recordRefusal is the at-most-one-per-key-per-interval rule of every sync route: the first refusal of a key in an
// interval is a sync.refused record, in a transaction of its own, carrying the number of refusals it left out; the rest are
// counted into the next. A failed write puts the counts back, so the next refusal tries again.
func (s *Server) recordRefusal(ctx context.Context, principal, key, code string, now time.Time, sync func(carried int) map[string]any) {
	rcv := s.sync
	rcv.refMu.Lock()
	st := rcv.refused[key]
	if st == nil {
		st = &refusalState{}
		rcv.refused[key] = st
	}
	if !st.last.IsZero() && now.Sub(st.last) < rcv.cfg.RefusalInterval && now.After(st.last.Add(-rcv.cfg.RefusalInterval)) {
		st.suppressed++
		rcv.refMu.Unlock()
		return
	}
	prevLast, carried := st.last, st.suppressed
	st.last, st.suppressed = now, 0
	rcv.refMu.Unlock()

	ev := store.Event{"ts": evidence.ISO(now), "tool": ToolSyncRefused, "boundary": "deployment", "principal": principal, "sync": sync(carried)}
	err := s.opt.Store.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.Append(ctx, ev, s.coreWriter(syncRefusedVerified))
		return err
	})
	if err != nil {
		s.log.ErrorContext(ctx, "sync: a refusal could not be recorded", "code", code, "error", err.Error())
		rcv.refMu.Lock() // the next refusal tries again, with what this one carried
		st.last = prevLast
		st.suppressed += carried + 1
		rcv.refMu.Unlock()
		return
	}
	rcv.stats.Refusal(carried)
}

// SyncReceiveStatus is the receiver's counters (what /readyz reports under sync_receive); nil when the receiver is off.
func (s *Server) SyncReceiveStatus() *syncrecv.Status {
	if s.sync == nil {
		return nil
	}
	st := s.syncStatus()
	return &st
}

// refusalReason is the words a sync.refused record carries for a code: fixed by the core, so a caller chooses none of the
// text in the chain (the code and the index are their own fields, and what the caller was told is not stored).
func refusalReason(code string) string {
	switch code {
	case syncverify.CodeInvalidRequest:
		return "the envelope is not {provider, entries} or holds no entries or too many"
	case syncverify.CodeTooLarge:
		return "the request is over the body limit"
	case syncverify.CodeInvalidEntry:
		return "the entry failed the entry check"
	case syncverify.CodeKeyReused:
		return "the key is held for a different record"
	case syncverify.CodeKindNotAllowed:
		return "the entry's kind is not audit.event"
	case syncverify.CodeChainBroken:
		return "a record does not continue the chain"
	case syncverify.CodeInvalidRecord:
		return "a record is not one the chain can hold"
	case syncverify.CodeFork:
		return "a record differs from the one the stream holds"
	case syncverify.CodeBadProof:
		return "the batch does not link to the sender's signed checkpoint"
	case syncverify.CodeBadCheckpoint:
		return "the checkpoint is not signed by the stream's keys or is of another origin"
	case syncverify.CodeRootMismatch:
		return "the checkpoint's root is not the root of the records held"
	case syncverify.CodeCheckpointStale:
		return "the checkpoint conflicts with, or is older than, one already held"
	case syncverify.CodeBeforeAnchor:
		return "the checkpoint is before the stream's anchor"
	case syncverify.CodeCheckpointNeeded:
		return "a checkpoint stream's batch carries no checkpoint"
	case syncverify.CodeWitnessUnverified:
		return "the checkpoint's witness cosignatures do not satisfy the receiver's witness keys"
	case syncverify.CodeDiverged:
		return "a checkpoint contradicts what a stream with no binding held: the stream is marked diverged"
	}
	return "refused"
}

// errByteRate is what a metered read returns once the caller's byte budget is spent.
var errByteRate = errors.New("over the byte rate")

// rateReader charges the byte budget for every read it passes on, so a caller with nothing left has none of its body read.
type rateReader struct {
	r       io.Reader
	charge  func(n int) (bool, int)
	has     func() (bool, int) // whether any budget is left, asked before a read is made
	limited bool
	wait    int
}

func (m *rateReader) Read(b []byte) (int, error) {
	if ok, wait := m.has(); !ok { // nothing left: no read is made, so nothing more is waited for or taken from the connection
		m.limited, m.wait = true, wait
		return 0, errByteRate
	}
	n, err := m.r.Read(b)
	if n > 0 {
		if ok, wait := m.charge(n); !ok {
			m.limited, m.wait = true, wait
			return 0, errByteRate
		}
	}
	return n, err
}
