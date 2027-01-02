package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/internal/syncstream"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// The mirrored-stream routes (docs/sync.md, C-25). They exist only when the receiver is on, like POST /v1/sync/entries,
// and share its front: the same authentication, rate, writer queue, body limit and error body (syncIntake).
const (
	SyncRecordsPath     = "/v1/sync/records"
	SyncCheckpointsPath = "/v1/sync/checkpoints"
	// SyncStreamPattern is PUT (an admin or a registrar registers a stream) and GET (a stream's principals and readers
	// read its state) of one stream.
	SyncStreamPattern = "/v1/sync/streams/{id}"
)

// The records the receiver writes for streams. All three are the core's own statements, written by the core: the
// principal, the time and the sync object are verified.
const (
	// ToolSyncAccepted is the commitment to an accepted batch: one record per batch, in the transaction that stores it.
	ToolSyncAccepted = "sync.accepted"
	// ToolSyncStreamRegister is a stream's registration (or a change of its keys, principals or readers).
	ToolSyncStreamRegister = "sync.stream.register"
)

var syncStreamVerified = union(evidence.ProviderVerified, "ts", "tool", "principal", "sync")

// SyncStreamHead is a stream's held head: how many records it holds and the hash of the last.
type SyncStreamHead = syncstream.Head

// SyncRecordsResponse is the 200 of POST /v1/sync/records.
type SyncRecordsResponse struct {
	Stream        string             `json:"stream"`
	Accepted      int                `json:"accepted"`
	Skipped       int                `json:"skipped"`
	Head          SyncStreamHead     `json:"head"`
	AttestedCount int64              `json:"attested_count"`
	Stopped       *SyncStoppedRecord `json:"stopped"`
}

// SyncStoppedRecord is the first record of a stream with no binding that was not stored.
type SyncStoppedRecord struct {
	Index     int    `json:"index"`
	Seq       int64  `json:"seq"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

// SyncCheckpointsResponse is the 200 of POST /v1/sync/checkpoints.
type SyncCheckpointsResponse struct {
	Stream        string `json:"stream"`
	Size          int64  `json:"size"`
	Root          string `json:"root"`
	AttestedCount int64  `json:"attested_count"`
	Duplicate     bool   `json:"duplicate"`
}

// SyncStreamState is GET /v1/sync/streams/{id}: the state a sender resumes from (the read API serves the same).
type SyncStreamState = syncstream.State

// SyncStreamRegistration is PUT /v1/sync/streams/{id}'s body.
type SyncStreamRegistration struct {
	Origin     string      `json:"origin"`
	VKeys      []string    `json:"vkeys"`
	Principals []string    `json:"principals"`
	Readers    []string    `json:"readers,omitempty"`
	Binding    string      `json:"binding"`
	Anchor     *SyncAnchor `json:"anchor,omitempty"`
}

// SyncAnchor is the head a stream starts at and the frontier of its first Count leaves.
type SyncAnchor struct {
	Count    int64    `json:"count"`
	Hash     string   `json:"hash"`
	Frontier []string `json:"frontier"`
}

// SyncStreamRegistered is the 200 or 201 of PUT /v1/sync/streams/{id}.
type SyncStreamRegistered struct {
	Stream  string         `json:"stream"`
	Created bool           `json:"created"`
	Head    SyncStreamHead `json:"head"`
}

var streamIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// mayRegisterStream says whether the principal registers streams: an admin (CLEARANCE_ADMINS) or a registrar
// (CLEARANCE_SYNC_REGISTRARS). A registrar gets nothing else by that list: no stream's state, no other route.
func (s *Server) mayRegisterStream(p authn.Principal) bool {
	return pycompat.MatchAny(p.ID, s.opt.SyncAdmins) || pycompat.MatchAny(p.ID, s.sync.cfg.Registrars)
}

// mayWriteStream is the registry's authorization of a write: the caller's principal matches the stream's.
func mayWriteStream(p authn.Principal, st store.SyncStream) bool {
	return pycompat.MatchAny(p.ID, st.Principals)
}

// writesAStream is whether the caller is a writer of any stream, asked before the body is read: the body names the stream, and
// mayWriteStream decides over that one. When it is not, the refusal is written.
func (s *Server) writesAStream(w http.ResponseWriter, r *http.Request, p authn.Principal, st *syncrecv.RouteStats) bool {
	all, ok := s.opt.Store.(store.SyncPrincipals)
	if !ok {
		return true // mayWriteStream decides alone
	}
	globs, err := all.SyncPrincipals(r.Context())
	if err != nil {
		s.syncUnavailable(w, r, st, err)
		return false
	}
	if !pycompat.MatchAny(p.ID, globs) {
		st.Count(syncrecv.ResultForbidden)
		syncFail(w, http.StatusForbidden, syncError{Error: p.ID + " is not a writer of any registered stream: register the stream, or add this principal to it"})
		return false
	}
	return true
}

// errRollback ends a transaction that found a refusal: nothing it did is kept, and the outcome is already decided.
var errRollback = errors.New("sync: nothing to commit")

// syncOutcome is how a mirror request ended: the status and body to send and, for a refusal that is to be recorded, what
// to record once the transaction is over.
type syncOutcome struct {
	status int
	body   any
	refuse *streamRefusal
}

type streamRefusal struct {
	code  string
	index int
	seq   int64
}

func refusal(status int, code, msg string, head *SyncStreamHead, f *syncverify.Failure, record bool) syncOutcome {
	e := syncError{Error: msg, Code: code, Head: head}
	o := syncOutcome{status: status}
	if f != nil {
		i, q := f.Index, f.Seq
		e.Index, e.Seq = &i, &q
		if record {
			o.refuse = &streamRefusal{code: code, index: i, seq: q}
		}
	} else if record {
		o.refuse = &streamRefusal{code: code, index: -1, seq: -1}
	}
	o.body = e
	return o
}

func statusOf(code string) int {
	switch code {
	case syncverify.CodeUnknownStream:
		return http.StatusNotFound
	case syncverify.CodeInvalidRecord, syncverify.CodeInvalidRequest, syncverify.CodeBadCheckpoint, syncverify.CodeCheckpointNeeded:
		return http.StatusBadRequest
	case syncverify.CodeTooLarge:
		return http.StatusRequestEntityTooLarge
	case syncverify.CodeStoreUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusConflict // chain-broken, gap, fork, bad-proof, root-mismatch, ahead-of-records, before-anchor, checkpoint-stale, diverged
}

func headOf(st store.SyncStream) *SyncStreamHead {
	return &SyncStreamHead{Count: st.HeadCount, Hash: st.HeadHash}
}

func (s *Server) syncReader() store.SyncReader { return s.opt.Store.(store.SyncReader) }

// syncPrincipal is the authenticated caller of a sync route, or a 401 written.
func syncPrincipal(w http.ResponseWriter, r *http.Request) (authn.Principal, bool) {
	p, ok := authn.From(r.Context())
	if !ok { // the middleware refuses a request with no token first
		syncFail(w, http.StatusUnauthorized, syncError{Error: "a bearer token is required"})
	}
	return p, ok
}

// unavailable is the 503 of a transaction that could not be made.
func (s *Server) syncUnavailable(w http.ResponseWriter, r *http.Request, st *syncrecv.RouteStats, err error) {
	s.log.ErrorContext(r.Context(), "sync: the request could not be recorded", "error", err.Error())
	st.Count(syncrecv.ResultUnavailable)
	syncFail(w, http.StatusServiceUnavailable, syncError{Error: "the request could not be recorded: nothing was stored; send it again",
		Code: syncverify.CodeStoreUnavailable, RetryAfter: retryIn(1)})
}

// strictObject reads a JSON object whose members must be exactly some of names (the names are exact: encoding/json would
// match "Stream" to a field, and the schema does not), with nothing after it.
func strictObject(body []byte, names ...string) (map[string]json.RawMessage, string) {
	var members map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&members); err != nil || members == nil {
		return nil, "the body is a JSON object"
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, "trailing data after the JSON value"
	}
	for k := range members {
		known := false
		for _, n := range names {
			known = known || k == n
		}
		if !known {
			return nil, "a member the route does not take (the names are exact: " + strings.Join(names, ", ") + ")"
		}
	}
	return members, ""
}

func member[T any](m map[string]json.RawMessage, name string, dst *T) bool {
	raw, ok := m[name]
	if !ok {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil
}

// -- POST /v1/sync/records ----------------------------------------------------------------------------------------

type recordsRequest struct {
	Stream     string
	From       int64
	PrevHash   string
	Records    []json.RawMessage
	Checkpoint *batchCheckpoint
}

type batchCheckpoint struct {
	Note             string   `json:"note"`
	ConsistencyProof []string `json:"consistency_proof"`
}

// upTo reads raw, a JSON list, and stops when it has more than limit items. null is a list without items, as it is for encoding/json.
func upTo(raw json.RawMessage, limit int) (items []json.RawMessage, more, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	switch t, err := dec.Token(); {
	case err != nil:
		return nil, false, false
	case t == nil:
		return nil, false, true
	case t != json.Delim('['):
		return nil, false, false
	}
	for dec.More() {
		if len(items) == limit {
			return nil, true, true
		}
		var item json.RawMessage
		if dec.Decode(&item) != nil {
			return nil, false, false
		}
		items = append(items, item)
	}
	return items, false, true
}

func decodeRecords(body []byte, maxRecords int) (recordsRequest, string) {
	var v recordsRequest
	m, bad := strictObject(body, "stream", "from", "prev_hash", "records", "checkpoint")
	if bad != "" {
		return v, "the envelope is {stream, from, prev_hash, records, checkpoint}: " + bad
	}
	var from json.Number
	if raw := bytes.TrimSpace(m["from"]); len(raw) == 0 || raw[0] == '"' || raw[0] == 'n' { // a JSON number only: not a string, not null, not absent
		return v, "from is a position from 0"
	}
	switch {
	case !member(m, "stream", &v.Stream) || !streamIDRe.MatchString(v.Stream):
		return v, "stream is a stream id"
	case !member(m, "from", &from):
		return v, "from is a position from 0"
	case !member(m, "prev_hash", &v.PrevHash) || !syncverify.IsHash(v.PrevHash):
		return v, "prev_hash is a lowercase hex SHA-256"
	}
	records, more, ok := upTo(m["records"], maxRecords)
	if !ok {
		return v, "records is a list"
	}
	if more || len(records) == 0 {
		return v, fmt.Sprintf("records holds 1 to %d records, not %s", maxRecords, map[bool]string{true: "more", false: "0"}[more])
	}
	v.Records = records
	n, err := strconv.ParseInt(from.String(), 10, 64)
	if err != nil || n < 0 {
		return v, "from is a position from 0"
	}
	v.From = n
	if _, ok := m["checkpoint"]; ok {
		var cp batchCheckpoint
		if !member(m, "checkpoint", &cp) || cp.Note == "" || cp.ConsistencyProof == nil {
			return v, "checkpoint is {note, consistency_proof}"
		}
		v.Checkpoint = &cp
	}
	return v, ""
}

// syncRecords is POST /v1/sync/records. The caller is authenticated (401), within its rate and the writer queue (429),
// a writer of some stream (403, before the body is read), sends JSON within the body limit (415, 413) and a well-formed
// envelope (400); the stream is registered (404) and the caller is one of its principals (403). Then, in one transaction under the writer, the batch is verified against the
// stream's held head and stored: a stream with a checkpoint binding stores all of a batch or none, one with no binding
// the longest valid prefix. The head, the attested count and the sync.accepted record commit together.
func (s *Server) syncRecords(w http.ResponseWriter, r *http.Request) {
	rcv := s.sync
	st := &rcv.stats.Records
	p, ok := syncPrincipal(w, r)
	if !ok {
		return
	}
	body, now, leave, ok := s.syncIntake(w, r, p, st, rcv.cfg.MaxStreamBody, func() bool { return s.writesAStream(w, r, p, st) },
		func(ctx context.Context, now time.Time) {})
	if !ok {
		return
	}
	defer leave()
	ctx := r.Context()
	req, bad := decodeRecords(body, rcv.cfg.MaxRecords)
	if bad != "" {
		st.Count(syncrecv.ResultBadRequest)
		syncFail(w, http.StatusBadRequest, syncError{Error: bad, Code: syncverify.CodeInvalidRequest})
		return
	}
	var out syncOutcome
	err := s.opt.Store.Atomic(ctx, func(tx store.Tx) error {
		o, commit, err := s.mirrorBatch(ctx, tx, p, req, now)
		out = o
		if err != nil {
			return err
		}
		if !commit {
			return errRollback
		}
		return nil
	})
	if err != nil && !errors.Is(err, errRollback) {
		s.syncUnavailable(w, r, st, err)
		return
	}
	s.finishStream(ctx, w, st, p, "records", req.Stream, out, now)
}

// finishStream counts and writes an outcome, then records the refusal it carries (after the transaction, in one of its own).
func (s *Server) finishStream(ctx context.Context, w http.ResponseWriter, st *syncrecv.RouteStats, p authn.Principal, route, stream string, out syncOutcome, now time.Time) {
	switch out.status {
	case http.StatusOK:
		if rr, ok := out.body.(SyncRecordsResponse); ok && rr.Stopped != nil {
			st.Count(syncrecv.ResultStopped)
		} else {
			st.Count(syncrecv.ResultOK)
		}
	case http.StatusForbidden:
		st.Count(syncrecv.ResultForbidden)
	case http.StatusRequestEntityTooLarge:
		st.Count(syncrecv.ResultTooLarge)
	default:
		st.Count(syncrecv.ResultBadRequest)
	}
	if out.refuse != nil {
		s.refuseStream(ctx, p.ID, route, stream, *out.refuse, now)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out.status, out.body)
}

// mirrorBatch is the transaction's body of POST /v1/sync/records: everything is decided from the stream row it reads here.
func (s *Server) mirrorBatch(ctx context.Context, tx store.Tx, p authn.Principal, req recordsRequest, now time.Time) (syncOutcome, bool, error) {
	lim := s.sync.cfg.Limits()
	rd := store.SyncReader(tx.(store.SyncReader))
	sw, okw := tx.(store.SyncWriter)
	if !okw {
		return syncOutcome{}, false, errors.New("the store does not hold mirrored streams")
	}
	st, err := rd.SyncStream(ctx, req.Stream)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return refusal(http.StatusNotFound, syncverify.CodeUnknownStream, "the stream is not registered here", nil, nil, false), false, nil
	case err != nil:
		return syncOutcome{}, false, err
	case !mayWriteStream(p, st):
		return syncOutcome{status: http.StatusForbidden, body: syncError{Error: p.ID + " is not a registered writer of this stream"}}, false, nil
	case st.Diverged:
		return refusal(http.StatusConflict, syncverify.CodeDiverged, "the stream diverged from its sender's checkpoint and takes no more writes", headOf(st), nil, false), false, nil
	case st.Binding == store.SyncBindingCheckpoint && req.Checkpoint == nil:
		return refusal(http.StatusBadRequest, syncverify.CodeCheckpointNeeded, "a stream bound by checkpoint takes a sender-signed checkpoint and a consistency proof with every batch", nil, nil, true), false, nil
	case st.Binding == store.SyncBindingNone && req.Checkpoint != nil:
		return refusal(http.StatusBadRequest, syncverify.CodeInvalidRequest, "a stream with no binding takes its checkpoints alone, on POST "+SyncCheckpointsPath, nil, nil, true), false, nil
	case req.From < st.AnchorCount:
		return refusal(http.StatusConflict, syncverify.CodeBeforeAnchor, fmt.Sprintf("the batch starts at %d, the stream starts at %d", req.From, st.AnchorCount), headOf(st), nil, false), false, nil
	}
	held := syncverify.Head{Count: st.HeadCount, Hash: st.HeadHash}

	if req.From > st.HeadCount { // a gap is the sender's to rewind from, whatever its first record looks like
		return refusal(http.StatusConflict, syncverify.CodeGap, fmt.Sprintf("the batch starts at %d, the stream holds %d records", req.From, st.HeadCount), headOf(st), nil, false), false, nil
	}
	// What the batch is: each record on its own, so one that cannot be read is a refusal at its index.
	recs := make([]map[string]any, 0, len(req.Records))
	var parseFail *syncverify.Failure
	for i, raw := range req.Records {
		m, f := syncverify.ParseRecord(i, raw, lim)
		if f != nil {
			f.Seq = req.From + int64(i)
			parseFail = f
			break
		}
		recs = append(recs, m)
	}

	// The held hashes the overlap is compared with, and the one before From.
	lo := max(req.From-1, st.AnchorCount)
	hi := min(req.From+int64(len(req.Records)), st.HeadCount)
	var preload []string
	if hi > lo {
		if preload, err = rd.SyncHashes(ctx, st.ID, lo, hi); err != nil {
			return syncOutcome{}, false, err
		}
	}
	heldHash := func(seq int64) (string, bool) {
		switch {
		case seq == st.AnchorCount-1:
			return st.AnchorHash, true
		case seq < lo || seq-lo >= int64(len(preload)):
			return "", false
		}
		return preload[seq-lo], true
	}

	var res syncverify.Result
	var f *syncverify.Failure
	if len(recs) == 0 {
		res, f = syncverify.Result{Head: held}, parseFail
	} else {
		res, f = syncverify.VerifyBatch(held, syncverify.Batch{From: req.From, PrevHash: req.PrevHash, Records: recs}, heldHash, lim)
		if f == nil && parseFail != nil {
			f = parseFail
		}
	}
	var stopped *syncverify.Failure
	if f != nil {
		switch f.Code {
		case syncverify.CodeGap:
			return refusal(http.StatusConflict, syncverify.CodeGap, f.Message, headOf(st), f, false), false, nil
		case syncverify.CodeFork:
			return refusal(http.StatusConflict, syncverify.CodeFork, f.Message, headOf(st), f, true), false, nil
		case syncverify.CodeStoreUnavailable:
			return syncOutcome{}, false, errors.New("the stream's held hashes are not readable")
		case syncverify.CodeInvalidRequest:
			return refusal(http.StatusBadRequest, f.Code, f.Message, nil, f, true), false, nil
		}
		if st.Binding == store.SyncBindingCheckpoint { // all or nothing
			return refusal(statusOf(f.Code), f.Code, fmt.Sprintf("record at index %d (seq %d): %s", f.Index, f.Seq, f.Message), headOf(st), f, true), false, nil
		}
		stopped = f
	}

	// The new records are those past what is held; the tree after them.
	overlap := res.Skipped
	newRecs := make([]store.SyncRecord, 0, res.Accepted)
	newHashes := make([]string, 0, res.Accepted)
	for i := overlap; i < overlap+res.Accepted; i++ {
		raw, err := canon.Canonical(recs[i])
		if err != nil {
			return syncOutcome{}, false, err
		}
		h, _ := recs[i]["hash"].(string)
		tool, _ := recs[i]["tool"].(string)
		newRecs = append(newRecs, store.SyncRecord{Seq: req.From + int64(i), Hash: h, Tool: tool, Raw: raw})
		newHashes = append(newHashes, h)
	}
	acc, err := syncstream.Held(st)
	if err != nil {
		return syncOutcome{}, false, err
	}
	for _, h := range newHashes {
		if err := acc.Add(h); err != nil {
			return syncOutcome{}, false, err
		}
	}

	batch := store.SyncBatch{Stream: st.ID, WasCount: st.HeadCount, WasHash: st.HeadHash, Records: newRecs, HeadCount: res.Head.Count,
		HeadHash: res.Head.Hash, Frontier: syncstream.Hex(acc.Frontier()), AttestedCount: st.AttestedCount}

	// Bind the continuation to its sender: the batch's tree, up to its end N, is a prefix of the tree the sender signed.
	if st.Binding == store.SyncBindingCheckpoint {
		cp, cf := syncverify.VerifyCheckpointNote([]byte(req.Checkpoint.Note), st.Origin, st.VKeys, lim)
		if cf != nil {
			return refusal(statusOf(cf.Code), cf.Code, cf.Message, nil, nil, true), false, nil
		}
		if o := s.checkWitnesses([]byte(req.Checkpoint.Note), st); o != nil {
			return *o, false, nil
		}
		proof, err := syncverify.DecodeHashes(req.Checkpoint.ConsistencyProof)
		if err != nil || len(proof) > 128 {
			return refusal(http.StatusBadRequest, syncverify.CodeInvalidRequest, "consistency_proof is a list of at most 128 lowercase hex SHA-256 hashes", nil, nil, true), false, nil
		}
		n := req.From + int64(len(recs))
		if n > st.HeadCount { // new records: the held tree plus the batch's
			held, err := syncstream.Held(st)
			if err != nil {
				return syncOutcome{}, false, err
			}
			if _, bf := syncverify.VerifyBinding(held, newHashes, cp, proof); bf != nil {
				return refusal(http.StatusConflict, syncverify.CodeBadProof, bf.Message, headOf(st), nil, true), false, nil
			}
		} else { // a resend of what is held: the root of the first n held hashes
			root, err := syncstream.RootAt(ctx, rd, st, n)
			if err != nil {
				return syncOutcome{}, false, err
			}
			if err := syncverify.VerifyConsistency(n, cp.Size, root, cp.Root, proof); err != nil {
				return refusal(http.StatusConflict, syncverify.CodeBadProof, "the batch does not link to the checkpoint of size "+strconv.FormatInt(cp.Size, 10), headOf(st), nil, true), false, nil
			}
		}
		batch.AttestedCount = max(st.AttestedCount, n)
		if n < cp.Size {
			batch.Attestation = &store.SyncAttestation{Stream: st.ID, N: n, Note: req.Checkpoint.Note, Proof: req.Checkpoint.ConsistencyProof}
		} else {
			batch.Checkpoint = &store.SyncCheckpoint{Stream: st.ID, Size: cp.Size, Root: hex.EncodeToString(cp.Root), Note: req.Checkpoint.Note}
		}
	}

	if len(newRecs) > 0 || batch.AttestedCount > st.AttestedCount {
		if err := sw.AppendSyncBatch(ctx, batch); err != nil {
			return syncOutcome{}, false, err
		}
	}
	if len(newRecs) > 0 { // the receiver's own chain commits to the batch in the same transaction
		root, err := syncverify.Root(syncverify.Frontier{}, newHashes)
		if err != nil {
			return syncOutcome{}, false, err
		}
		ev := store.Event{"ts": evidence.ISO(now), "tool": ToolSyncAccepted, "boundary": "deployment", "principal": p.ID,
			"sync": map[string]any{"stream": st.ID, "first_seq": json.Number(strconv.FormatInt(newRecs[0].Seq, 10)),
				"last_seq": json.Number(strconv.FormatInt(newRecs[len(newRecs)-1].Seq, 10)), "count": json.Number(strconv.Itoa(len(newRecs))),
				"head_hash": batch.HeadHash, "root": hex.EncodeToString(root)}}
		if _, err := tx.Append(ctx, ev, s.coreWriter(syncStreamVerified)); err != nil {
			return syncOutcome{}, false, err
		}
	}
	out := SyncRecordsResponse{Stream: st.ID, Accepted: len(newRecs), Skipped: res.Skipped,
		Head: SyncStreamHead{Count: batch.HeadCount, Hash: batch.HeadHash}, AttestedCount: batch.AttestedCount}
	o := syncOutcome{status: http.StatusOK, body: out}
	if stopped != nil {
		out.Stopped = &SyncStoppedRecord{Index: stopped.Index, Seq: stopped.Seq, Code: stopped.Code, Message: stopped.Message, Retryable: stopped.Retryable}
		o.body = out
		if !stopped.Retryable {
			o.refuse = &streamRefusal{code: stopped.Code, index: stopped.Index, seq: stopped.Seq}
		}
	}
	return o, true, nil
}

// -- POST /v1/sync/checkpoints -------------------------------------------------------------------------------------

// syncCheckpoints is POST /v1/sync/checkpoints (docs/sync.md, Checkpoints): a checkpoint that arrives alone, over records
// already held. The caller, the note, its origin and key, the size against the head and the anchor, the root recomputed
// over the held hashes, and the order against the last checkpoint, are checked in that order, and only what passes is stored.
func (s *Server) syncCheckpoints(w http.ResponseWriter, r *http.Request) {
	rcv := s.sync
	st := &rcv.stats.Checkpoints
	p, ok := syncPrincipal(w, r)
	if !ok {
		return
	}
	body, now, leave, ok := s.syncIntake(w, r, p, st, rcv.cfg.MaxStreamBody, func() bool { return s.writesAStream(w, r, p, st) },
		func(ctx context.Context, now time.Time) {})
	if !ok {
		return
	}
	defer leave()
	ctx := r.Context()
	m, bad := strictObject(body, "stream", "note")
	var stream, noteText string
	if bad == "" && (!member(m, "stream", &stream) || !streamIDRe.MatchString(stream) || !member(m, "note", &noteText) || noteText == "") {
		bad = "the envelope is {stream, note}"
	}
	if bad != "" {
		st.Count(syncrecv.ResultBadRequest)
		syncFail(w, http.StatusBadRequest, syncError{Error: bad, Code: syncverify.CodeInvalidRequest})
		return
	}
	var out syncOutcome
	err := s.opt.Store.Atomic(ctx, func(tx store.Tx) error {
		o, commit, err := s.mirrorCheckpoint(ctx, tx, p, stream, noteText, now)
		out = o
		if err != nil {
			return err
		}
		if !commit {
			return errRollback
		}
		return nil
	})
	if err != nil && !errors.Is(err, errRollback) {
		s.syncUnavailable(w, r, st, err)
		return
	}
	s.finishStream(ctx, w, st, p, "checkpoints", stream, out, now)
}

func (s *Server) mirrorCheckpoint(ctx context.Context, tx store.Tx, p authn.Principal, stream, noteText string, now time.Time) (syncOutcome, bool, error) {
	lim := s.sync.cfg.Limits()
	rd := store.SyncReader(tx.(store.SyncReader))
	sw, okw := tx.(store.SyncWriter)
	if !okw {
		return syncOutcome{}, false, errors.New("the store does not hold mirrored streams")
	}
	st, err := rd.SyncStream(ctx, stream)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return refusal(http.StatusNotFound, syncverify.CodeUnknownStream, "the stream is not registered here", nil, nil, false), false, nil
	case err != nil:
		return syncOutcome{}, false, err
	case !mayWriteStream(p, st):
		return syncOutcome{status: http.StatusForbidden, body: syncError{Error: p.ID + " is not a registered writer of this stream"}}, false, nil
	case st.Diverged:
		return refusal(http.StatusConflict, syncverify.CodeDiverged, "the stream diverged from its sender's checkpoint and takes no more writes", headOf(st), nil, false), false, nil
	}
	cp, f := syncverify.VerifyCheckpointNote([]byte(noteText), st.Origin, st.VKeys, lim)
	if f != nil {
		return refusal(statusOf(f.Code), f.Code, f.Message, nil, nil, true), false, nil
	}
	switch {
	case cp.Size < st.AnchorCount:
		return refusal(http.StatusConflict, syncverify.CodeBeforeAnchor, fmt.Sprintf("the checkpoint covers %d records, the stream starts at %d", cp.Size, st.AnchorCount), headOf(st), nil, true), false, nil
	case cp.Size > st.HeadCount:
		return refusal(http.StatusConflict, syncverify.CodeAheadOfRecords, fmt.Sprintf("the checkpoint covers %d records, the stream holds %d: send the records first", cp.Size, st.HeadCount), headOf(st), nil, false), false, nil
	}
	root, err := syncstream.RootAt(ctx, rd, st, cp.Size)
	if err != nil {
		return syncOutcome{}, false, err
	}
	if f := syncverify.CheckAgainstHeld(cp, st.AnchorCount, st.HeadCount, root); f != nil {
		if st.Binding == store.SyncBindingNone && f.Code == syncverify.CodeRootMismatch {
			// The sender's signed tree is not the one these records make: a stream held on the strength of the caller and
			// the chain alone was a wrong continuation. Nothing is deleted; it takes no more writes.
			if err := sw.MarkSyncDiverged(ctx, st.ID); err != nil {
				return syncOutcome{}, false, err
			}
			// The refusal is written in this transaction, with the marker: a client that leaves cannot split them.
			ev := store.Event{"ts": evidence.ISO(now), "tool": ToolSyncRefused, "boundary": "deployment", "principal": p.ID,
				"sync": map[string]any{"route": "checkpoints", "stream": st.ID, "code": syncverify.CodeDiverged, "reason": refusalReason(syncverify.CodeDiverged),
					"suppressed": json.Number("0")}}
			if _, err := tx.Append(ctx, ev, s.coreWriter(syncRefusedVerified)); err != nil {
				return syncOutcome{}, false, err
			}
			s.sync.stats.Refusal(0)
			return refusal(http.StatusConflict, syncverify.CodeDiverged, "the checkpoint contradicts the records held: the stream is marked diverged", headOf(st), nil, false), true, nil
		}
		return refusal(statusOf(f.Code), f.Code, f.Message, headOf(st), nil, true), false, nil
	}
	// The witness check comes after the root check, so a checkpoint that contradicts the held records marks a stream with no
	// binding diverged whether or not it is cosigned: a missing cosignature never hides a divergence.
	if o := s.checkWitnesses([]byte(noteText), st); o != nil {
		return *o, false, nil
	}
	rootHex := hex.EncodeToString(cp.Root)
	if last, err := rd.LatestSyncCheckpoint(ctx, st.ID); err == nil {
		if f := syncverify.CheckMonotonic(cp, syncverify.Checkpoint{Size: last.Size, Root: mustHex(last.Root)}); f != nil {
			return refusal(http.StatusConflict, f.Code, f.Message, headOf(st), nil, true), false, nil
		}
		if last.Size == cp.Size { // the same size with the same root as the largest held: a repeat is a no-op
			return syncOutcome{status: http.StatusOK, body: SyncCheckpointsResponse{Stream: st.ID, Size: cp.Size, Root: rootHex,
				AttestedCount: st.AttestedCount, Duplicate: true}}, false, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return syncOutcome{}, false, err
	}
	attested := max(st.AttestedCount, cp.Size)
	if _, err := sw.AddSyncCheckpoint(ctx, store.SyncCheckpoint{Stream: st.ID, Size: cp.Size, Root: rootHex, Note: noteText}, attested); err != nil {
		return syncOutcome{}, false, err
	}
	return syncOutcome{status: http.StatusOK, body: SyncCheckpointsResponse{Stream: st.ID, Size: cp.Size, Root: rootHex, AttestedCount: attested}}, true, nil
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

// -- PUT and GET /v1/sync/streams/{id} -----------------------------------------------------------------------------

// maxPrincipals, maxVKeys and the like bound a registration: a stream is registered by an admin or a registrar, but
// never unbounded.
const (
	maxStreamPrincipals = 32
	maxStreamVKeys      = 8
	maxGlobLen          = 256
)

// checkRegistration validates a registration and returns the stream row it makes.
func checkRegistration(id string, reg SyncStreamRegistration) (store.SyncStream, string) {
	st := store.SyncStream{ID: id, Origin: reg.Origin, VKeys: reg.VKeys, Principals: reg.Principals, Readers: reg.Readers,
		Binding:    reg.Binding,
		AnchorHash: syncverify.Genesis, AnchorFrontier: []string{}}
	switch {
	case reg.Origin == "" || len(reg.Origin) > 256 || strings.ContainsAny(reg.Origin, "\n\r\t "):
		return st, "origin is the sender's log name: 1 to 256 characters, no whitespace"
	case reg.Binding != store.SyncBindingCheckpoint && reg.Binding != store.SyncBindingNone:
		return st, "binding is checkpoint or none"
	case len(reg.VKeys) > maxStreamVKeys || reg.Binding == store.SyncBindingCheckpoint && len(reg.VKeys) == 0:
		return st, fmt.Sprintf("vkeys is 1 to %d signed-note verifier keys (a stream with no binding may list none)", maxStreamVKeys)
	case len(reg.Principals) < 1 || len(reg.Principals) > maxStreamPrincipals:
		return st, fmt.Sprintf("principals is 1 to %d globs", maxStreamPrincipals)
	case len(reg.Readers) > maxStreamPrincipals:
		return st, fmt.Sprintf("readers is 0 to %d globs", maxStreamPrincipals)
	}
	for _, k := range reg.VKeys {
		v, err := note.NewVerifier(k)
		if err != nil || v.Name() != reg.Origin {
			return st, "every vkey is a signed-note verifier key named for the origin"
		}
	}
	for _, g := range reg.Principals {
		if !validGlob(g) {
			return st, "a principal is a non-empty glob of at most 256 characters"
		}
	}
	for _, g := range reg.Readers {
		if !validGlob(g) {
			return st, "a reader is a non-empty glob of at most 256 characters"
		}
	}
	if a := reg.Anchor; a != nil {
		f, err := syncstream.FrontierOf(a.Count, a.Frontier)
		switch {
		case a.Count < 0:
			return st, "anchor.count is a record count from 0"
		case a.Count == 0 && (a.Hash != syncverify.Genesis || len(a.Frontier) != 0):
			return st, "an anchor at 0 has the genesis hash and no frontier"
		case a.Count > 0 && !syncverify.IsHash(a.Hash):
			return st, "anchor.hash is a lowercase hex SHA-256"
		case a.Count > 0 && (err != nil || len(f.Hashes) == 0):
			return st, "an anchor above 0 carries its Merkle frontier: the RFC 6962 compact range of its first count leaves"
		}
		st.AnchorCount, st.AnchorHash, st.AnchorFrontier = a.Count, a.Hash, nonNilStrings(a.Frontier)
	}
	return st, ""
}

// validGlob is the rule of one principal or reader glob. Its length is in characters, as the published schema's maxLength is.
func validGlob(g string) bool {
	return g != "" && utf8.RuneCountInString(g) <= maxGlobLen && !strings.ContainsAny(g, "\n\r")
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// decodeRegistration reads PUT /v1/sync/streams/{id}'s body: exactly the members of a registration, each of its type.
func decodeRegistration(body []byte) (SyncStreamRegistration, string) {
	var reg SyncStreamRegistration
	m, msg := strictObject(body, "origin", "vkeys", "principals", "readers", "binding", "anchor")
	if msg == "" && (!member(m, "origin", &reg.Origin) || !member(m, "vkeys", &reg.VKeys) || !member(m, "principals", &reg.Principals) || !member(m, "binding", &reg.Binding)) {
		msg = "the registration is {origin, vkeys, principals, readers?, binding, anchor?}"
	}
	// readers may be left out, but not null: null decodes to no slice.
	if _, has := m["readers"]; msg == "" && has && (!member(m, "readers", &reg.Readers) || reg.Readers == nil) {
		msg = "readers is a list of 0 to 32 globs"
	}
	if _, has := m["anchor"]; msg == "" && has {
		var a SyncAnchor
		am, amsg := strictObject(m["anchor"], "count", "hash", "frontier")
		_, hasC := am["count"]
		_, hasH := am["hash"]
		_, hasF := am["frontier"]
		if amsg != "" || !hasC || !hasH || !hasF || !member(m, "anchor", &a) || a.Frontier == nil {
			msg = "anchor is {count, hash, frontier}, all three"
		}
		reg.Anchor = &a
	}
	return reg, msg
}

// syncRegisterStream is PUT /v1/sync/streams/{id}: an admin (CLEARANCE_ADMINS) or a registrar
// (CLEARANCE_SYNC_REGISTRARS) registers a stream, recorded in the chain as sync.stream.register in the same transaction.
// A stream no one registered cannot be created by a first write. Registering an id again with the same origin, binding and
// anchor replaces its keys, principals and readers (a key rotation; a body without readers clears them), recorded again;
// with another origin, binding or anchor it is refused: those are what pin the stream's chain.
func (s *Server) syncRegisterStream(w http.ResponseWriter, r *http.Request) {
	rcv := s.sync
	st := &rcv.stats.Streams
	p, ok := syncPrincipal(w, r)
	if !ok {
		return
	}
	if !s.mayRegisterStream(p) {
		st.Count(syncrecv.ResultForbidden)
		syncFail(w, http.StatusForbidden, syncError{Error: p.ID + " may not register streams"})
		return
	}
	body, now, leave, ok := s.syncIntake(w, r, p, st, rcv.cfg.MaxBody, nil, func(ctx context.Context, now time.Time) {})
	if !ok {
		return
	}
	defer leave()
	bad := func(msg string) {
		st.Count(syncrecv.ResultBadRequest)
		syncFail(w, http.StatusBadRequest, syncError{Error: msg, Code: syncverify.CodeInvalidRequest})
	}
	id := r.PathValue("id")
	if !streamIDRe.MatchString(id) {
		bad("the stream id is 1 to 64 of A-Z a-z 0-9 . _ -")
		return
	}
	reg, msg := decodeRegistration(body)
	if msg != "" {
		bad(msg)
		return
	}
	want, msg := checkRegistration(id, reg)
	if msg != "" {
		bad(msg)
		return
	}
	var created bool
	var head SyncStreamHead
	var conflict string
	err := s.opt.Store.Atomic(r.Context(), func(tx store.Tx) error {
		rd, sw := store.SyncReader(tx.(store.SyncReader)), tx.(store.SyncWriter)
		cur, err := rd.SyncStream(r.Context(), id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if err := sw.RegisterSyncStream(r.Context(), want); err != nil {
				return err
			}
			created, head = true, SyncStreamHead{Count: want.AnchorCount, Hash: want.AnchorHash}
		case err != nil:
			return err
		case cur.Origin != want.Origin || cur.Binding != want.Binding || cur.AnchorCount != want.AnchorCount || cur.AnchorHash != want.AnchorHash ||
			!sameStrings(cur.AnchorFrontier, want.AnchorFrontier):
			conflict = "the stream is registered with another origin, binding or anchor: those pin its chain and do not change; register a new stream id"
			return errRollback
		case sameStrings(cur.VKeys, want.VKeys) && sameStrings(cur.Principals, want.Principals) && sameStrings(cur.Readers, want.Readers):
			head = SyncStreamHead{Count: cur.HeadCount, Hash: cur.HeadHash}
			return errRollback // the same registration again: nothing changes and nothing is recorded
		default:
			if err := sw.ReplaceSyncRegistration(r.Context(), id, want.VKeys, want.Principals, want.Readers); err != nil {
				return err
			}
			head = SyncStreamHead{Count: cur.HeadCount, Hash: cur.HeadHash}
		}
		sync := map[string]any{"stream": id, "origin": want.Origin, "binding": want.Binding, "created": created,
			"vkeys": strAny(want.VKeys), "principals": strAny(want.Principals),
			"anchor_count": json.Number(strconv.FormatInt(want.AnchorCount, 10)), "anchor_hash": want.AnchorHash,
			"anchor_frontier": strAny(want.AnchorFrontier)}
		// Named when there are or were readers, so that clearing them is recorded as [].
		if len(cur.Readers) > 0 || len(want.Readers) > 0 {
			sync["readers"] = strAny(want.Readers)
		}
		_, err = tx.Append(r.Context(), store.Event{"ts": evidence.ISO(now), "tool": ToolSyncStreamRegister, "boundary": "deployment",
			"principal": p.ID, "sync": sync}, s.coreWriter(syncStreamVerified))
		return err
	})
	switch {
	case conflict != "":
		st.Count(syncrecv.ResultBadRequest)
		syncFail(w, http.StatusConflict, syncError{Error: conflict})
		return
	case err != nil && !errors.Is(err, errRollback):
		s.syncUnavailable(w, r, st, err)
		return
	}
	st.Count(syncrecv.ResultOK)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, SyncStreamRegistered{Stream: id, Created: created, Head: head})
}

func strAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// syncGetStream is GET /v1/sync/streams/{id}: the state a sender resumes from. The caller must be one of the stream's
// principals or readers, or an admin; an unknown stream is 403 for anyone else, so the route is no oracle for which streams
// exist.
func (s *Server) syncGetStream(w http.ResponseWriter, r *http.Request) {
	p, ok := syncPrincipal(w, r)
	if !ok {
		return
	}
	state, code, msg, err := syncstream.StateFor(r.Context(), s.syncReader(), p.ID, s.opt.SyncAdmins, r.PathValue("id"))
	switch {
	case err != nil:
		s.log.ErrorContext(r.Context(), "sync: a stream could not be read", "error", err.Error())
		syncFail(w, http.StatusServiceUnavailable, syncError{Error: "the stream could not be read", Code: syncverify.CodeStoreUnavailable, RetryAfter: retryIn(1)})
	case code != 0:
		syncFail(w, code, syncError{Error: msg})
	default:
		// Re-verify what is stored against the witness keys, if any (C-25a). A failure of the check itself is a read that
		// failed, not an answer about the stream.
		ws, werr := s.witnessState(r.Context(), s.syncReader(), state.Stream)
		if werr != nil {
			s.log.ErrorContext(r.Context(), "sync: the witness cosignatures of a stream could not be re-verified", "error", werr.Error())
			syncFail(w, http.StatusServiceUnavailable, syncError{Error: "the stream could not be read", Code: syncverify.CodeStoreUnavailable, RetryAfter: retryIn(1)})
			return
		}
		state.Witness = ws
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, state)
	}
}

// refuseStream records an authenticated caller's refusal on a mirror route (docs/sync.md, What a refusal records): the
// same at-most-one per (stream, code) per interval as the entries route. The reason is the core's fixed sentence for the
// code; the index and seq are their own fields.
func (s *Server) refuseStream(ctx context.Context, principal, route, stream string, f streamRefusal, now time.Time) {
	reason := refusalReason(f.code)
	if f.code == syncverify.CodeInvalidRequest {
		reason = "the mirror request is not one this route takes"
	}
	s.recordRefusal(ctx, principal, "stream:"+stream+"|"+f.code, f.code, now, func(carried int) map[string]any {
		m := map[string]any{"route": route, "stream": stream, "code": f.code, "reason": reason, "suppressed": json.Number(strconv.Itoa(carried))}
		if f.index >= 0 {
			m["index"] = json.Number(strconv.Itoa(f.index))
		}
		if f.seq >= 0 {
			m["seq"] = json.Number(strconv.FormatInt(f.seq, 10))
		}
		return m
	})
}
