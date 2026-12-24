package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncstream"
)

// Search and coverage over a mirrored stream (SC-10, docs/sync.md). They are routes of their own, under the stream, and
// not a parameter of /v1/evidence and /v1/coverage: those read the core's own chain, for other callers, and one missed
// check there would answer from the wrong chain. A caller syncstream.Authorize admits sees the whole stream, unredacted, as
// on /records.

// syncPageRows is the most index rows one page of a search reads. A variable for the tests.
var syncPageRows = 20_000

// syncIndexRetryAfter is the Retry-After, in seconds, of a read whose stream is not indexed yet.
const syncIndexRetryAfter = 5

// SyncStreamRef names the mirrored stream an answer is of, as it was when it was read.
type SyncStreamRef struct {
	ID            string          `json:"id"`
	Origin        string          `json:"origin"`
	AnchorCount   int64           `json:"anchor_count"`
	Head          syncstream.Head `json:"head"`
	AttestedCount int64           `json:"attested_count"`
	Diverged      bool            `json:"diverged"`
}

// SyncEvidencePage is a page of a stream's records, newest ts first. Next is the cursor to read on from: null only at the
// end, and set on a short or empty page that stopped at its bound.
type SyncEvidencePage struct {
	Stream SyncStreamRef `json:"stream"`
	Items  []Record      `json:"items"`
	Next   *string       `json:"next"`
}

// SyncCoverage is the coverage statement of one scope of a stream. Attested is true only when the statement read a record
// and every record it read is covered by a verified checkpoint of the sender's.
type SyncCoverage struct {
	Stream    SyncStreamRef     `json:"stream"`
	Statement observe.Statement `json:"statement"`
	Attested  bool              `json:"attested"`
}

// SyncScopeNames is the scopes observed in a stream (names=only).
type SyncScopeNames struct {
	Stream SyncStreamRef `json:"stream"`
	Names  ScopeNames    `json:"names"`
}

func (s *PG) SyncIndexed(ctx context.Context, st store.SyncStream) (int64, error) {
	return s.R.SyncIndexed(ctx, st)
}
func (s *PG) SyncSearch(ctx context.Context, st store.SyncStream, q store.SyncQuery) (store.SyncHits, error) {
	return s.R.SyncSearch(ctx, st, q)
}
func (s *PG) SyncRecordsAt(ctx context.Context, id string, seqs []int64) ([]store.SyncRecord, error) {
	return s.R.SyncRecordsAt(ctx, id, seqs)
}
func (s *PG) SyncScopes(ctx context.Context, st store.SyncStream, since, until string, limit int) ([]string, bool, error) {
	return s.R.SyncScopes(ctx, st, since, until, limit)
}
func (s *PG) SyncHealthBefore(ctx context.Context, st store.SyncStream, scope, before string, limit int) ([]int64, bool, error) {
	return s.R.SyncHealthBefore(ctx, st, scope, before, limit)
}

func syncRef(st store.SyncStream) SyncStreamRef {
	return SyncStreamRef{ID: st.ID, Origin: st.Origin, AnchorCount: st.AnchorCount, Head: syncstream.Head{Count: st.HeadCount, Hash: st.HeadHash},
		AttestedCount: st.AttestedCount, Diverged: st.Diverged}
}

// syncStreamFor is the stream the request names, once the caller may read it; it says false when it answered. Nothing else
// is read before it.
func (s *Server) syncStreamFor(w http.ResponseWriter, r *http.Request, v *Viewer) (store.SyncStream, bool) {
	p, ok := s.syncCaller(w, r, v)
	if !ok {
		return store.SyncStream{}, false
	}
	st, denied, err := syncstream.Authorize(r.Context(), s.opt.Store, p.ID, s.opt.Access.Admins, r.PathValue("id"))
	switch {
	case err != nil:
		s.readFailed(w, r, err)
		return st, false
	case denied.Status != 0:
		writeError(w, denied.Status, denied.Message)
		return st, false
	}
	w.Header().Set("Cache-Control", "no-store")
	return st, true
}

// syncLevel refuses a read, with 503 and Retry-After, until every record the stream holds is indexed: an answer from part of
// a stream would look like one from all of it.
func (s *Server) syncLevel(w http.ResponseWriter, r *http.Request, st store.SyncStream) bool {
	n, err := s.opt.Store.SyncIndexed(r.Context(), st)
	if err != nil {
		s.readFailed(w, r, err)
		return false
	}
	if n < st.HeadCount {
		w.Header().Set("Retry-After", strconv.Itoa(syncIndexRetryAfter))
		writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("the core is still indexing this stream: %d of its %d records are done; retry shortly",
			n-st.AnchorCount, st.HeadCount-st.AnchorCount))
		return false
	}
	return true
}

// syncText checks a filter value: one the index cannot hold would match nothing, which is not an answer.
func syncText(name, v string) *apiError {
	if len(v) > store.MaxSyncIndexText {
		return errorf(400, "%s is at most %d bytes", name, store.MaxSyncIndexText)
	}
	if strings.ContainsRune(v, 0) || !utf8.ValidString(v) {
		return errorf(400, "%s is not text", name)
	}
	return nil
}

// syncFilters are the equality filters of a stream's evidence: the query parameter and the index column.
var syncFilters = []struct{ param, col string }{
	{"task", store.SyncColTask}, {"session", store.SyncColSession}, {"agent", store.SyncColAgent}, {"tool", store.SyncColTool},
	{"principal", store.SyncColPrincipal}, {"decision", store.SyncColDecision}, {"rule", store.SyncColRule}, {"app", store.SyncColApp},
	{"trace", store.SyncColTrace}, {"scope", store.SyncColScope}, {"source", store.SyncColSource}, {"change", store.SyncColChange},
	{"kind", store.SyncColKind},
}

// syncQuery is the search a request asks for.
func syncQuery(q map[string]string) (store.SyncQuery, *apiError) {
	out := store.SyncQuery{Window: syncPageRows}
	// The checks /v1/evidence makes of the parameters they share.
	f, aerr := evidenceFilter(map[string]string{"trace": q["trace"], "coverage": q["coverage"], "since": q["since"], "until": q["until"]}, OutcomesInclude)
	if aerr != nil {
		return out, aerr
	}
	out.Coverage, out.Since, out.Until = f.Coverage, f.Since, f.Until
	if q["scope"] != "" {
		if _, aerr := scopeOf(q); aerr != nil {
			return out, aerr
		}
	}
	if _, aerr := sourceOf(q); aerr != nil {
		return out, aerr
	}
	if q["source"] != "" && q["scope"] == "" {
		return out, errorf(400, "source needs scope")
	}
	if x, ok := q["exceptions"]; ok {
		if x != "only" {
			return out, errorf(400, "exceptions is only")
		}
		out.Exceptions = true
	}
	if k := q["kind"]; k != "" {
		if !out.Exceptions {
			return out, errorf(400, "kind needs exceptions=only")
		}
		if !in(gate.ExceptionKinds, k) {
			return out, errorf(400, "kind is one of %s", strings.Join(gate.ExceptionKinds, ", "))
		}
	}
	for _, c := range syncFilters {
		v := q[c.param]
		if v == "" {
			continue
		}
		if aerr := syncText(c.param, v); aerr != nil {
			return out, aerr
		}
		out.Equal = append(out.Equal, store.SyncCond{Col: c.col, Value: v})
	}
	if out.Limit, aerr = limitOf(q); aerr != nil {
		return out, aerr
	}
	if a := q["after"]; a != "" {
		i := strings.LastIndexByte(a, ',') // the last: ts is the sender's text
		if i < 0 {
			return out, errorf(400, "after is a cursor: <ts>,<seq>")
		}
		seq, err := strconv.ParseInt(a[i+1:], 10, 64)
		if err != nil || seq < 0 || syncText("after", a[:i]) != nil {
			return out, errorf(400, "after is a cursor: <ts>,<seq>")
		}
		out.After = &store.SyncCursor{TS: a[:i], Seq: seq}
	}
	return out, nil
}

// syncRecord is a mirrored record as served: verbatim, with its assurance beside it.
func syncRecord(st store.SyncStream, rec store.SyncRecord) (Record, error) {
	val, err := canon.Parse(rec.Raw)
	if err != nil {
		return nil, fmt.Errorf("stream %s record %d: %w", st.ID, rec.Seq, err)
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("stream %s record %d is not an object", st.ID, rec.Seq)
	}
	m["assurance"] = "received"
	if rec.Seq < st.AttestedCount {
		m["assurance"] = "attested"
	}
	return m, nil
}

// searchSyncRecords is GET /v1/sync/streams/{id}/evidence.
func (s *Server) searchSyncRecords(w http.ResponseWriter, r *http.Request, v *Viewer) {
	st, ok := s.syncStreamFor(w, r, v)
	if !ok {
		return
	}
	q, aerr := syncQuery(query(r))
	if aerr != nil {
		aerr.write(w)
		return
	}
	if !s.syncLevel(w, r, st) {
		return
	}
	hits, err := s.opt.Store.SyncSearch(r.Context(), st, q)
	if err != nil {
		s.readFailed(w, r, err)
		return
	}
	recs, err := s.opt.Store.SyncRecordsAt(r.Context(), st.ID, hits.Seqs)
	if err != nil {
		s.readFailed(w, r, err)
		return
	}
	page := SyncEvidencePage{Stream: syncRef(st), Items: make([]Record, 0, len(recs))}
	for _, rec := range recs {
		m, err := syncRecord(st, rec)
		if err != nil {
			s.readFailed(w, r, err)
			return
		}
		page.Items = append(page.Items, m)
	}
	if n := hits.Next; n != nil {
		next := n.TS + "," + strconv.FormatInt(n.Seq, 10)
		page.Next = &next
	}
	writeJSON(w, 200, page)
}

// getSyncCoverage is GET /v1/sync/streams/{id}/coverage: GET /v1/coverage's statement of one scope, or its scope names,
// read from the stream. It takes the same slots, and the cache when there is one.
func (s *Server) getSyncCoverage(w http.ResponseWriter, r *http.Request, v *Viewer) {
	st, ok := s.syncStreamFor(w, r, v)
	if !ok {
		return
	}
	q := query(r)
	names, wantNames := q["names"]
	scope := ""
	var aerr *apiError
	switch {
	case wantNames && names != "only":
		aerr = errorf(400, "names is only")
	case wantNames && q["scope"] != "":
		aerr = errorf(400, "names=only lists scopes: it takes no scope")
	case !wantNames && q["scope"] == "":
		aerr = errorf(400, "scope is required (the account, cluster or workspace observed), or names=only for the list of scopes")
	case !wantNames:
		scope, aerr = scopeOf(q)
	}
	if aerr != nil {
		aerr.write(w)
		return
	}
	now := s.opt.Clock().UTC()
	from, to, aerr := coverageWindow(q, now)
	if aerr != nil {
		aerr.write(w)
		return
	}
	if !s.syncLevel(w, r, st) {
		return
	}
	key := covKey{stream: st.ID, diverged: st.Diverged, scope: scope, names: names, from: q["from"], to: q["to"]}
	s.serveCoverage(w, r, key, now, func(ctx context.Context) (any, error) {
		if wantNames {
			return s.syncScopeNames(ctx, st, from, to)
		}
		return s.syncStatement(ctx, st, scope, from, to, now)
	})
}

func (s *Server) syncScopeNames(ctx context.Context, st store.SyncStream, from, to time.Time) (SyncScopeNames, error) {
	all, cut, err := s.opt.Store.SyncScopes(ctx, st, evidence.ISO(from), evidence.ISO(to), MaxScopeNames)
	if err != nil {
		return SyncScopeNames{}, err
	}
	scopes := make([]string, 0, len(all))
	for _, sc := range all {
		if scopeParam.MatchString(sc) { // as scopesIn: only a name that can be asked for
			scopes = append(scopes, sc)
		}
	}
	return SyncScopeNames{Stream: syncRef(st), Names: scopeNames(scopes, cut, from, to)}, nil
}

func (s *Server) syncStatement(ctx context.Context, st store.SyncStream, scope string, from, to, now time.Time) (SyncCoverage, error) {
	rd := &streamCoverage{store: s.opt.Store, st: st}
	stmt, err := buildStatement(ctx, rd, scope, from, to, now)
	if err != nil {
		return SyncCoverage{}, err
	}
	if st.Diverged { // nobody can say which held record differs from the sender's
		stmt.Clean = false
		stmt.Text += "The stream diverged from its sender's signed checkpoint, so this window is not clean, whatever the records say.\n"
	}
	return SyncCoverage{Stream: syncRef(st), Statement: stmt, Attested: rd.read > 0 && rd.read == rd.attested}, nil
}

// streamCoverage reads a statement's records from a mirrored stream, and counts them and how many are attested.
type streamCoverage struct {
	store          Store
	st             store.SyncStream
	read, attested int
}

// syncCoverageChunk is how many records are parsed before they are projected: a record can be 256 KiB, and a statement reads
// up to MaxCoverageRecords of each kind.
const syncCoverageChunk = 200

func (c *streamCoverage) records(ctx context.Context, seqs []int64) ([]Record, error) {
	out := make([]Record, 0, len(seqs))
	for len(seqs) > 0 {
		n := min(syncCoverageChunk, len(seqs))
		recs, err := c.store.SyncRecordsAt(ctx, c.st.ID, seqs[:n])
		if err != nil {
			return nil, err
		}
		for _, rec := range recs {
			m, err := syncRecord(c.st, rec)
			if err != nil {
				return nil, err
			}
			c.read++
			if rec.Seq < c.st.AttestedCount {
				c.attested++
			}
			out = append(out, observe.Project(m))
		}
		seqs = seqs[n:]
	}
	return out, nil
}

func (c *streamCoverage) window(ctx context.Context, scope, kind, since, until string) ([]Record, bool, error) {
	q := store.SyncQuery{Equal: []store.SyncCond{{Col: store.SyncColScope, Value: scope}, {Col: store.SyncColTool, Value: kind}}, Since: since, Until: until}
	var out []Record
	cut := true
	for len(out) < MaxCoverageRecords {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		q.Limit = min(collectPage, MaxCoverageRecords-len(out))
		q.Window = q.Limit // the index has both conditions, so every row it reads is a match
		hits, err := c.store.SyncSearch(ctx, c.st, q)
		if err != nil {
			return nil, false, err
		}
		recs, err := c.records(ctx, hits.Seqs)
		if err != nil {
			return nil, false, err
		}
		out = append(out, recs...)
		if hits.Next == nil {
			cut = false
			break
		}
		q.After = hits.Next
	}
	// The own chain's pages are newest seq first, and a statement lists the audit gaps in the order read.
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := seqOf(out[i])
		b, _ := seqOf(out[j])
		return a > b
	})
	return out, cut, nil
}

func (c *streamCoverage) healthBefore(ctx context.Context, scope, before string) ([]Record, bool, error) {
	seqs, cut, err := c.store.SyncHealthBefore(ctx, c.st, scope, before, MaxCoverageRecords)
	if err != nil {
		return nil, false, err
	}
	recs, err := c.records(ctx, seqs)
	return recs, cut, err
}
