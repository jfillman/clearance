package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/syncstream"
)

// syncCaller is the principal that asked, and whether it may be treated as itself: a delegate acting for a person is not
// a stream's registered principal or reader and never reads one.
func (s *Server) syncCaller(w http.ResponseWriter, r *http.Request, v *Viewer) (authn.Principal, bool) {
	p, ok := authn.From(r.Context())
	if !ok || v == nil || v.Via != "" {
		writeError(w, 403, "a stream is read by one of its registered principals or readers, not on behalf of a person")
		return p, false
	}
	return p, true
}

// getSyncStream is GET /v1/sync/streams/{id}: the core's route, read from the store the read role reads. The handler checks
// the caller against the stream's registered principals and readers (or CLEARANCE_ADMINS) before it reads a row.
func (s *Server) getSyncStream(w http.ResponseWriter, r *http.Request, v *Viewer) {
	p, ok := s.syncCaller(w, r, v)
	if !ok {
		return
	}
	state, code, msg, err := syncstream.StateFor(r.Context(), s.opt.Store, p.ID, s.opt.Access.Admins, r.PathValue("id"))
	switch {
	case err != nil:
		s.readFailed(w, r, err)
	case code != 0:
		writeError(w, code, msg)
	default:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, state)
	}
}

// listSyncRecords is GET /v1/sync/streams/{id}/records?from=&limit=: the stream's records as the sender sealed them, each
// with its assurance beside it (received, or attested when a verified checkpoint of the sender's covers it).
func (s *Server) listSyncRecords(w http.ResponseWriter, r *http.Request, v *Viewer) {
	p, ok := s.syncCaller(w, r, v)
	if !ok {
		return
	}
	q := query(r)
	limit, aerr := limitOf(q)
	if aerr != nil {
		aerr.write(w)
		return
	}
	st, denied, err := syncstream.Authorize(r.Context(), s.opt.Store, p.ID, s.opt.Access.Admins, r.PathValue("id"))
	switch {
	case err != nil:
		s.readFailed(w, r, err)
		return
	case denied.Status != 0:
		writeError(w, denied.Status, denied.Message)
		return
	}
	from := st.AnchorCount
	if raw := strings.TrimSpace(q["from"]); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			writeError(w, 400, "from is a seq")
			return
		}
		from = max(n, from)
	}
	recs, err := s.opt.Store.SyncRecords(r.Context(), st.ID, from, limit)
	if err != nil {
		s.readFailed(w, r, err)
		return
	}
	items := make([]Record, 0, len(recs))
	for _, rec := range recs {
		val, err := canon.Parse(rec.Raw)
		m, ok := val.(map[string]any)
		if err != nil || !ok {
			s.readFailed(w, r, err)
			return
		}
		m["assurance"] = "received"
		if rec.Seq < st.AttestedCount {
			m["assurance"] = "attested"
		}
		items = append(items, m)
	}
	page := EvidencePage{Items: items}
	if len(recs) == limit {
		last := recs[len(recs)-1].Seq
		page.Next = &last
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, page)
}
