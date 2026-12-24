package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/gate"
)

// listAppliedChanges is GET /v1/clearances?target=<scope>/<environment>&applied=true&since=&until= (SDK-11, D-12):
// the changes on a target whose outcome says applied in a time window, in outcome seq order, for a registered
// provider. A CLI gate's readback folds them (docs/cli-gate.md, "Readback and drift"). People read changes through
// clearance-api.
func (s *Server) listAppliedChanges(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.caller(w, r); !ok {
		return
	}
	g := s.opt.Gate
	if g == nil {
		writeError(w, http.StatusNotFound, "this core keeps no changes")
		return
	}
	q := r.URL.Query()
	for k := range q {
		switch k {
		case "target", "applied", "since", "until":
		default:
			writeError(w, http.StatusBadRequest, "unknown query parameter "+k+" (target, applied, since, until)")
			return
		}
	}
	if q.Get("applied") != "true" {
		writeError(w, http.StatusBadRequest, "applied=true is required: this read lists applied changes only")
		return
	}
	scope, env, ok := strings.Cut(q.Get("target"), "/")
	if !ok || scope == "" || env == "" || strings.Contains(env, "/") {
		writeError(w, http.StatusBadRequest, "target is <scope>/<environment>")
		return
	}
	var at [2]time.Time
	for i, k := range []string{"since", "until"} {
		t, err := time.Parse(time.RFC3339, q.Get(k))
		if err != nil {
			writeError(w, http.StatusBadRequest, k+" is an RFC 3339 time")
			return
		}
		at[i] = t
	}
	if !at[0].Before(at[1]) {
		writeError(w, http.StatusBadRequest, "since is before until")
		return
	}
	out, err := g.AppliedChanges(r.Context(), scope, env, at[0], at[1])
	var ge *gate.Error
	switch {
	case errors.As(err, &ge):
		writeJSON(w, ge.Status, gate.BodyOf(ge))
		return
	case err != nil:
		s.log.ErrorContext(r.Context(), "applied changes read failed", "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the store could not be read")
		return
	}
	writeJSON(w, http.StatusOK, out)
}
