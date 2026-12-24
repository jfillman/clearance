package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jfillman/clearance/internal/behaviour"
)

// behaviourDays is the period when since is not given.
const behaviourDays = 30

// getBehaviour is GET /v1/behaviour: the report of internal/behaviour over the chain this replica reads.
func (s *Server) getBehaviour(w http.ResponseWriter, r *http.Request, _ *Viewer) {
	q := query(r)
	p := behaviour.Params{Agent: q["agent"], Window: behaviour.DefaultWindow, To: time.Now()}
	var err error
	if v := q["until"]; v != "" {
		if p.To, err = time.Parse(time.RFC3339, v); err != nil {
			writeError(w, http.StatusBadRequest, "until is an RFC 3339 time")
			return
		}
	}
	p.From = p.To.Add(-behaviourDays * 24 * time.Hour)
	if v := q["since"]; v != "" {
		if p.From, err = time.Parse(time.RFC3339, v); err != nil {
			writeError(w, http.StatusBadRequest, "since is an RFC 3339 time")
			return
		}
	}
	if !p.From.Before(p.To) {
		writeError(w, http.StatusBadRequest, "since is before until")
		return
	}
	if v := q["window"]; v != "" {
		if p.Window, err = time.ParseDuration(v); err != nil || p.Window < time.Second || p.Window > behaviour.MaxWindow {
			writeError(w, http.StatusBadRequest, "window is a duration from 1s to 24h (5m)")
			return
		}
	}
	th := behaviour.DefaultThresholds()
	if v := q["min_decisions"]; v != "" {
		if th.MinDecisions, err = strconv.Atoi(v); err != nil || th.MinDecisions < 1 {
			writeError(w, http.StatusBadRequest, "min_decisions is a number, at least 1")
			return
		}
	}
	if v := q["max_pressed_refusals"]; v != "" {
		if th.MaxPressedRefusals, err = strconv.Atoi(v); err != nil || th.MaxPressedRefusals < 0 {
			writeError(w, http.StatusBadRequest, "max_pressed_refusals is a number, at least 0")
			return
		}
	}
	p.Thresholds = &th
	select {
	case s.behaviourSem <- struct{}{}:
		defer func() { <-s.behaviourSem }()
	case <-r.Context().Done():
		s.readFailed(w, r, r.Context().Err())
		return
	}
	rep, err := behaviour.Build(r.Context(), s.opt.Store.ChainSource(), p)
	switch {
	case errors.Is(err, behaviour.ErrChain):
		s.log.ErrorContext(r.Context(), "behaviour report: the chain does not verify", "error", err.Error())
		writeError(w, http.StatusConflict, "the chain does not verify, so no report is made (GET /v1/evidence/verify)")
	case err != nil:
		s.readFailed(w, r, err)
	default:
		writeJSON(w, http.StatusOK, rep)
	}
}
