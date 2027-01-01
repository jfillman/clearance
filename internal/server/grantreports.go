package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/token"
)

// The granted signal (CF-38). A cleared change reaches the cluster as a grant the agent writes on its grant pass; until
// then Argo CD's sync can arrive first and the admission policy refuses it. The agent therefore reports, after a grant
// pass, the cleared changes whose objects an active grant now lists:
//
//	PUT /v1/grant-reports/{cluster}   the change ids the cluster's active grants list (an agent)
//
// and GET /v1/clearances/{id} (and its wait) answers `granted` for a change in that report, which the PreSync wait Job
// waits for. The report is the whole set (it replaces the cluster's earlier one), so a change that leaves the grants
// leaves it. It is kept in memory and is advisory: it writes no record, and a core that restarts answers `granted: false`
// until the agent's next pass; the admission policy, not this flag, is what refuses an unlisted write.
//
// The same call asks about superseded changes (gate.GrantReport). When a new head replaces a version before the core knows that
// it was applied, the core keeps that version's token and answers the report with `asked`, the change ids whose use it does not
// know. The agent looks at the live objects and sends a second report with `in_use`. That part is not in memory: any core can take
// the next report. An agent that answers such questions sends `in_use` in every report, empty when there is nothing to say; an
// agent from before the question leaves it out, and the core then asks it nothing.
//
// Who may report is the provider's `protection` list ("<principal glob>=<cluster>"), as for PUT /v1/protection/{cluster}.

// MaxGrantReportChanges bounds one report (a feed lists at most token.MaxFeedEntries tokens).
const MaxGrantReportChanges = token.MaxFeedEntries

// maxPendingReads bounds the change records one report reads to tell a pending change from a superseded one.
const maxPendingReads = 64

// maxGrantReportBody is PUT /v1/grant-reports/{cluster}'s body cap.
const maxGrantReportBody = 1 << 20

// GrantReportRequest is PUT /v1/grant-reports/{cluster}'s body: the change ids the cluster's active grants list. InUse is, for
// each change of the last answer's Asked that the agent could look up, whether live objects carry its tree. Present and empty is
// an agent that answers and has nothing to say; absent (nil) is one that does not answer.
type GrantReportRequest struct {
	Changes []string        `json:"changes" contract:"required"`
	InUse   map[string]bool `json:"in_use,omitempty"`
}

// GrantReportResult is what a report did, and what the agent should hurry for: Granted is how many of the reported
// changes the core took (a change of another cluster, or not cleared, is not), Pending are this cluster's cleared
// changes that no report lists yet, and Holding counts its changes held for people (one of them may clear at any time).
// Asked are the superseded changes whose use the core does not know; absent when there is none.
type GrantReportResult struct {
	Cluster string   `json:"cluster"`
	Granted int      `json:"granted"`
	Pending []string `json:"pending"`
	Holding int      `json:"holding"`
	Asked   []string `json:"asked,omitempty"`
}

// readGrantReport reads a report's body. encoding/json takes a null for false, and a false ends a token, which is final: so a null
// for a change is refused.
func readGrantReport(r io.Reader) (GrantReportRequest, error) {
	var in struct {
		Changes []string         `json:"changes"`
		InUse   map[string]*bool `json:"in_use"`
	}
	if err := strictDecode(r, &in); err != nil {
		return GrantReportRequest{}, err
	}
	out := GrantReportRequest{Changes: in.Changes}
	if in.InUse == nil {
		return out, nil
	}
	out.InUse = make(map[string]bool, len(in.InUse))
	for id, used := range in.InUse {
		if used == nil {
			return GrantReportRequest{}, fmt.Errorf("in_use says null for %.200q: true or false", id)
		}
		out.InUse[id] = *used
	}
	return out, nil
}

// grantReports is the newest report per cluster.
type grantReports struct {
	mu sync.Mutex
	m  map[string]map[string]bool
}

func (g *grantReports) set(cluster string, ids []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[string]map[string]bool{}
	}
	s := make(map[string]bool, len(ids))
	for _, id := range ids {
		s[id] = true
	}
	g.m[cluster] = s
}

func (g *grantReports) has(cluster, id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.m[cluster][id]
}

func init() {
	routeTable = append(routeTable, Route{
		Method: "PUT", Path: "/v1/grant-reports/{cluster}", OperationID: "reportGranted", Auth: AuthProvider,
		MaxBody: maxGrantReportBody,
		Summary: "The change ids a cluster's agent has granted: cleared changes whose objects an active, valid grant now " +
			"lists. The set replaces the cluster's earlier one. GET /v1/clearances/{id} answers granted: true for a change in " +
			"it, which the PreSync wait Job waits for before it lets Argo CD sync. The answer lists the cluster's cleared " +
			"changes not yet reported (pending) and how many are held for people (holding), so the agent can run its grant " +
			"pass at once. asked are superseded changes whose use the core does not know: the agent looks for their tree on the " +
			"live objects and sends the report again with in_use, true or false for each. An agent that answers sends in_use in " +
			"every report, empty when it has nothing to say; one that leaves it out is not asked. The report writes no record; a " +
			"change that is not in use has its token revoked (deploy.revoke). Only a provider whose `protection` list pairs the caller's principal with this cluster.",
		Request:   GrantReportRequest{},
		Responses: append([]Response{{200, "what was taken, and what is still pending", GrantReportResult{}}}, errs(400, 401, 403, 404, 413, 503)...),
		serve:     func(s *Server) http.HandlerFunc { return s.reportGranted },
	})
}

func (s *Server) reportGranted(w http.ResponseWriter, r *http.Request) {
	p, prov, ok := s.caller(w, r)
	if !ok {
		return
	}
	if s.opt.Gate == nil {
		writeError(w, http.StatusNotFound, "the deployment gate is off")
		return
	}
	cluster := r.PathValue("cluster")
	if !protectionClusterRx.MatchString(cluster) {
		writeError(w, http.StatusBadRequest, "cluster is a name")
		return
	}
	if !prov.mayReportProtection(p.ID, cluster) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("%s may not report grants for cluster %q (provider %q)", p.ID, cluster, prov.Name))
		return
	}
	// A cluster belongs to the first provider that lists it: another provider's report for it is refused.
	for i := range s.opt.Providers {
		if o := &s.opt.Providers[i]; o.listsProtection(cluster) {
			if o.Name != prov.Name {
				writeError(w, http.StatusForbidden, fmt.Sprintf("cluster %q belongs to provider %q", cluster, o.Name))
				return
			}
			break
		}
	}
	body, err := readGrantReport(r.Body)
	if err != nil {
		bodyError(w, err)
		return
	}
	if body.Changes == nil {
		writeError(w, http.StatusBadRequest, "changes is required (an empty list withdraws every change)")
		return
	}
	if len(body.Changes) > MaxGrantReportChanges {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("changes is at most %d ids", MaxGrantReportChanges))
		return
	}
	for _, id := range body.Changes {
		if id == "" || len(id) > 200 {
			writeError(w, http.StatusBadRequest, "a change id is 1 to 200 bytes")
			return
		}
	}
	if len(body.InUse) > MaxGrantReportChanges {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("a report answers for at most %d changes", MaxGrantReportChanges))
		return
	}
	// First, so that a change revoked by this report is not counted as granted below.
	asked, err := s.opt.Gate.GrantReport(r.Context(), cluster, body.InUse)
	if err != nil {
		s.log.ErrorContext(r.Context(), "grant report: the use of superseded changes could not be taken", "cluster", cluster, "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the report could not be taken")
		return
	}
	now := s.opt.Clock()
	live, err := s.opt.Store.LiveTokens(r.Context(), cluster, now, token.MaxFeedEntries+1)
	if err != nil {
		s.log.ErrorContext(r.Context(), "grant report: tokens could not be read", "cluster", cluster, "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the report could not be taken")
		return
	}
	// Only a change this cluster has a live token for (cleared, not revoked, not expired) can be granted. A live token
	// already says its change was cleared; pending only has to leave out a superseded one (it keeps a live token until
	// its successor applies), which needs the change's record. Those reads are capped: pending is a hint to hurry, and
	// the cost of a report, sent every few seconds while anything is held, must not grow with the backlog.
	reported := make(map[string]bool, len(body.Changes))
	for _, id := range body.Changes {
		reported[id] = true
	}
	var taken []string
	pending := []string{}
	reads := 0
	for _, tk := range live {
		if reported[tk.ChangeID] {
			taken = append(taken, tk.ChangeID)
			continue
		}
		if reads >= maxPendingReads {
			continue
		}
		reads++
		c, err := s.opt.Store.Change(r.Context(), tk.ChangeID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			// Not a silent omission: an empty pending would tell the agent there is nothing to hurry for.
			s.log.ErrorContext(r.Context(), "grant report: a change could not be read", "cluster", cluster, "change", tk.ChangeID, "error", err.Error())
			writeError(w, http.StatusServiceUnavailable, "the report could not be taken")
			return
		}
		if changeCleared(c.Record) {
			pending = append(pending, tk.ChangeID)
		}
	}
	// The newest report to arrive wins. Two reports of one cluster can finish out of order (an older pass's report
	// landing after a newer one); that is accepted: the agent's next pass, within seconds while anything is held,
	// replaces it, and the admission policy, not this flag, refuses an unlisted write.
	s.grantReports.set(cluster, taken)
	holding, err := s.opt.Store.CountHolding(r.Context(), cluster)
	if err != nil {
		s.log.ErrorContext(r.Context(), "grant report: held changes could not be counted", "cluster", cluster, "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the report could not be taken")
		return
	}
	slices.Sort(pending)
	writeJSON(w, http.StatusOK, GrantReportResult{Cluster: cluster, Granted: len(taken), Pending: pending, Holding: holding, Asked: asked})
}

// changeCleared says whether a stored change record is in state cleared.
func changeCleared(rec json.RawMessage) bool {
	var c struct {
		State string `json:"state"`
	}
	return json.Unmarshal(rec, &c) == nil && c.State == "cleared"
}
