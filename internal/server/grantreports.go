package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"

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
// Who may report is the provider's `protection` list ("<principal glob>=<cluster>"), as for PUT /v1/protection/{cluster}.

// MaxGrantReportChanges bounds one report (a feed lists at most token.MaxFeedEntries tokens).
const MaxGrantReportChanges = token.MaxFeedEntries

// maxGrantReportBody is PUT /v1/grant-reports/{cluster}'s body cap.
const maxGrantReportBody = 1 << 20

// GrantReportRequest is PUT /v1/grant-reports/{cluster}'s body: the change ids the cluster's active grants list.
type GrantReportRequest struct {
	Changes []string `json:"changes" contract:"required"`
}

// GrantReportResult is what a report did, and what the agent should hurry for: Granted is how many of the reported
// changes the core took (a change of another cluster, or not cleared, is not), Pending are this cluster's cleared
// changes that no report lists yet, and Holding counts its changes held for people (one of them may clear at any time).
type GrantReportResult struct {
	Cluster string   `json:"cluster"`
	Granted int      `json:"granted"`
	Pending []string `json:"pending"`
	Holding int      `json:"holding"`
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
			"pass at once. Writes no record. Only a provider whose `protection` list pairs the caller's principal with this cluster.",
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
	var body GrantReportRequest
	if err := strictDecode(r.Body, &body); err != nil {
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
	now := s.opt.Clock()
	live, err := s.opt.Store.LiveTokens(r.Context(), cluster, now, token.MaxFeedEntries+1)
	if err != nil {
		s.log.ErrorContext(r.Context(), "grant report: tokens could not be read", "cluster", cluster, "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the report could not be taken")
		return
	}
	// Only a change this cluster has a live token for (cleared, not revoked, not expired) can be granted.
	var taken []string
	pending := []string{}
	for _, tk := range live {
		if slices.Contains(body.Changes, tk.ChangeID) {
			taken = append(taken, tk.ChangeID)
		} else if c, err := s.opt.Store.Change(r.Context(), tk.ChangeID); err == nil && changeCleared(c.Record) {
			// A superseded change keeps a live token until its successor applies: it is not awaiting a grant.
			pending = append(pending, tk.ChangeID)
		}
	}
	s.grantReports.set(cluster, taken)
	holding := 0
	held, err := s.opt.Store.ChangesHolding(r.Context())
	if err != nil {
		s.log.ErrorContext(r.Context(), "grant report: held changes could not be read", "cluster", cluster, "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the report could not be taken")
		return
	}
	for _, h := range held {
		var c struct {
			Cluster string `json:"cluster"`
		}
		if err := json.Unmarshal(h.Record, &c); err == nil && c.Cluster == cluster {
			holding++
		}
	}
	slices.Sort(pending)
	writeJSON(w, http.StatusOK, GrantReportResult{Cluster: cluster, Granted: len(taken), Pending: pending, Holding: holding})
}

// changeCleared says whether a stored change record is in state cleared.
func changeCleared(rec json.RawMessage) bool {
	var c struct {
		State string `json:"state"`
	}
	return json.Unmarshal(rec, &c) == nil && c.State == "cleared"
}
