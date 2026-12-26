package gate

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// deployRequests is what GitHub asked about one run and environment so far, and the changes that keep the entries.
type deployRequests struct {
	runID       int64
	environment string
	rows        []store.DeploymentRequest // oldest first
	changes     []*Change                 // d's, and any other that a row names; no change twice
}

func requestsOf(ctx context.Context, r store.Reader, d deploySet, repo string, runID int64, environment string) (deployRequests, error) {
	q := deployRequests{runID: runID, environment: environment}
	for _, t := range d.all {
		if q.change(t.ID) == nil { // one plan can answer for two targets
			q.changes = append(q.changes, t.Change)
		}
	}
	var err error
	if q.rows, err = r.DeploymentRequests(ctx, repo, runID, environment); err != nil {
		return q, err
	}
	for _, row := range q.rows {
		if q.change(row.ChangeID) != nil {
			continue
		}
		c, err := load(ctx, r, row.ChangeID)
		if err != nil {
			return q, err
		}
		if c == nil {
			return q, fmt.Errorf("change %s, which keeps a deployment's entry, is not stored", row.ChangeID)
		}
		q.changes = append(q.changes, c)
	}
	return q, nil
}

func (q deployRequests) change(id string) *Change {
	for _, c := range q.changes {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (q deployRequests) is(e Deployment) bool {
	return e.RunID == q.runID && e.Environment == q.environment
}

// entry is the last entry of the run and environment on c: what came before it was taken by GitHub.
func (q deployRequests) entry(c *Change) *Deployment {
	for i := len(c.Deployments) - 1; i >= 0; i-- {
		if q.is(c.Deployments[i]) {
			return &c.Deployments[i]
		}
	}
	return nil
}

// find is the request's entry and the change that keeps it. Both are nil for a request not seen before. closed: the request
// is known and a later one took its place, so an event delivered late changes nothing.
func (q deployRequests) find(d deploySet, deploymentID int64) (c *Change, e *Deployment, closed bool) {
	if len(q.rows) == 0 {
		// Nothing is stored about the run: an entry of a core before the table is this request's, unless GitHub took its answer.
		// Then the event is a run that is run again, or in rare cases the same event again, which is answered twice.
		for _, t := range d.all {
			if e := q.entry(t.Change); e != nil && (deploymentID == 0 || !e.Delivered) {
				return t.Change, e, false
			}
		}
		return nil, nil, false
	}
	last := len(q.rows) - 1
	i := last
	if deploymentID != 0 { // an event without an id is of the last request
		i = slices.IndexFunc(q.rows, func(r store.DeploymentRequest) bool { return r.DeploymentID == deploymentID })
	}
	if i < 0 {
		return nil, nil, false
	}
	c = q.change(q.rows[i].ChangeID)
	if e = q.entry(c); i < last || e == nil {
		return c, nil, true
	}
	return c, e, false
}

// note stores the request and which change keeps its entry, once. Its time is after every earlier request's.
func (q deployRequests) note(ctx context.Context, tx store.Tx, row store.DeploymentRequest) error {
	if n := len(q.rows); n > 0 {
		if row.DeploymentID == 0 || slices.ContainsFunc(q.rows, func(r store.DeploymentRequest) bool { return r.DeploymentID == row.DeploymentID }) {
			return nil
		}
		if last := q.rows[n-1].At; !row.At.After(last) {
			row.At = last.Add(time.Microsecond)
		}
	}
	return tx.PutDeploymentRequest(ctx, row)
}

// approved: GitHub took an approval of the run and environment.
func (q deployRequests) approved() bool {
	return slices.ContainsFunc(q.changes, func(c *Change) bool {
		return slices.ContainsFunc(c.Deployments, func(e Deployment) bool { return q.is(e) && e.Delivered && deref(e.Answer) == "approved" })
	})
}

// closeRequests takes away the entries of the run and environment that GitHub has not taken, whatever change keeps them, each
// with a deploy.request record: GitHub asked again, and an answer names only the run and the environment, so an older one could be taken for
// the new request's. The entry goes, and is not marked, so an older core cannot answer it either.
func (w *writer) closeRequests(q deployRequests, principal string) {
	for _, c := range q.changes {
		var kept []Deployment
		var words []string
		for _, e := range c.Deployments {
			if !q.is(e) || e.Delivered {
				kept = append(kept, e)
				continue
			}
			word := "waiting"
			if e.Answer != nil {
				word = *e.Answer
			}
			words = append(words, word)
		}
		if len(words) == 0 {
			continue
		}
		c.Deployments, c.UpdatedAt = kept, PyTime{w.now}
		w.put(c)
		for _, word := range words {
			w.record(principal, nil, "deploy.request", c, "allow", nil,
				fmt.Sprintf("deployment run %d to %s: the earlier request (%s) is closed and not answered; GitHub asked again", q.runID, q.environment, word),
				map[string]any{"run": q.runID, "environment": q.environment}, approverFields(c))
		}
	}
}
