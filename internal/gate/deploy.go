package gate

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"clearancehq.dev/clearance/internal/pycompat"
	"clearancehq.dev/clearance/internal/store"
)

// DeploymentResult is deployment_requested's answer.
type DeploymentResult struct {
	Answer   *string `json:"answer"`
	Rule     *string `json:"rule"`
	Comment  string  `json:"comment"`
	Change   *string `json:"change"`
	AuditSeq any     `json:"audit_seq"`
	// Closed: a later request of the same run and environment took this one's place; nothing is to be sent for it.
	Closed bool `json:"-"`
	// Quiet: the request waits, and GitHub already took an approval of the same run and environment, so no status report
	// may follow it. The answer is still sent once there is one.
	Quiet bool `json:"-"`
}

// DeploymentRequested is Gateway.deployment_requested: GitHub asks whether a GitHub Actions deployment of head
// from repo to environment may go. GitHub names no application, so the answer is of every change registered for that commit
// and environment (matched on repo, head and the environment's name lowercased), and of the changes of other
// commits that answered its registration (store.CommitChange): one that is denied, expired, superseded, degraded or an exception rejects, unless its
// application, cluster and kind have a newer change; else one that holds waits, and the run is answered when the last is
// decided; all cleared approves; no change at all rejects (DG-UNREGISTERED). Each request is a deploy.request record by
// app:<installation> on each change found.
//
// deploymentID is GitHub's id of the deployment, 0 when the event has none. A request has one entry, on one change. GitHub asks
// again under the same run when a run is run again, with a new id: the entries of the run and environment that GitHub has not
// taken are closed (closeRequests), because its answer names only those two, and the new request is judged by itself. The same
// id again is the same request. With 0 a run and environment have one request for good.
func (s *Service) DeploymentRequested(ctx context.Context, installation, repo, head, environment string, runID int64, callbackURL string, deploymentID int64) (DeploymentResult, error) {
	var out DeploymentResult
	repo, env := strings.ToLower(repo), strings.ToLower(environment)
	principal := "app:" + installation
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		var d deploySet
		if !s.Config.Off {
			var err error
			if d, err = deploySetOf(ctx, tx, repo, head, env, w.now, nil); err != nil {
				return err
			}
		}
		asked, err := requestsOf(ctx, tx, d, repo, runID, environment)
		if err != nil {
			return err
		}
		c, entry, closed := asked.find(d, deploymentID)
		if closed {
			rec := w.record(principal, nil, "deploy.request", c, "allow", nil,
				fmt.Sprintf("deployment run %d to %s: a later request of this run took its place; nothing is sent", runID, environment),
				map[string]any{"run": runID, "environment": environment}, approverFields(c))
			id := c.ID
			out = DeploymentResult{Change: &id, AuditSeq: recordSeq(rec), Closed: true}
			return nil
		}
		if entry == nil {
			w.closeRequests(asked, principal)
		}
		if d.onlySuperseded() {
			why := fmt.Sprintf("no change is registered for %s to %s; register it first (the CI "+
				"system's gate check, or `clearance register` in this workflow before the deploy job)", pycompat.Truncate(head, 7), environment)
			if len(d.all) > 0 {
				why = d.replaced(environment)
			}
			rec := w.append(store.Event{
				"ts": pycompat.ISO(w.now), "task_id": nil, "session": nil, "parent": nil, "principal": principal,
				"agent": nil, "tool": "deploy.request", "tier": nil, "decision": "deny", "rule": "DG-UNREGISTERED",
				"target":      repo + "@" + pycompat.Truncate(head, 7),
				"args_sha256": pycompat.ArgsDigest(map[string]any{"run": runID, "environment": environment}),
				"result":      fmt.Sprintf("deployment run %d to %s: rejected", runID, environment), "boundary": "deployment",
				"policy": baselineGroup(s.Policy)})
			out = DeploymentResult{Answer: strp("rejected"), Rule: strp("DG-UNREGISTERED"), Comment: why, AuditSeq: recordSeq(rec)}
			return nil
		}
		answer, on := d.judge()
		if entry == nil {
			c = on[len(on)-1].Change
			c.Deployments = append(c.Deployments, Deployment{RunID: runID, Environment: environment, Installation: installation,
				CallbackURL: callbackURL, RequestedAt: pycompat.ISO(w.now)})
			entry = &c.Deployments[len(c.Deployments)-1]
		}
		if entry.Answer == nil && answer != nil {
			at := pycompat.ISO(w.now)
			entry.Answer, entry.AnsweredAt, entry.Delivered = answer, &at, false
		}
		c.UpdatedAt = PyTime{w.now}
		w.put(c)
		if err := asked.note(ctx, tx, store.DeploymentRequest{Repo: repo, RunID: runID, Environment: environment, DeploymentID: deploymentID, Head: head, ChangeID: c.ID, At: w.now}); err != nil {
			return err
		}
		word := "waiting"
		if entry.Answer != nil {
			word = *entry.Answer
		}
		var seq any
		for i, t := range d.all {
			rec := w.record(principal, nil, "deploy.request", t.Change, "allow", nil, d.result(runID, environment, word, t, i, len(d.all)),
				map[string]any{"run": runID, "environment": environment}, t.approvers(w.now))
			if seq == nil || t.ID == c.ID {
				seq = recordSeq(rec)
			}
		}
		id := c.ID
		out = DeploymentResult{Answer: entry.Answer, Comment: d.comment(entry.Answer, d.behind(c, *entry)), Change: &id, AuditSeq: seq,
			Quiet: entry.Answer == nil && asked.approved()}
		return nil
	})
	return out, err
}

// answeredSet is what the deployment of an entry on c depends on: the changes of the commit GitHub asked about, which is c's
// own unless c is another commit's with the same tree. The id is the request's: the last one of its run and environment.
func answeredSet(ctx context.Context, r store.Reader, c *Change, entry Deployment, now time.Time) (deploySet, int64, error) {
	head, id := c.Head, int64(0)
	stored, err := r.DeploymentRequests(ctx, c.Repo, entry.RunID, entry.Environment)
	if err != nil {
		return deploySet{}, 0, err
	}
	for _, q := range stored {
		id = q.DeploymentID
		if q.ChangeID == c.ID {
			head = q.Head
		}
	}
	d, err := deploySetOf(ctx, r, c.Repo, head, strings.ToLower(entry.Environment), now, map[string]*Change{c.ID: c})
	return d, id, err
}

// approverFields are who cleared c, on a record the GitHub App writes as itself (app:<installation>): the people,
// or cleared_by "policy". Nothing for a change that is not cleared.
func approverFields(c *Change) map[string]any {
	if c.State != StateCleared {
		return nil
	}
	return clearedFields(c, "")
}

// Undelivered is one answered deployment GitHub has not taken yet: the entry plus its change, repo and comment.
type Undelivered struct {
	Deployment
	DeploymentID int64  `json:"-"` // the request it answers (store.DeploymentRequest)
	Change       string `json:"change"`
	Repo         string `json:"repo"`
	Comment      string `json:"comment"`
}

// UndeliveredDeployments is Gateway.undelivered_deployments: answered but not yet taken, oldest first.
func (s *Service) UndeliveredDeployments(ctx context.Context) ([]Undelivered, error) {
	if s.Config.Off {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, err := loadAll(s.Store.ChangesUndelivered(ctx))
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	var out []Undelivered
	for _, c := range cs {
		for _, d := range c.Deployments {
			if d.Answer != nil && *d.Answer != "" && !d.Delivered {
				set, id, err := answeredSet(ctx, s.Store, c, d, s.now())
				if err != nil {
					return nil, fmt.Errorf("gate: %w", err)
				}
				out = append(out, Undelivered{d, id, c.ID, c.Repo, set.comment(d.Answer, set.behind(c, d))})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return deref(out[i].AnsweredAt) < deref(out[j].AnsweredAt) })
	return out, nil
}

// RecheckApproval is the last look at an approval before it is sent (again): GitHub may not have taken it for a long time, and
// the changes may have moved since. u is an entry of UndeliveredDeployments; the answer is what to send for it now, and false when nothing
// is. An approval that the rule no longer gives does not stay: the entry gets a rejection, or it waits again on a change that holds, and is
// answered when that one is decided. Each is a deploy.request record on the changes that block. An approval that now stands on a
// change it did not stand on when it was given gets the time of now, so that its delivery is recorded on that one too. The comment names
// the changes it stands on now.
func (s *Service) RecheckApproval(ctx context.Context, u Undelivered) (Undelivered, bool, error) {
	if s.Config.Off {
		return u, false, nil
	}
	send := false
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		c, err := load(ctx, tx, u.Change)
		if err != nil || c == nil {
			return err
		}
		i := slices.IndexFunc(c.Deployments, func(e Deployment) bool {
			return e.RunID == u.RunID && e.Environment == u.Environment && !e.Delivered && deref(e.Answer) == "approved"
		})
		if i < 0 {
			return nil
		}
		entry := c.Deployments[i]
		d, id, err := answeredSet(ctx, tx, c, entry, w.now)
		if err != nil || id != u.DeploymentID {
			return err
		}
		answer, on := strp("rejected"), []deployTarget{d.target(c)} // nothing left to stand on
		if len(d.all) > 0 {
			answer, on = d.judge()
		}
		at, word := pycompat.ISO(w.now), "waiting"
		if deref(answer) == "approved" {
			send = true
			u.Comment = d.comment(answer, on)
			if missingFrom(d.behind(c, entry), on) {
				// Another change of the commit was cleared since: it is an approval of now, on all of them. Only this way round:
				// behind always has c, which keeps the entry, also when the commit's link has moved away from it.
				entry.AnsweredAt = &at
				c.Deployments[i] = entry
				u.Deployment = entry
				c.UpdatedAt = PyTime{w.now}
				w.put(c)
			}
			return nil
		}
		if answer != nil {
			word, send = *answer, true
			entry.Answer, entry.AnsweredAt = answer, &at
			c.Deployments[i] = entry
			u.Deployment, u.Comment = entry, d.comment(answer, on)
		} else {
			// Only the changes of the commit itself wake a waiting entry (answerDeployments), and the one that holds is one of them.
			entry.Answer, entry.AnsweredAt = nil, nil
			c.Deployments = slices.Delete(c.Deployments, i, i+1)
			keeps := on[len(on)-1].Change
			keeps.Deployments = append(keeps.Deployments, entry)
			if keeps.ID != c.ID {
				keeps.UpdatedAt = PyTime{w.now}
				w.put(keeps)
				rows, err := tx.DeploymentRequests(ctx, c.Repo, u.RunID, u.Environment)
				if err != nil {
					return err
				}
				if n := len(rows); n > 0 {
					rows[n-1].ChangeID = keeps.ID
					if err := tx.PutDeploymentRequest(ctx, rows[n-1]); err != nil {
						return err
					}
				}
			}
		}
		c.UpdatedAt = PyTime{w.now}
		w.put(c)
		for _, t := range on {
			w.record("app:"+entry.Installation, nil, "deploy.request", t.Change, "allow", nil,
				fmt.Sprintf("deployment run %d to %s: the approval that GitHub had not taken is withdrawn; now %s", u.RunID, u.Environment, word),
				map[string]any{"run": u.RunID, "environment": u.Environment}, t.approvers(w.now))
		}
		return nil
	})
	return u, send && err == nil, err
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// DeploymentDelivered is Gateway.deployment_delivered: GitHub took the answer; the entry is delivered and the answer
// is a deploy.answer record by app:<installation>: an approval on each change it stands on, with that change's approvers, a
// rejection on one that blocks. deploymentID is the request the answer was for (Undelivered): once a later request took its place,
// nothing is marked. It returns the record of the entry's change (or the only one), nil when nothing matched.
func (s *Service) DeploymentDelivered(ctx context.Context, changeID string, runID int64, environment string, deploymentID int64) (store.Record, error) {
	if s.Config.Off {
		return nil, nil
	}
	var out store.Record
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		c, err := load(ctx, tx, changeID)
		if err != nil || c == nil {
			return err
		}
		for i := range c.Deployments {
			d := &c.Deployments[i]
			if d.RunID == runID && d.Environment == environment && !d.Delivered {
				set, id, err := answeredSet(ctx, tx, c, *d, w.now)
				if err != nil || id != deploymentID {
					return err
				}
				at := pycompat.ISO(w.now)
				d.Delivered, d.DeliveredAt = true, &at
				c.UpdatedAt = PyTime{w.now}
				w.put(c)
				answer := deref(d.Answer)
				decision, rule := "allow", (*string)(nil)
				if answer != "approved" {
					decision, rule = "deny", strp("DG-NOT-CLEARED")
				}
				on := set.behind(c, *d)
				if answer != "approved" {
					on = on[len(on)-1:] // one of the changes that block
				}
				for i, t := range on {
					rec := w.record("app:"+d.Installation, nil, "deploy.answer", t.Change, decision, rule,
						set.result(runID, environment, pycompat.Str(strOrNil(d.Answer)), t, i, len(on)),
						map[string]any{"run": runID, "environment": environment, "answer": strOrNil(d.Answer)}, t.approvers(w.now))
					if out == nil || t.ID == c.ID {
						out = rec
					}
				}
				return nil
			}
		}
		return nil
	})
	return out, err
}
