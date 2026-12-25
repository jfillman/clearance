package memory

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/jfillman/clearance/internal/store"
)

// requestKey is clearance_deployment_requests' primary key.
type requestKey struct {
	repo        string
	run         int64
	environment string
	deployment  int64
}

func (t *tx) PutCommitChange(ctx context.Context, c store.CommitChange) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if c.ChangeID == "" {
		return errors.New("memory: a commit's change needs an id")
	}
	t.commits[[6]string{c.Repo, c.Head, c.Env, c.App, c.Cluster, c.Target}] = c
	return nil
}

func (t *tx) PutDeploymentRequest(ctx context.Context, d store.DeploymentRequest) error {
	v, err := t.view()
	if err != nil {
		return err
	}
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	k := requestKey{d.Repo, d.RunID, d.Environment, d.DeploymentID}
	if old, ok := v.requests[k]; ok {
		old.ChangeID = d.ChangeID
		d = old
	}
	t.requests[k] = d
	return nil
}

func (s *Store) CommitChanges(ctx context.Context, repo, head string) ([]store.CommitChange, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.commitChanges(repo, head), nil
}

func (t *tx) CommitChanges(ctx context.Context, repo, head string) ([]store.CommitChange, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.commitChanges(repo, head), nil
}

func (v view) commitChanges(repo, head string) []store.CommitChange {
	out := []store.CommitChange{}
	for _, c := range v.commits {
		if c.Repo == repo && c.Head == head {
			out = append(out, c)
		}
	}
	key := func(c store.CommitChange) string {
		return strings.Join([]string{c.Env, c.App, c.Cluster, c.Target}, "\x00")
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}

func (s *Store) DeploymentRequests(ctx context.Context, repo string, runID int64, environment string) ([]store.DeploymentRequest, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.deploymentRequests(repo, runID, environment), nil
}

func (t *tx) DeploymentRequests(ctx context.Context, repo string, runID int64, environment string) ([]store.DeploymentRequest, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.deploymentRequests(repo, runID, environment), nil
}

func (v view) deploymentRequests(repo string, runID int64, environment string) []store.DeploymentRequest {
	out := []store.DeploymentRequest{}
	for _, d := range v.requests {
		if d.Repo == repo && d.RunID == runID && d.Environment == environment {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.Before(out[j].At)
		}
		return out[i].DeploymentID < out[j].DeploymentID
	})
	return out
}
