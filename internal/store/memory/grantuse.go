package memory

import (
	"context"
	"errors"
	"sort"

	"github.com/jfillman/clearance/internal/store"
)

func cloneUse(u store.GrantUse) store.GrantUse {
	if u.ReportedAt != nil {
		at := *u.ReportedAt
		u.ReportedAt = &at
	}
	return u
}

func (t *tx) PutGrantUse(ctx context.Context, u store.GrantUse) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if u.ChangeID == "" {
		return errors.New("memory: a grant's use needs a change id")
	}
	u = cloneUse(u)
	t.uses[u.ChangeID] = &u
	return nil
}

func (t *tx) DeleteGrantUse(ctx context.Context, changeID string) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	t.uses[changeID] = nil
	return nil
}

func (t *tx) PutGrantAnswers(ctx context.Context, cluster string, answers bool) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	t.answers[cluster] = answers
	return nil
}

func (s *Store) GrantUse(ctx context.Context, changeID string) (store.GrantUse, error) {
	v, err := s.view()
	if err != nil {
		return store.GrantUse{}, err
	}
	return v.grantUse(changeID)
}

func (t *tx) GrantUse(ctx context.Context, changeID string) (store.GrantUse, error) {
	v, err := t.view()
	if err != nil {
		return store.GrantUse{}, err
	}
	return v.grantUse(changeID)
}

func (v view) grantUse(changeID string) (store.GrantUse, error) {
	u := v.uses[changeID]
	if u == nil {
		return store.GrantUse{}, store.ErrNotFound
	}
	return cloneUse(*u), nil
}

func (s *Store) GrantUsesOpen(ctx context.Context, cluster string) ([]store.GrantUse, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.grantUses(func(u store.GrantUse) bool { return u.Cluster == cluster && !u.InUse }), nil
}

func (t *tx) GrantUsesOpen(ctx context.Context, cluster string) ([]store.GrantUse, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.grantUses(func(u store.GrantUse) bool { return u.Cluster == cluster && !u.InUse }), nil
}

func (s *Store) GrantUsesOf(ctx context.Context, cluster, env, app string) ([]store.GrantUse, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.grantUses(func(u store.GrantUse) bool { return u.Cluster == cluster && u.Env == env && u.App == app }), nil
}

func (t *tx) GrantUsesOf(ctx context.Context, cluster, env, app string) ([]store.GrantUse, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.grantUses(func(u store.GrantUse) bool { return u.Cluster == cluster && u.Env == env && u.App == app }), nil
}

func (v view) grantUses(keep func(store.GrantUse) bool) []store.GrantUse {
	out := []store.GrantUse{}
	for _, u := range v.uses {
		if u != nil && keep(*u) {
			out = append(out, cloneUse(*u))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ChangeID < out[j].ChangeID })
	return out
}

func (s *Store) GrantAnswers(ctx context.Context, cluster string) (bool, error) {
	v, err := s.view()
	if err != nil {
		return false, err
	}
	return v.answers[cluster], nil
}

func (t *tx) GrantAnswers(ctx context.Context, cluster string) (bool, error) {
	v, err := t.view()
	if err != nil {
		return false, err
	}
	return v.answers[cluster], nil
}
