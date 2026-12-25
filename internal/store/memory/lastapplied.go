package memory

import (
	"context"
	"errors"
	"sort"

	"github.com/jfillman/clearance/internal/store"
)

func (t *tx) PutLastApplied(ctx context.Context, l store.LastApplied) error {
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	if l.ChangeID == "" {
		return errors.New("memory: a target's last applied change needs an id")
	}
	t.last[[3]string{l.Cluster, l.Env, l.App}] = cloneLast(l)
	return nil
}

func cloneLast(l store.LastApplied) store.LastApplied {
	if l.InTime != nil {
		in := *l.InTime
		l.InTime = &in
	}
	return l
}

func (s *Store) LastApplied(ctx context.Context, cluster, env, app string) (store.LastApplied, error) {
	v, err := s.view()
	if err != nil {
		return store.LastApplied{}, err
	}
	return v.lastApplied(cluster, env, app)
}

func (t *tx) LastApplied(ctx context.Context, cluster, env, app string) (store.LastApplied, error) {
	v, err := t.view()
	if err != nil {
		return store.LastApplied{}, err
	}
	return v.lastApplied(cluster, env, app)
}

func (v view) lastApplied(cluster, env, app string) (store.LastApplied, error) {
	l, ok := v.last[[3]string{cluster, env, app}]
	if !ok {
		return store.LastApplied{}, store.ErrNotFound
	}
	return cloneLast(l), nil
}

func (s *Store) LapsedRunning(ctx context.Context, limit int) ([]string, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return v.lapsedRunning(limit), nil
}

func (t *tx) LapsedRunning(ctx context.Context, limit int) ([]string, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return v.lapsedRunning(limit), nil
}

func (v view) lapsedRunning(limit int) []string {
	out := []string{}
	for _, l := range v.last {
		tk, ok := v.tokens[l.ChangeID]
		if ok && tk.RevokedAt != nil && l.InTime != nil && *l.InTime && v.changes[l.ChangeID].State == store.StateCleared {
			out = append(out, l.ChangeID)
		}
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
