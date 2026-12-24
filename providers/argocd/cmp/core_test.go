package main

import (
	"context"
	"errors"

	"github.com/jfillman/clearance/client"
)

// The tests' cores answer with a change and no token. answered makes it the registration's answer: what the test left out
// of the change is what was asked about, as a core answers.
func answered(r *client.ChangeRequest, ch *client.Change, err error) (*client.RegisteredChange, error) {
	if err != nil || ch == nil {
		return nil, err
	}
	out := client.RegisteredChange{Change: *ch}
	fill := func(v *string, asked string) {
		if *v == "" {
			*v = asked
		}
	}
	fill(&out.App, r.App)
	fill(&out.Env, r.Env)
	fill(&out.Cluster, r.Cluster)
	fill(&out.Repo, r.Repo)
	fill(&out.TreeDigest, r.TreeDigest)
	return &out, nil
}

var errNoKeys = errors.New("this core serves no keys")

type registers interface {
	RegisterChange(context.Context, *client.ChangeRequest) (*client.Change, error)
}

func withToken(ctx context.Context, c registers, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	ch, err := c.RegisterChange(ctx, r)
	return answered(r, ch, err)
}

func (c *fakeCore) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, c, r)
}
func (c *fakeCore) Keys(context.Context) (*client.JWKS, error) { return nil, errNoKeys }

func (f coreFunc) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, f, r)
}
func (f coreFunc) Keys(context.Context) (*client.JWKS, error) { return nil, errNoKeys }

func (u unreachable) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, u, r)
}
func (u unreachable) Keys(context.Context) (*client.JWKS, error) {
	return nil, client.ErrCoreUnavailable
}

func (h holdAfter) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, h, r)
}
func (h holdAfter) Keys(context.Context) (*client.JWKS, error) { return nil, errNoKeys }

func (h decideDuring) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, h, r)
}
func (h decideDuring) Keys(context.Context) (*client.JWKS, error) { return nil, errNoKeys }

func (p inProcess) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, p, r)
}
func (p inProcess) Keys(context.Context) (*client.JWKS, error) { return nil, errNoKeys }

func (l *lockedCore) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	return withToken(ctx, l, r)
}
func (l *lockedCore) Keys(context.Context) (*client.JWKS, error) { return nil, errNoKeys }
