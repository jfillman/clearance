package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
)

// verifier checks a cleared answer's clearance token against the pinned thumbprints and against what this Job waits for,
// which the plugin gave it (cmp/job.go) and the answer does not decide. The key itself is read from the core each time: only
// one whose thumbprint is pinned is used.
func verifier(t trust.Trust, want trust.Want, keys func(context.Context) (*client.JWKS, error), now func() time.Time) func(context.Context, *client.ClearanceAnswer) error {
	return func(ctx context.Context, a *client.ClearanceAnswer) error {
		if a.Token == nil {
			return trust.ErrNoToken
		}
		env, err := json.Marshal(a.Token.DSSE)
		if err != nil {
			return err
		}
		set, err := keys(ctx)
		if err != nil {
			return err
		}
		raw, err := trust.ServedJSON(set)
		if err != nil {
			return err
		}
		served, skipped, err := token.ReadJWKS(raw)
		if err != nil {
			return err
		}
		_, err = t.Verify(ctx, env, t.Keys(served), now(), want)
		return token.NoUsableKey(err, served, skipped)
	}
}
