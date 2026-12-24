package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// Token and grant-feed verification against the core's keys (GET /v1/keys). The key set is cached for keyTTL; a
// token or feed signed by a key id the cached set does not hold refetches it once (the core rotated its key), and
// whatever the refetch holds is final for that verification. A key the core stops publishing is dropped at the next
// fetch: at most keyTTL later, or sooner when a rotation is noticed.

// keyTTL is how long a fetched key set is used before it is fetched again.
const keyTTL = 5 * time.Minute

// The verification errors, told apart with errors.Is. Every one of them means: do not act on this token or feed.
var (
	ErrUnknownKey     = token.ErrUnknownKey
	ErrSignature      = token.ErrSignature
	ErrExpired        = token.ErrExpired
	ErrReplay         = token.ErrReplay
	ErrDigestMismatch = token.ErrDigestMismatch
	ErrFeedReplay     = token.ErrFeedReplay
	ErrFeedCluster    = token.ErrFeedCluster
	ErrFeedIncomplete = token.ErrFeedIncomplete
)

type keyCache struct {
	fetch func(context.Context) (token.KeySet, error)
	now   func() time.Time

	mu      sync.Mutex
	keys    token.KeySet
	gen     uint64 // counts fetches, so concurrent misses refetch once
	fetched time.Time
}

// get is the key set to verify with and its generation. stale, when non-zero, is a generation that missed a key: it
// is refetched unless another caller already fetched past it.
func (k *keyCache) get(ctx context.Context, stale uint64) (token.KeySet, uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	fresh := k.keys != nil && k.now().Sub(k.fetched) < keyTTL
	if fresh && (stale == 0 || k.gen > stale) {
		return k.keys, k.gen, nil
	}
	ks, err := k.fetch(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("gate: fetching the core's keys: %w", err)
	}
	k.keys, k.fetched = ks, k.now()
	k.gen++
	return ks, k.gen, nil
}

// withKeys runs verify with the cached keys, and once more with a refetched set when it fails with an unknown key id.
func (k *keyCache) withKeys(ctx context.Context, verify func(token.KeySet) error) error {
	ks, gen, err := k.get(ctx, 0)
	if err != nil {
		return err
	}
	err = verify(ks)
	if !errors.Is(err, token.ErrUnknownKey) {
		return err
	}
	if ks, _, err = k.get(ctx, gen); err != nil {
		return err
	}
	return verify(ks)
}

// fetchKeys reads GET /v1/keys through the client and parses it with the core's own JWKS rules.
func (r *Runner) fetchKeys(ctx context.Context) (token.KeySet, error) {
	set, err := r.core.Keys(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return token.ParseJWKS(raw)
}

// VerifyToken checks a clearance token, as the core served it for changeID, against the core's keys and against
// what the gate described: the signature, the issuer, expiry, the nonce (the one the core served beside it), the
// change id, the commit, the target (scope, environment, app) and the subject's root (tree_root for manifest-tree
// and for a kind loaded from a pack, plan_digest for terraform-plan) and kind. The token's repository must be the
// description's too (compared without case, as the core keeps it in lower case).
func (r *Runner) VerifyToken(ctx context.Context, changeID string, d *Description, tv *TokenView) (*Claims, error) {
	if tv == nil {
		return nil, errors.New("gate: the change has no token")
	}
	raw, err := json.Marshal(tv.DSSE)
	if err != nil {
		return nil, err
	}
	exp := token.Expect{ClearanceID: changeID, Commit: d.Source.Commit, Cluster: d.Target.Scope, Kind: d.Subject.Kind}
	switch d.Subject.Kind {
	case KindTerraformPlan:
		exp.PlanDigest = d.Subject.Root
	case KindManifestTree:
	default: // a kind loaded from a pack: the token's tree_root is the description's root
	}
	opts := token.Options{Issuer: r.issuer, Now: r.now, Expect: exp, Nonces: liveNonce(tv.Nonce)}
	var c *Claims
	err = r.keys.withKeys(ctx, func(ks token.KeySet) error {
		var verr error
		c, verr = token.Verify(ctx, raw, ks, opts)
		return verr
	})
	if err != nil {
		return nil, err
	}
	// What token.Expect does not hold: the root in either form the core keeps it, and the rest of the target.
	if d.Subject.Kind != KindTerraformPlan && strings.TrimPrefix(c.Subjects.TreeRoot, "sha256:") != strings.TrimPrefix(d.Subject.Root, "sha256:") {
		return nil, fmt.Errorf("%w: the tree root is %q, not %q", ErrDigestMismatch, c.Subjects.TreeRoot, d.Subject.Root)
	}
	if c.Subjects.Kind != d.Subject.Kind {
		return nil, fmt.Errorf("%w: the token is for a %s change", ErrDigestMismatch, c.Subjects.Kind)
	}
	if c.Target.Cluster != d.Target.Scope || c.Target.Env != d.Target.Environment || c.Target.App != d.Target.App {
		return nil, fmt.Errorf("%w: the token is for %s on %s/%s, not %s on %s/%s", ErrDigestMismatch, c.Target.App,
			c.Target.Cluster, c.Target.Env, d.Target.App, d.Target.Scope, d.Target.Environment)
	}
	if !strings.EqualFold(c.Subjects.Repo, d.Source.Repo) {
		return nil, fmt.Errorf("%w: the token is for repository %q, not %q", ErrDigestMismatch, c.Subjects.Repo, d.Source.Repo)
	}
	return c, nil
}

// liveNonce accepts only the nonce the core served with the token: the clearance's live issuance.
type liveNonce string

func (n liveNonce) CheckNonce(_ context.Context, c *token.Claims) error {
	if n == "" || c.Nonce != string(n) {
		return fmt.Errorf("%w: nonce %q", token.ErrReplay, c.Nonce)
	}
	return nil
}

// VerifyFeed checks a signed grant feed (the DSSE envelope's JSON, as GET /v1/grant-feeds/{cluster} serves it)
// against the core's keys: the signature, the issuer (opts.Issuer, or Config.Issuer when empty), the cluster, the
// sequence within its epoch (opts.MinSeq, opts.Epoch: what the reader accepted last) and freshness. Matching the
// tokens served beside it is Feed.Match.
func (r *Runner) VerifyFeed(ctx context.Context, raw []byte, opts FeedOptions) (*Feed, error) {
	if opts.Issuer == "" {
		opts.Issuer = r.issuer
	}
	if opts.Now == nil {
		opts.Now = r.now
	}
	var f *Feed
	err := r.keys.withKeys(ctx, func(ks token.KeySet) error {
		var verr error
		f, verr = token.VerifyFeed(raw, ks, opts)
		return verr
	})
	return f, err
}
