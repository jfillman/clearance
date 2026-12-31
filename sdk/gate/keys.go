package gate

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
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
	// ErrUnpinnedKey: signed by no pinned key (Config.TrustedKeys, TrustedThumbprints), even if the core serves the
	// key. It also matches ErrUnknownKey.
	ErrUnpinnedKey = token.ErrUnpinnedKey
	// ErrNoToken: the change has no token (a core with no signing key issues none).
	ErrNoToken = errors.New("gate: the change has no token")
)

type keyCache struct {
	fetch func(context.Context) (token.KeySet, []token.SkippedKey, error)
	now   func() time.Time

	mu      sync.Mutex
	keys    token.KeySet
	skipped []token.SkippedKey // the entries of keys' set that are of a kind this release does not know
	gen     uint64             // counts fetches, so concurrent misses refetch once
	fetched time.Time
}

// get is the key set to verify with, the entries skipped in it, and its generation. stale, when non-zero, is a generation that missed a key: it
// is refetched unless another caller already fetched past it.
func (k *keyCache) get(ctx context.Context, stale uint64) (token.KeySet, []token.SkippedKey, uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	fresh := k.keys != nil && k.now().Sub(k.fetched) < keyTTL
	if fresh && (stale == 0 || k.gen > stale) {
		return k.keys, k.skipped, k.gen, nil
	}
	ks, skipped, err := k.fetch(ctx)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("gate: fetching the core's keys: %w", err)
	}
	k.keys, k.skipped, k.fetched = ks, skipped, k.now()
	k.gen++
	return ks, skipped, k.gen, nil
}

// withKeys runs verify with the cached keys, and once more with a refetched set when it fails with an unknown key id.
func (k *keyCache) withKeys(ctx context.Context, verify func(token.KeySet) error) error {
	ks, skipped, gen, err := k.get(ctx, 0)
	if err != nil {
		return err
	}
	err = verify(ks)
	if !errors.Is(err, token.ErrUnknownKey) {
		return err
	}
	if ks, skipped, _, err = k.get(ctx, gen); err != nil {
		return err
	}
	return token.NoUsableKey(verify(ks), ks, skipped)
}

// fetchKeys reads GET /v1/keys through the client and parses it with the core's own JWKS rules.
func (r *Runner) fetchKeys(ctx context.Context) (token.KeySet, []token.SkippedKey, error) {
	set, err := r.core.Keys(ctx)
	if err != nil {
		return nil, nil, err
	}
	raw, err := trust.ServedJSON(set)
	if err != nil {
		return nil, nil, err
	}
	return token.ReadJWKS(raw)
}

// VerifyToken checks a clearance token, as the core served it for changeID, against the trusted keys and against
// what the gate described: the signature, the issuer, expiry, the nonce (the one the core served beside it), the
// change id, the commit, the target (scope, environment, app), the subject's kind and its root (tree_root for
// manifest-tree and for a kind loaded from a pack, plan_digest for terraform-plan) and the repository (the
// description's, compared without case, as the core keeps it in lower case). The trusted keys are the pinned ones when
// Config pins any (a token from another key is ErrUnpinnedKey), else the core's (GET /v1/keys). No token is
// ErrNoToken. Any error means: do not act on this change.
//
// The commit is not compared for a manifest tree described without a pull request (Source.PR 0): a pushed merge commit
// answers with the change that cleared the same tree on its pull request, whose token names that request's head
// (clearedByTree in internal/gate, which looks up by app, environment, cluster, repository and tree: all compared here).
func (r *Runner) VerifyToken(ctx context.Context, changeID string, d *Description, tv *TokenView) (*Claims, error) {
	if tv == nil {
		return nil, ErrNoToken
	}
	// An empty expectation is not checked by token.Verify, so what binds the token must be there to bind it.
	if changeID == "" || d.Subject.Kind == "" || d.Subject.Root == "" {
		return nil, errors.New("gate: verifying a token needs the change id and the description's subject kind and root")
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
	if d.Subject.Kind == KindManifestTree && d.Source.PR == 0 && !token.Placeholder(d.Subject.Root) {
		exp.Commit = ""
	}
	opts := token.Options{Issuer: r.issuer, Now: r.now, Expect: exp, Nonces: liveNonce(tv.Nonce)}
	var c *Claims
	err = r.withTrustedKeys(ctx, func(ks token.KeySet) error {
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

// withTrustedKeys runs verify with the keys this gate trusts. Unpinned: the core's keys, cached (withKeys). Pinned:
// the held keys first, then, when a pinned thumbprint has no held key, the core's keys whose recomputed thumbprint is
// pinned; a signature by no pinned key is ErrUnpinnedKey.
func (r *Runner) withTrustedKeys(ctx context.Context, verify func(token.KeySet) error) error {
	if r.pin == nil {
		return r.keys.withKeys(ctx, verify)
	}
	if held := r.pin.Held(); len(held) > 0 {
		err := verify(held)
		if !errors.Is(err, token.ErrUnknownKey) || !r.pin.NeedsFetch() {
			return token.Unpinned(err)
		}
	}
	return token.Unpinned(r.keys.withKeys(ctx, func(ks token.KeySet) error { return verify(r.pin.Filter(ks)) }))
}

// Pinned says whether the gate pins the core's key (Config.TrustedKeys or TrustedThumbprints).
func (r *Runner) Pinned() bool { return r.pin != nil }

// RequireToken says a cleared change may land only with a token that verifies: Config.RequireToken is set, or the gate
// pins the core's key.
func (r *Runner) RequireToken() bool { return r.require }

// LoadTrustedKeys reads Config.TrustedKeys from a file: PEM "PUBLIC KEY" blocks (as `clearance keys thumbprint --out`
// writes one) or a JWKS (as GET /v1/keys serves one, taken out of band). Every key must be ECDSA P-256; a private
// key, an empty file or one over 64 KiB is an error. An entry of a JWKS that is of a kind this release does not know is
// skipped, and named on stderr; a file with no other key is an error.
func LoadTrustedKeys(path string) ([]*ecdsa.PublicKey, error) {
	keys, err := token.ReadPublicKeys(path, "trusted keys", os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("gate: trusted keys: %w", err)
	}
	return keys, nil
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
// against the trusted keys (the pinned ones when Config pins any, as for VerifyToken, else the core's): the signature, the issuer (opts.Issuer, or Config.Issuer when empty), the cluster, the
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
	err := r.withTrustedKeys(ctx, func(ks token.KeySet) error {
		var verr error
		f, verr = token.VerifyFeed(raw, ks, opts)
		return verr
	})
	return f, err
}
