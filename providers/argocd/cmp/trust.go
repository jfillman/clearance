package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
)

// What the plugin believes of the core's answer (docs/gate/trust-model.md).
//
// For everyone: the answer must be about the app, environment, cluster, repository and tree the plugin asked about; an
// outage serves only what was cleared at tier 0 or 1; and nothing is served more than maxRemembered after the core last
// confirmed it. These catch mistakes. They do not stop somebody who can answer in the core's place.
//
// With a pinned key (or CLEARANCE_REQUIRE_TOKEN): a cleared change is acted on only with its clearance token, signed by a
// trusted key and issued for the tree this run has in hand. The tier and the expiry come from the token. The token is
// remembered with the tree and checked again on every use, and a remembered stream is used only if it is, byte for byte,
// what this tree and this change are stamped as.

const (
	// maxRemembered is how long after the core last confirmed a tree it may still be served, whatever its expiry says.
	maxRemembered = 24 * time.Hour
	// maxClockStep is how far ahead of the clock a remembered confirmation may be: the clock was set back a little.
	maxClockStep = time.Minute
	// maxOutageTier is the highest tier served from memory while the core is unreachable (docs/gate.md, C-6).
	maxOutageTier = 1
)

// answer is the core's answer to a registration, checked. Entry is what to remember of it, set when it is cleared.
type answer struct {
	*client.Change
	Entry CacheEntry
}

// ask registers the change and checks the answer. Every caller that acts on an answer comes through here. root is the
// tree this run has in hand, which the answer and its token must be for. Its errors: client.ErrCoreUnavailable (the
// outage policy decides), a *CmpError for an answer that is not acted on, or the client's own.
func ask(ctx context.Context, d Deps, cfg Config, root string, req *client.ChangeRequest) (*answer, error) {
	now := d.Now()
	ch, err := registerInTime(ctx, d.Core, req)
	d.Stats.coreCall(err)
	if err != nil {
		return nil, err
	}
	refuse := func(code, summary string, err error) error {
		// Nothing remembered of this tree is served after an answer that is not believed.
		d.Cache.DropRenders(cfg.App, cfg.Env, cfg.Cluster, root)
		d.Cache.Drop(cfg.App, cfg.Env, cfg.Cluster, root)
		return newErr(code, summary, err)
	}
	if err := answersFor(cfg, root, &ch.Change); err != nil {
		return nil, refuse(CodeRefusedAnswer, "the core's answer is not about the change that was asked about; nothing syncs", err)
	}
	a := &answer{Change: &ch.Change}
	if ch.State != "cleared" {
		return a, nil
	}
	a.Entry = CacheEntry{ID: ch.ID, Tier: ch.Tier, Outage: ch.Outage, Tree: root, CachedAt: now, ExpiresAt: now.Add(cfg.CacheTTL), Held: heldClearOf(&ch.Change)}
	if exp, err := time.Parse(time.RFC3339Nano, ch.ExpiresAt); err == nil && !exp.IsZero() {
		switch {
		case now.Before(exp):
			a.Entry.ExpiresAt = exp
		case cfg.Trust.Require:
			// The version that runs, longer than its hold was good for: the core still says cleared, and its own expiry is over. The
			// token, which the core issues again only while the change counts, is the end of the entry (verify, below).
			a.Entry.ExpiresAt = now.Add(maxRemembered)
		} // Without a token nothing signed says how long it may be served: one CacheTTL, as set above.
	}
	if !cfg.Trust.Require {
		return a, nil
	}
	// The token, or for a change past its horizon the statement that its tree may still be rendered. Never both.
	var env *client.Envelope
	into := &a.Entry.Token
	if ch.Token != nil {
		env = &ch.Token.DSSE
	} else if ch.Render != nil {
		env, into = ch.Render, &a.Entry.Render
	}
	if env != nil {
		if *into, err = json.Marshal(env); err != nil {
			return nil, refuse(CodeRefusedToken, "the clearance token cannot be read; nothing syncs", err)
		}
		if a.Entry.Keys, err = tokenKeys(ctx, d, cfg, *env); err != nil {
			if errors.Is(err, client.ErrCoreUnavailable) {
				return nil, err
			}
			return nil, refuse(CodeRefusedToken, "the key of the clearance token could not be read; nothing syncs", err)
		}
	}
	if err := a.Entry.verify(ctx, cfg, d.Now()); err != nil {
		return nil, refuse(CodeRefusedToken, fmt.Sprintf("change %s has no clearance token this plugin trusts; nothing syncs", ch.ID), err)
	}
	return a, nil
}

// answersFor says how an answer differs from what was asked, or nil.
func answersFor(cfg Config, root string, ch *client.Change) error {
	repo, err := cfg.RepoName()
	if err != nil {
		return err
	}
	for _, f := range [][3]string{{"app", ch.App, cfg.App}, {"environment", ch.Env, cfg.Env}, {"cluster", ch.Cluster, cfg.Cluster},
		{"repository", strings.ToLower(ch.Repo), strings.ToLower(repo)}, {"tree", trust.Bare(ch.TreeDigest), trust.Bare(root)}} {
		if f[1] != f[2] {
			return fmt.Errorf("the core answered with change %q, whose %s is %q; the plugin asked about %q", ch.ID, f[0], f[1], f[2])
		}
	}
	return nil
}

// tokenKeys is the key set (a JWKS) to keep beside a token, for a check that has to take the key from the core: nil when
// the pinned key file covers every signature. Only the keys the token names are kept, and what they are worth is
// decided when they are used (trust.Trust.Keys: with a pin, only a key whose thumbprint is pinned).
func tokenKeys(ctx context.Context, d Deps, cfg Config, env client.Envelope) (json.RawMessage, error) {
	if !cfg.Trust.NeedsFetch() {
		return nil, nil
	}
	named := func(kid string) bool {
		return slices.ContainsFunc(env.Signatures, func(s client.Signature) bool { return s.KeyID == kid })
	}
	if cfg.Trust.Pin != nil {
		for kid := range cfg.Trust.Pin.Held() {
			if named(kid) {
				return nil, nil
			}
		}
	}
	set, err := inTime(ctx, "getKeys", d.Core.Keys)
	if err != nil {
		return nil, err
	}
	raw, err := trust.ServedJSON(set)
	if err != nil {
		return nil, err
	}
	// The whole set is judged here, because beside the token only the named keys are left: one bad key of ours refuses it, and
	// a set with no key that can be used is said to be one.
	ks, skipped, err := token.ReadJWKS(raw)
	if err != nil {
		return nil, err
	}
	if len(ks) == 0 && len(skipped) > 0 {
		return nil, token.NoUsableKey(token.ErrUnknownKey, ks, skipped)
	}
	keep := &client.JWKS{Keys: []client.JWK{}}
	for _, k := range set.Keys {
		if named(k.Kid) {
			keep.Keys = append(keep.Keys, k)
		}
	}
	return trust.ServedJSON(keep)
}

// verify checks the entry's token, or its render statement when it has no token, for this run (cfg) and the entry's tree,
// and takes the tier and the expiry from it.
func (e *CacheEntry) verify(ctx context.Context, cfg Config, now time.Time) error {
	repo, err := cfg.RepoName()
	if err != nil {
		return err
	}
	var served token.KeySet
	if len(e.Keys) > 0 {
		if served, err = token.ParseJWKS(e.Keys); err != nil {
			return err
		}
	}
	want := trust.Want{ID: e.ID, Root: e.Tree, App: cfg.App, Env: cfg.Env, Cluster: cfg.Cluster, Repo: repo}
	if len(e.Token) == 0 && len(e.Render) > 0 {
		r, err := cfg.Trust.VerifyRender(e.Render, cfg.Trust.Keys(served), now, want)
		if err != nil {
			return err
		}
		// The change's own expiry is the end of its hold, which is past: what bounds the entry is the statement.
		e.Tier, e.ExpiresAt = r.Tier, time.Unix(r.Expires, 0)
		return nil
	}
	c, err := cfg.Trust.Verify(ctx, e.Token, cfg.Trust.Keys(served), now, want)
	if err != nil {
		return err
	}
	e.Tier = c.Tier
	if exp := time.Unix(c.Expires, 0); exp.Before(e.ExpiresAt) {
		e.ExpiresAt = exp
	}
	return nil
}

// recall is what is remembered of a cleared tree and may still be served: Cache.Get, held to maxRemembered and, when a
// token is required, to a token that verifies now. An entry that does not hold is dropped.
func recall(ctx context.Context, d Deps, cfg Config, root string, now time.Time) (CacheEntry, bool) {
	e, ok := d.Cache.Get(cfg.App, cfg.Env, cfg.Cluster, root, now)
	if !ok {
		return CacheEntry{}, false
	}
	why := error(nil)
	switch age := now.Sub(e.CachedAt); {
	case age >= maxRemembered:
		why = fmt.Errorf("the core last confirmed it %s ago, more than %s", age.Round(time.Minute), maxRemembered)
	case age < -maxClockStep:
		why = fmt.Errorf("it says the core confirmed it %s from now", (-age).Round(time.Second))
	case cfg.Trust.Require:
		why = e.verify(ctx, cfg, now)
	}
	if why != nil {
		fmt.Fprintf(d.Stderr, "clearance: the remembered clearance %s of tree %s is not used: %v\n", e.ID, shortRes(root), why)
		d.Cache.Drop(cfg.App, cfg.Env, cfg.Cluster, root)
		return CacheEntry{}, false
	}
	return e, true
}

// servesInOutage is the outage policy for a remembered tree: its action lets it through, and its tier is one that can.
func (e CacheEntry) servesInOutage() bool {
	return e.Outage == "allow-and-record" && e.Tier >= 0 && e.Tier <= maxOutageTier
}

// intact is whether a remembered stream is what a cleared render of e.Tree is stamped as for change e.ID: the tree is
// computed again from the stream, and stamping it again gives the same bytes. The release annotation is the one value
// taken from the stream itself; it names a release and decides nothing.
func (e renderEntry) intact(cfg Config) error {
	t, err := CanonicalizeFor(e.Stream, cfg.Destination, cfg.ExtraCluster, cfg.Product)
	if err != nil {
		return err
	}
	if t.Root != e.Tree {
		return fmt.Errorf("its manifests are tree %s, not %s", shortRes(t.Root), shortRes(e.Tree))
	}
	t.Release = streamRelease(e.Stream, cfg)
	var buf bytes.Buffer
	if _, err := emit(t, &buf, Cleared, e.ID, cfg); err != nil {
		return err
	}
	if !bytes.Equal(buf.Bytes(), e.Stream) {
		return fmt.Errorf("its stamps are not those of change %s", e.ID)
	}
	return nil
}

// streamRelease is the release stamp of a stream's first object, under whichever prefix it is stamped.
func streamRelease(stream []byte, cfg Config) string {
	_, first, _ := bytes.Cut(stream, []byte("---\n"))
	first, _, _ = bytes.Cut(first, []byte("\n"))
	var o struct {
		Metadata struct {
			Annotations map[string]any `json:"annotations"`
		} `json:"metadata"`
	}
	if json.Unmarshal(first, &o) != nil {
		return ""
	}
	for _, key := range releaseKeys(cfg) {
		if v, _ := o.Metadata.Annotations[key].(string); v != "" {
			return v
		}
	}
	return ""
}

// releaseKeys are the annotations a release stamp can be under: the legacy prefix, and the product domain's when there is one.
func releaseKeys(cfg Config) []string {
	keys := []string{product.Names{}.Key("release")}
	if cfg.Product.Active() {
		keys = append(keys, cfg.Product.Names.Key("release"))
	}
	return keys
}

// checkStream is intact where a token is required, dropping an entry of store sub that is not.
func checkStream(d Deps, cfg Config, sub string, e renderEntry) bool {
	if !cfg.Trust.Require {
		return true
	}
	err := e.intact(cfg)
	if err != nil {
		fmt.Fprintf(d.Stderr, "clearance: the remembered render of change %s is not used: %v\n", e.ID, err)
		os.Remove(d.Cache.entryPath(sub, e.Key))
	}
	return err == nil
}

// unpinned is the warning of a plugin that trusts any core that answers.
const unpinned = "clearance: WARNING no trusted key is set (" + trust.EnvKeyFile + " or " + trust.EnvThumbprints +
	"): a cleared answer is believed without a signature that proves who gave it"
