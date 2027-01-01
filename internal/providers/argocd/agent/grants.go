package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

type keyCache struct {
	set    token.KeySet
	at     time.Time
	unread []token.SkippedKey // what was served, when none of it is of a kind this release knows
}

const keyMaxAge = 5 * time.Minute

// verificationKeys is GET /v1/keys, cached; force refetches (an unknown key id: the core rotated). The second answer is what
// was served when none of it can be used, for the message.
func (a *Agent) verificationKeys(ctx context.Context, force bool) (token.KeySet, []token.SkippedKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	pin := a.cfg.Pin
	if pin != nil && !pin.NeedsFetch() {
		return pin.Held(), nil, nil // the agent holds every key it trusts
	}
	if !force && a.keys.set != nil && a.now().Sub(a.keys.at) < keyMaxAge {
		return a.keys.set, a.keys.unread, nil
	}
	raw, err := a.feeds.Keys(ctx)
	if err != nil {
		return nil, nil, err
	}
	set, unread, err := token.ReadJWKS(raw)
	if err != nil {
		return nil, nil, err
	}
	if len(set) > 0 {
		unread = nil
	}
	if pin != nil {
		set = pin.Filter(set) // clearance-api serves the feed and the keys: only a pinned key counts
	}
	a.keys = keyCache{set, a.now(), unread}
	return set, unread, nil
}

// unpinned names a key that is not a trusted one, when the agent has any (token.Unpinned).
func (a *Agent) unpinned(err error) error {
	if a.cfg.Pin == nil {
		return err
	}
	return token.Unpinned(err)
}

// feedBody is GET /v1/grant-feeds/{cluster}: the signed feed and the tokens listed beside it.
type feedBody struct {
	Feed   json.RawMessage `json:"feed"`
	Tokens []struct {
		ChangeID string         `json:"change_id"`
		DSSE     token.Envelope `json:"dsse"`
	} `json:"tokens"`
}

// verified is a feed that passed every check, with the claims of each token.
type verified struct {
	feed   *token.Feed
	claims []*token.Claims
	// Set by the grant pass (applyFeed): its one listing of the protected namespaces, what of the claims the grants are built
	// from, and the clearances that fit no grant in some protected namespace (grantenv.go).
	protected map[string]map[string]string
	fit       []*token.Claims
	not       []notFitting
	live      liveIn
}

// verifyFeed does steps 1 to 4 of docs/gate.md (The signed grant feed): the feed's signature, cluster, freshness
// and seq within its epoch, the tokens beside it exactly the entries, each token's signature and binding. Any failure
// leaves the grants alone.
func (a *Agent) verifyFeed(ctx context.Context, body []byte) (*verified, error) {
	var fb feedBody
	if err := json.Unmarshal(body, &fb); err != nil {
		return nil, fmt.Errorf("the grant feed answer: %w", err)
	}
	a.mu.Lock()
	epoch, seq := a.st.Epoch, a.st.Seq
	a.mu.Unlock()
	opts := token.FeedOptions{Issuer: a.cfg.Issuer, Cluster: a.cfg.Cluster, MinSeq: seq, Epoch: epoch, Now: a.now}
	var feed *token.Feed
	var keys token.KeySet
	var unread []token.SkippedKey
	for try := 0; ; try++ {
		var err error
		if keys, unread, err = a.verificationKeys(ctx, try > 0); err != nil {
			return nil, fmt.Errorf("%w: %w", errNoKeys, err)
		}
		if feed, err = token.VerifyFeed(fb.Feed, keys, opts); err == nil {
			break
		} else if !errors.Is(err, token.ErrUnknownKey) || try > 0 {
			return nil, a.unpinned(token.NoUsableKey(err, nil, unread))
		}
	}
	if feed.Epoch == "" {
		return nil, errors.New("the grant feed names no epoch (a core older than this agent): refused")
	}
	envs := map[string]token.Envelope{}
	for _, t := range fb.Tokens {
		if _, dup := envs[t.ChangeID]; dup {
			return nil, fmt.Errorf("%w: %s listed twice", token.ErrFeedIncomplete, t.ChangeID)
		}
		envs[t.ChangeID] = t.DSSE
	}
	if err := feed.Match(envs); err != nil {
		return nil, err
	}
	out := &verified{feed: feed}
	for _, e := range feed.Entries {
		raw, err := json.Marshal(envs[e.ChangeID])
		if err != nil {
			return nil, err
		}
		c, err := token.Verify(ctx, raw, keys, token.Options{Issuer: a.cfg.Issuer, Now: a.now,
			Expect: token.Expect{Cluster: a.cfg.Cluster}})
		if err != nil {
			return nil, fmt.Errorf("token of %s: %w", e.ChangeID, a.unpinned(err))
		}
		if c.Subject != e.ChangeID || c.Nonce != e.Nonce {
			return nil, fmt.Errorf("token of %s: is not the entry's issuance", e.ChangeID)
		}
		out.claims = append(out.claims, c)
	}
	return out, nil
}

// remember keeps the feed's epoch beside its seq (a new epoch restarts at 1).
func (a *Agent) remember(ctx context.Context, f *token.Feed) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.Epoch == f.Epoch && a.st.Seq == f.Seq {
		return nil
	}
	if a.st.Epoch != f.Epoch && a.st.Epoch != "" {
		a.log.Warn("the grant feed has a new epoch (the core's database was rebuilt or restored): seq starts again",
			"from", a.st.Epoch, "to", f.Epoch, "seq", f.Seq)
	}
	a.st.Epoch, a.st.Seq = f.Epoch, f.Seq
	return a.saveLocked(ctx)
}

// SyncGrants is one pass of the grant loop. It reads and verifies the feed and writes the grants from it. Whatever
// it finds, it then expires the grants whose time has passed, on the agent's own clock: a feed that cannot be read
// changes no grant, and the grants run out.
func (a *Agent) SyncGrants(ctx context.Context) error {
	err := a.fetchAndApply(ctx)
	if xerr := a.expireGrants(ctx); xerr != nil {
		err = errors.Join(err, xerr)
	}
	return err
}

// runGrants is the grant loop: a pass every GrantInterval, and every GrantFastInterval while the core's answer to the
// granted report says a change is held for people or cleared and not yet granted, so that a clear becomes a grant
// within seconds (CF-38).
func (a *Agent) runGrants(ctx context.Context) {
	for {
		if err := a.SyncGrants(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("loop failed", "loop", "grants", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.grantDelay()):
		}
	}
}

// grantDelay is the wait before the next grant pass.
func (a *Agent) grantDelay() time.Duration {
	if a.hurry.Load() && a.cfg.GrantFastInterval < a.cfg.GrantInterval {
		return a.cfg.GrantFastInterval
	}
	return a.cfg.GrantInterval
}

// grantedIDs are the changes of the verified feed whose every namespaced object an active, valid, unexpired grant lists
// at the cleared hash (in its own objects or in a carried tree): what admission now lets through (CF-38). So must a Namespace
// be that the change renders, where a grant is active in it. A change that names neither has nothing to wait for and counts.
func grantedIDs(claims []*token.Claims, grants []Grant, now time.Time) []string {
	has := map[string]map[string]map[string]bool{} // namespace -> object key -> the hashes an active grant lists
	add := func(ns, key, hash string) {
		if has[ns] == nil {
			has[ns] = map[string]map[string]bool{}
		}
		if has[ns][key] == nil {
			has[ns][key] = map[string]bool{}
		}
		has[ns][key][hash] = true
	}
	// Admission wants exactly one active grant per namespace: with two (a flip that could not deactivate the old one) a write
	// must pass both, so nothing in that namespace counts as granted.
	activeIn := map[string]int{}
	for _, g := range grants {
		if g.Active() {
			activeIn[g.Namespace]++
		}
	}
	for _, g := range grants {
		if !g.Active() || activeIn[g.Namespace] != 1 || g.Valid == nil || !*g.Valid || !expiryAfter(g.Spec.ExpiresAt, now) {
			continue
		}
		for k, o := range g.Spec.Objects {
			add(g.Namespace, k, o.Rendered)
		}
		for _, c := range g.Spec.Carried {
			if !expiryAfter(c.ExpiresAt, now) {
				continue
			}
			for k, o := range c.Objects {
				add(g.Namespace, k, o.Rendered)
			}
		}
	}
	var out []string
	for _, c := range claims {
		ok := true
		for _, o := range c.Objects {
			if ns := namespaceOf(o); ns != "" {
				// Only where a grant is active does a policy ask for the Namespace (withNamespaces). A change that creates its
				// namespace has none there yet, and must not wait for one.
				if activeIn[ns] > 0 && !has[ns][namespaceKey(ns)][o.Rendered] {
					ok = false
					break
				}
				continue
			}
			if o.Namespace == "" {
				continue
			}
			group, _, _ := strings.Cut(o.APIVersion, "/")
			if !strings.Contains(o.APIVersion, "/") {
				group = ""
			}
			if !has[o.Namespace][GrantKey(group, o.Kind, o.Name)][o.Rendered] {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, c.Subject)
		}
	}
	sort.Strings(out)
	return out
}

// reportGranted tells the core which cleared changes an active grant lists, after a grant pass, and notes from its answer
// whether to hurry (a change is held, or cleared and not yet granted). One call a pass; the core keeps the newest set,
// so a repeat changes nothing. A refusal or an unreachable core leaves the grants as written and the wait Job to its bound.
//
// The answer can ask whether superseded changes are still in use (grantuse.go). The agent then looks, and says so in a second
// report. unused is whether that report named a change that is not in use: the core took it off the feed.
func (a *Agent) reportGranted(ctx context.Context, v *verified) (unused bool, err error) {
	grants, err := a.kube.ListGrants(ctx)
	if err != nil {
		return false, fmt.Errorf("listing the grants to report them granted: %w", err)
	}
	// A change that gets no grant in a protected namespace is not granted, whatever is listed there, and there is nothing to hurry for.
	never := map[string]bool{}
	for _, n := range v.not {
		never[n.c.Subject] = true
	}
	ids := slices.DeleteFunc(grantedIDs(v.claims, grants, a.now()), func(id string) bool { return never[id] })
	asked, err := a.reportGrants(ctx, ids, map[string]bool{}, never)
	if err != nil || len(asked) == 0 {
		return false, err
	}
	// All the clearances, also those that fit no grant: the core asks what runs, and the answer gives no grant.
	inUse, err := a.usesOf(ctx, v.claims, asked)
	if len(inUse) == 0 {
		return false, err
	}
	if _, serr := a.reportGrants(ctx, ids, inUse, never); serr != nil {
		return false, errors.Join(err, serr)
	}
	for id, used := range inUse {
		a.log.Info("said whether a superseded change is in use", "change", id, "in_use", used)
		unused = unused || !used
	}
	return unused, err
}

// reportGrants is one granted report, with what the agent says about the changes it was asked for. It returns the changes that the
// core asks for. never are the changes that the agent does not grant: one that is pending does not shorten the wait for the next pass.
func (a *Agent) reportGrants(ctx context.Context, ids []string, inUse, never map[string]bool) (asked []string, err error) {
	res, err := a.core.ReportGranted(ctx, a.cfg.Cluster, &client.GrantReportRequest{Changes: ids, InUse: inUse})
	if refusesInUse(err) {
		res, err = a.core.ReportGranted(ctx, a.cfg.Cluster, &client.GrantReportRequest{Changes: ids})
	}
	if err != nil {
		var ae *client.APIError
		if errors.As(err, &ae) && (ae.Status == 403 || ae.Status == 404) && a.grantWarn.CompareAndSwap(false, true) {
			a.log.Warn("the core does not take granted reports from this agent: a PreSync wait Job waits for its bound (the provider's protection list must pair this agent's principal with the cluster)", "err", err)
		}
		return nil, fmt.Errorf("reporting the granted changes: %w", err)
	}
	a.grantWarn.Store(false)
	a.hurry.Store(res.Holding > 0 || slices.ContainsFunc(res.Pending, func(id string) bool { return !never[id] }))
	return res.Asked, nil
}

// fetchAndApply reads the feed and writes the grants from it. When the report after that named a change that is not in use, it
// does so once more: the grant of that change goes in this pass and not in the next one.
func (a *Agent) fetchAndApply(ctx context.Context) error {
	unused, err := a.applyFeed(ctx)
	if unused {
		_, again := a.applyFeed(ctx)
		err = errors.Join(err, again)
	}
	return err
}

func (a *Agent) applyFeed(ctx context.Context) (unused bool, err error) {
	body, err := a.feeds.Feed(ctx, a.cfg.Cluster)
	if err != nil {
		a.feedStats.results[feedUnavailable].Add(1)
		return false, fmt.Errorf("reading the grant feed (grants stay as they are): %w", err)
	}
	v, err := a.verifyFeed(ctx, body)
	a.feedStats.read(err, a.now())
	if err != nil {
		return false, fmt.Errorf("the grant feed is refused (grants stay as they are): %w", err)
	}
	a.noteClaims(v.claims)
	if err := a.remember(ctx, v.feed); err != nil {
		return false, fmt.Errorf("saving the feed's epoch and seq: %w", err)
	}
	have, err := a.kube.ListGrants(ctx)
	if err != nil {
		return false, fmt.Errorf("listing the grants: %w", err)
	}
	v.protected, err = a.kube.ProtectedNamespaces(ctx)
	if err != nil && ctx.Err() != nil {
		return false, err // the agent stops
	}
	a.noteUnlisted(err)
	if err != nil {
		// Said once, by noteUnlisted, and so not returned: the loop logs an error on every pass.
		rerr := a.withdrawGone(ctx, v.claims, have)
		unused, err = a.reportGranted(ctx, v)
		return unused, errors.Join(rerr, err)
	}
	a.noteUnlabelled(v.protected)
	core := a.coreProtects(ctx, v.claims, v.protected)
	if ctx.Err() != nil {
		return false, ctx.Err() // the agent stops
	}
	v.fit, v.not = fitting(v.claims, v.protected, core, have)
	look := a.newLook(ctx, have, v.protected)
	v.live = look.order
	want := desiredGrants(v.fit, a.now(), v.live)
	var rerr error
	switch {
	case a.cfg.OptIn.Enabled && a.optInSchemaOK(ctx, suspectPruned(have)):
		rerr = a.reconcileMerged(ctx, v, want, have)
	case a.cfg.OptIn.Enabled:
		rerr = a.reconcileFrozen(ctx, v, want, have)
	default:
		rerr = a.reconcileAll(ctx, v, want, have)
	}
	// After every pass, written or not (a repeat is cheap and idempotent): tell the core what the grants list now.
	unused, err = a.reportGranted(ctx, v)
	return unused, errors.Join(rerr, errors.Join(look.errs...), err, a.reportNotFitting(ctx, v.not))
}

// desiredGrants is one grant per cleared change and protected namespace it names, listing the change's objects in
// that namespace; the newest cleared grant of a namespace is the active one (the admission policy reads exactly one).
func desiredGrants(claims []*token.Claims, now time.Time, live liveIn) []Grant {
	type cand struct {
		g       Grant
		decided string
		iat     int64
	}
	var all []cand
	for _, c := range claims {
		byNS := map[string][]token.Object{}
		for _, o := range c.Objects {
			if o.Namespace != "" {
				byNS[o.Namespace] = append(byNS[o.Namespace], o)
			}
		}
		for ns, objs := range byNS {
			g := newGrant(c, ns)
			for _, o := range objs {
				group, _, _ := strings.Cut(o.APIVersion, "/")
				if !strings.Contains(o.APIVersion, "/") {
					group = ""
				}
				g.Spec.Objects[GrantKey(group, o.Kind, o.Name)] = GrantObject{Rendered: o.Rendered, Changed: o.Changed}
			}
			all = append(all, cand{g, c.Clearance.DecidedAt, c.IssuedAt})
		}
	}
	newest := map[string]int{}
	for i, c := range all {
		j, ok := newest[c.g.Namespace]
		if !ok {
			newest[c.g.Namespace] = i
			continue
		}
		b := all[j]
		if c.decided > b.decided || (c.decided == b.decided && (c.iat > b.iat || (c.iat == b.iat && c.g.Name > b.g.Name))) {
			newest[c.g.Namespace] = i
		}
	}
	out := make([]Grant, 0, len(all))
	for i, c := range all {
		if newest[c.g.Namespace] == i && expiryAfter(c.g.Spec.ExpiresAt, now) {
			c.g.Labels[LabelActive] = "true"
			// The active grant also carries the namespace's other live cleared trees (see carriedTrees).
			var others []carryCand
			for j, o := range all {
				if j != i && o.g.Namespace == c.g.Namespace {
					others = append(others, carryCand{o.g, o.decided, o.iat})
				}
			}
			c.g.Spec.Carried = carriedTrees(c.g, others, now, live)
		}
		out = append(out, c.g)
	}
	sortGrants(out)
	return out
}

func sortGrants(gs []Grant) {
	sort.Slice(gs, func(i, j int) bool { return gs[i].Namespace+"/"+gs[i].Name < gs[j].Namespace+"/"+gs[j].Name })
}

// newGrant is change c's grant in namespace ns, not active and with no objects yet.
func newGrant(c *token.Claims, ns string) Grant {
	g := Grant{Namespace: ns, Name: c.Subject, Labels: map[string]string{LabelManagedBy: ManagedBy,
		LabelChange: c.Subject, LabelApp: c.Target.App}}
	g.Spec.Subject.Commit, g.Spec.Subject.Tree = c.Subjects.Commit, c.Subjects.TreeRoot
	g.Spec.ExpiresAt = time.Unix(c.Expires, 0).UTC().Format(time.RFC3339)
	g.Spec.Clearance.ID, g.Spec.Clearance.Tier = c.Clearance.ID, c.Tier
	g.Spec.Objects = map[string]GrantObject{}
	return g
}

// liveIn is the order in which the active grant of a namespace carries trees when it cannot carry all: a lower number goes first.
type liveIn func(ns string) func(CarriedTree) int

// look gives that order. It reads the cluster once in a grant pass, and only when something asks.
type look struct {
	a    *Agent
	ctx  context.Context
	have []Grant // the grants in the cluster before the pass
	seen map[string]func(CarriedTree) int
	errs []error

	protected map[string]map[string]string // the pass's one listing (applyFeed)
}

func (a *Agent) newLook(ctx context.Context, have []Grant, protected map[string]map[string]string) *look {
	return &look{a: a, ctx: ctx, have: have, protected: protected, seen: map[string]func(CarriedTree) int{}}
}

// order is a liveIn: the trees that live objects carry, then all others alike.
//
// Without all of the live objects, not all of what runs is known. The trees that were seen still come first, because they do run. Then come
// those that the active grant lists now, in its own order, which an earlier pass made with the running versions first, and then the others. The pass reports the error and writes the grants all the same,
// so that no clearance and no revocation waits for it.
//
// A namespace that is not protected is not read: no policy asks for its grant, and the agent may have no right to list objects there.
//
// Only trees of clearances that fit the namespace come here (fitting). A version that runs on one that does not fit takes no place, and a
// namespace that is over the limit only with such clearances is not read.
func (l *look) order(ns string) func(CarriedTree) int {
	if f, ok := l.seen[ns]; ok {
		return f
	}
	var found live
	var err error
	if _, protected := l.protected[ns]; protected {
		if found, err = l.a.liveTrees(l.ctx, ns); err != nil {
			l.errs = append(l.errs, fmt.Errorf("looking for the versions that run, which the active grant carries first: %w", err))
		}
	}
	f := func(t CarriedTree) int {
		switch {
		case found.trees[trimSHA(t.Tree)]:
			return 0
		case err != nil:
			return 1 + heldOrder(l.have, ns, t)
		}
		return 1
	}
	l.seen[ns] = f
	return f
}

// heldOrder is t's place in the active grant of ns in have: first when the grant's own objects are t's, then as it is carried, and last
// when the grant does not list it. A merged grant's own objects are several changes', so the objects decide and not the grant's name.
func heldOrder(have []Grant, ns string, t CarriedTree) int {
	last := MaxCarried + 1
	for _, g := range have {
		if g.Namespace != ns || !g.Active() {
			continue
		}
		own := true
		for k, o := range t.Objects {
			own = own && g.Spec.Objects[k].Rendered == o.Rendered
		}
		if own {
			return 0
		}
		if i := slices.IndexFunc(g.Spec.Carried, func(c CarriedTree) bool { return c.Change == t.Change }); i >= 0 {
			last = min(last, 1+i)
		}
	}
	return last
}

type carryCand struct {
	g       Grant
	decided string
	iat     int64
}

// carriedTrees is what the active grant adds to its own objects: the objects of every other cleared change of the
// namespace that is still live in the feed and not past its own expiresAt on the agent's clock, newest first, at most
// MaxCarried changes. Only an object whose hash the active grant does not list itself is kept, and a change left with
// none is not listed. The admission policy admits an object at any hash the active grant or one carried entry lists
// for it, so the tree that is still running (or was cleared and has not merged) is not refused while a newer change
// is the active one. This is no "any cleared tree": an entry exists only while its change's token is in the signed
// feed (revoked, superseded, exception and expired changes are not), and the agent drops it at its own expiresAt.
//
// When there are more than MaxCarried, those that the namespace runs come first (live, look.order): the running version is often the oldest, and
// without its entry the policy refuses every correction of it. The namespace can have several Applications, each with a version that
// runs and newer changes, so no limit per application keeps the sum under MaxCarried. A live tree gains no entry by being live: only
// the order depends on it.
func carriedTrees(active Grant, others []carryCand, now time.Time, live liveIn) []CarriedTree {
	sort.Slice(others, func(i, j int) bool {
		a, b := others[i], others[j]
		if a.decided != b.decided {
			return a.decided > b.decided
		}
		if a.iat != b.iat {
			return a.iat > b.iat
		}
		return a.g.Name > b.g.Name
	})
	var out []CarriedTree
	for _, o := range others {
		if !expiryAfter(o.g.Spec.ExpiresAt, now) {
			continue
		}
		extra := map[string]GrantObject{}
		for k, v := range o.g.Spec.Objects {
			if mine, ok := active.Spec.Objects[k]; !ok || mine.Rendered != v.Rendered {
				extra[k] = v
			}
		}
		if len(extra) == 0 {
			continue
		}
		out = append(out, CarriedTree{Change: o.g.Name, Tree: o.g.Spec.Subject.Tree, ExpiresAt: o.g.Spec.ExpiresAt, Objects: extra})
	}
	if len(out) > MaxCarried {
		order, at := live(active.Namespace), make(map[string]int, len(out))
		for _, t := range out {
			at[t.Change] = order(t)
		}
		sort.SliceStable(out, func(i, j int) bool { return at[out[i].Change] < at[out[j].Change] })
		out = out[:MaxCarried]
	}
	return out
}

func expiryAfter(expiresAt string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, expiresAt)
	return err == nil && now.Before(t)
}

func gkey(g Grant) string { return g.Namespace + "/" + g.Name }

// reasonVerified is status.reason of a grant the agent verified against the signed feed.
const reasonVerified = "verified against the signed grant feed"

// heartbeatDue: checkedAt is missing, unreadable, in the future by more than the heartbeat, or at least hb old.
func heartbeatDue(checkedAt string, now time.Time, hb time.Duration) bool {
	t, err := time.Parse(time.RFC3339, checkedAt)
	if err != nil {
		return true
	}
	return now.Sub(t) >= hb || t.Sub(now) > hb
}

// reconcile makes the cluster's grants the desired ones, in an order that protects the namespaces (the admission
// policy refuses every matched write in a protected namespace that has no active, valid grant, and a second active
// grant is refused):
//
//  1. write every desired grant, a new one without the active label, and an existing active one that stays active as
//     it is; nothing is deactivated yet;
//  2. mark each one valid (status.valid), so that it is ready before it is activated;
//  3. per namespace, deactivate the grant that loses the label and at once activate the one that gains it: the only
//     moment a namespace has no active grant is between these two consecutive calls, and the policy refuses writes
//     there (Argo CD retries). A namespace whose new grant could not be written or validated keeps its old active
//     grant: the flip is skipped;
//  4. delete the grants no entry names (revoked, superseded, or out of the feed).
//
// Grants are written for namespaces whether or not they are labelled protected yet: an operator labels a namespace
// only once its grant is active (docs/gate.md), so the label never lands on a namespace without one.
func (a *Agent) reconcile(ctx context.Context, want, have []Grant) error {
	err := a.reconcileOn(ctx, a.kube, want, have)
	if a.mirror == nil {
		return err
	}
	// N-7: the other API group gets the same grants, from this same pass over the verified feed (never copied from the
	// cluster's objects). Its failure leaves the primary group's grants as they were written above.
	mhave, lerr := a.mirror.ListGrants(ctx)
	if lerr != nil {
		return errors.Join(err, fmt.Errorf("listing the mirrored group's grants (it is not written this pass): %w", lerr))
	}
	if merr := a.reconcileOn(ctx, a.mirror, want, mhave); merr != nil {
		err = errors.Join(err, fmt.Errorf("the mirrored group: %w", merr))
	}
	return err
}

// reconcileOn is reconcile against the grants of one API group, k.
func (a *Agent) reconcileOn(ctx context.Context, k GrantStore, want, have []Grant) error {
	haveBy := map[string]Grant{}
	for _, g := range have {
		haveBy[gkey(g)] = g
	}
	wantBy := map[string]Grant{}
	for _, g := range want {
		wantBy[gkey(g)] = g
	}
	var errs []error
	failed := map[string]bool{} // namespaces whose desired grants are not all in place
	step := func(what string, g Grant, err error) bool {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s grant %s: %w", what, gkey(g), err))
			failed[g.Namespace] = true
		}
		return err == nil
	}
	pending := map[string]bool{} // namespaces with a winner still to activate
	for _, w := range want {
		if h := haveBy[gkey(w)]; w.Active() && !h.Active() {
			pending[w.Namespace] = true
		}
	}
	for _, w := range want { // 1. write; a grant that is active stays active until its replacement is ready
		h, ok := haveBy[gkey(w)]
		hold := w
		hold.Labels = map[string]string{}
		for k, v := range w.Labels {
			hold.Labels[k] = v
		}
		delete(hold.Labels, LabelActive)
		if ok && h.Active() && (w.Active() || pending[w.Namespace]) {
			hold.Labels[LabelActive] = "true"
			if !w.Active() {
				// Held active only until its replacement is ready: keep the trees it carries, so the running tree is
				// admitted right up to the flip (the replacement carries this grant's own tree from then on).
				hold.Spec.Carried = h.Spec.Carried
			}
		}
		if ok && reflect.DeepEqual(h.Spec, hold.Spec) && sameLabels(h.Labels, hold.Labels) {
			continue
		}
		var werr error
		if ok {
			werr = k.UpdateGrant(ctx, hold, h)
		} else {
			werr = k.CreateGrant(ctx, hold)
		}
		if step("writing", w, werr) {
			a.log.Info("grant written", "grant", gkey(w), "active", hold.Active())
			haveBy[gkey(w)] = Grant{Namespace: w.Namespace, Name: w.Name, Labels: hold.Labels, Spec: hold.Spec, Valid: h.Valid}
		}
	}
	for _, w := range want { // 2. valid
		if h := haveBy[gkey(w)]; (h.Valid == nil || !*h.Valid) && expiryAfter(w.Spec.ExpiresAt, a.now()) {
			if step("validating", w, k.SetGrantValid(ctx, w.Namespace, w.Name, true, reasonVerified, a.now())) {
				h.Valid = new(bool)
				*h.Valid = true
				haveBy[gkey(w)] = h
			}
		}
	}
	for _, w := range want { // 3. flip: out, then in, per namespace
		if failed[w.Namespace] || !w.Active() || haveBy[gkey(w)].Active() {
			continue
		}
		// A flip to or from a merged grant (the opt-in) activates the new grant first, then deactivates the old: for a
		// moment both are active, and the policy needs an object to pass both, so only what BOTH list is admitted (the
		// merged grant lists every object of its Applications' clearances, so what ran under the old keeps running)
		// and never more than either lists. A flip between per-change grants is as it was: out, then in, with the gap the
		// policy refuses (Argo CD retries).
		overlap := w.Labels[LabelMerged] == "true"
		for _, h := range have {
			if h.Namespace == w.Namespace && h.Active() && h.Labels[LabelMerged] == "true" {
				overlap = true
			}
		}
		if overlap {
			if !step("activating", w, k.UpdateGrant(ctx, w, haveBy[gkey(w)])) {
				continue
			}
			a.log.Info("grant activated", "grant", gkey(w))
		}
		for _, h := range have {
			if h.Namespace != w.Namespace || !h.Active() || gkey(h) == gkey(w) {
				continue
			}
			if old, ok := wantBy[gkey(h)]; ok {
				if !step("deactivating", old, k.UpdateGrant(ctx, old, h)) {
					break
				}
			} else {
				off := h
				off.Labels = map[string]string{}
				for k, v := range h.Labels {
					off.Labels[k] = v
				}
				delete(off.Labels, LabelActive)
				if !step("deactivating", h, k.UpdateGrant(ctx, off, h)) {
					break
				}
			}
		}
		if overlap || failed[w.Namespace] {
			continue
		}
		if step("activating", w, k.UpdateGrant(ctx, w, haveBy[gkey(w)])) {
			a.log.Info("grant activated", "grant", gkey(w))
		}
	}
	for _, h := range have { // 4. remove: no entry names it
		if _, ok := wantBy[gkey(h)]; !ok {
			if err := k.DeleteGrant(ctx, h.Namespace, h.Name); err != nil {
				step("removing", h, err)
				continue
			}
			a.log.Info("grant removed", "grant", gkey(h))
		}
	}
	return errors.Join(errs...)
}

func sameLabels(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// expireGrants marks every grant whose expiresAt has passed invalid and takes its active label away, on this
// agent's clock (Kubernetes admission has none). It runs whether or not the feed could be read.
func (a *Agent) expireGrants(ctx context.Context) error {
	err := a.expireGrantsOn(ctx, a.kube)
	if a.mirror != nil {
		if merr := a.expireGrantsOn(ctx, a.mirror); merr != nil {
			err = errors.Join(err, fmt.Errorf("the mirrored group: %w", merr))
		}
	}
	return err
}

func (a *Agent) expireGrantsOn(ctx context.Context, k GrantStore) error {
	have, err := k.ListGrants(ctx)
	if err != nil {
		return fmt.Errorf("listing the grants to expire: %w", err)
	}
	var errs []error
	for _, g := range have {
		if expiryAfter(g.Spec.ExpiresAt, a.now()) {
			// Still valid itself: drop the carried trees whose own clearance has run out (the policy has no clock).
			var keep []CarriedTree
			for _, c := range g.Spec.Carried {
				if expiryAfter(c.ExpiresAt, a.now()) {
					keep = append(keep, c)
				}
			}
			cur := g
			changed := false
			if len(keep) != len(g.Spec.Carried) {
				g.Spec.Carried = keep
				changed = true
			}
			// A merged grant has one expiry per object, the expiry of the clearance it came from: the agent drops each on its own
			// clock, feed or no feed (admission has no clock), so an Application whose clearance has run out does not stay
			// admissible until the longest of its siblings' does.
			if g.Labels[LabelMerged] == "true" {
				objs := map[string]GrantObject{}
				for k, o := range g.Spec.Objects {
					if o.ExpiresAt == "" || expiryAfter(o.ExpiresAt, a.now()) {
						objs[k] = o
					}
				}
				if len(objs) != len(g.Spec.Objects) {
					g.Spec.Objects = objs
					changed = true
				}
			}
			if changed {
				if err := k.UpdateGrant(ctx, g, cur); err != nil {
					errs = append(errs, fmt.Errorf("dropping expired objects of grant %s: %w", gkey(g), err))
					continue
				}
				a.log.Info("expired objects and carried trees dropped", "grant", gkey(g))
			}
			// The status heartbeat (option 0 of I-44, off unless configured): a valid grant's status.checkedAt is
			// rewritten once it is older than the heartbeat, so an alert on its age sees an expiry pass that stopped.
			if hb := a.cfg.StatusHeartbeat; hb > 0 && g.Valid != nil && *g.Valid && heartbeatDue(g.CheckedAt, a.now(), hb) {
				if err := k.SetGrantValid(ctx, g.Namespace, g.Name, true, reasonVerified, a.now()); err != nil {
					errs = append(errs, fmt.Errorf("refreshing status.checkedAt of grant %s: %w", gkey(g), err))
				}
			}
			continue
		}
		if g.Valid == nil || *g.Valid {
			if err := k.SetGrantValid(ctx, g.Namespace, g.Name, false, "expired", a.now()); err != nil {
				errs = append(errs, fmt.Errorf("expiring grant %s: %w", gkey(g), err))
				continue
			}
			a.log.Info("grant expired", "grant", gkey(g))
		}
		if g.Active() {
			delete(g.Labels, LabelActive)
			if err := k.UpdateGrant(ctx, g, g); err != nil {
				errs = append(errs, fmt.Errorf("deactivating expired grant %s: %w", gkey(g), err))
			}
		}
	}
	return errors.Join(errs...)
}
