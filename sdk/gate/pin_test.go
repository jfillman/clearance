package gate

// SDK-19: a gate that pins the core's key (Config.TrustedKeys, TrustedThumbprints) accepts a token or a feed only from
// a pinned key, whoever serves the other one; without a pin it trusts the core's keys, as before.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

func newSigner(t *testing.T) *token.KeySigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// keysServer serves a JWKS of signers at /v1/keys and counts the reads.
func keysServer(t *testing.T, signers ...*token.KeySigner) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var set token.JWKS
	for _, s := range signers {
		j, err := token.PublicJWK(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, j)
	}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/keys" {
			http.NotFound(w, r)
			return
		}
		reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(srv.Close)
	return srv, &reads
}

func pinnedRunner(t *testing.T, url string, keys []*ecdsa.PublicKey, prints []string) *Runner {
	t.Helper()
	r, err := New(Config{Core: ClientOptions{BaseURL: url, Token: client.StaticToken("p"), Provider: "p",
		Timeout: 2 * time.Second}, OutboxDir: t.TempDir(), TrustedKeys: keys, TrustedThumbprints: prints})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// packDescription is a change of a kind loaded from a pack (SDK-2): the core binds its root as tree_root.
func packDescription() Description {
	return Description{
		Subject: Subject{Kind: "dns-record", Version: 1, RootFn: RootMerkle1, Root: strings.Repeat("a", 64)},
		Target:  Target{Scope: "zone-a", Environment: "prod", App: "dns"},
		Source:  Source{Repo: "example/dns", Commit: head('c'), PR: 3},
	}
}

// issue is the token a core signing with s serves for d as change id.
func issue(t *testing.T, s *token.KeySigner, id string, d Description) *TokenView {
	t.Helper()
	now := time.Now()
	tok, err := token.Issue(context.Background(), s, token.Claims{Type: token.Type, Issuer: DefaultIssuer, Subject: id,
		IssuedAt: now.Unix(), Expires: now.Add(10 * time.Minute).Unix(), Nonce: "nonce-1",
		Clearance: token.Clearance{ID: id, ClearedBy: "policy"},
		Subjects:  token.Subjects{Kind: d.Subject.Kind, Repo: d.Source.Repo, PR: d.Source.PR, Commit: d.Source.Commit, TreeRoot: d.Subject.Root},
		Target:    token.Target{Cluster: d.Target.Scope, Env: d.Target.Environment, App: d.Target.App}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tok.Envelope)
	tv := &TokenView{Nonce: "nonce-1", KeyID: tok.KeyID}
	if err := json.Unmarshal(raw, &tv.DSSE); err != nil {
		t.Fatal(err)
	}
	return tv
}

// A pushed merge commit (no pull request) whose manifest tree was cleared on its pull request: the token names that
// request's head and verifies. The commit is still compared everywhere else, and the rest is compared here too.
func TestVerifyTokenOfAMergeCommitWhoseTreeWasCleared(t *testing.T) {
	a := newSigner(t)
	srv, _ := keysServer(t, a)
	r := pinnedRunner(t, srv.URL, []*ecdsa.PublicKey{a.Public()}, nil)
	cleared := Description{
		Subject: Subject{Kind: KindManifestTree, Version: 1, Root: strings.Repeat("ab", 32)},
		Target:  Target{Scope: "cluster-a", Environment: "prod", App: "web"},
		Source:  Source{Repo: "example/web", Commit: head('c'), PR: 3},
	}
	for name, c := range map[string]struct {
		token, described func(*Description) // edits of cleared; described also moves to the merge commit
		ok               bool
	}{
		"merge commit":            {ok: true},
		"with a pull request":     {described: func(d *Description) { d.Source.PR = 3 }},
		"another tree":            {described: func(d *Description) { d.Subject.Root = strings.Repeat("cd", 32) }},
		"another app":             {described: func(d *Description) { d.Target.App = "api" }},
		"another environment":     {described: func(d *Description) { d.Target.Environment = "dev" }},
		"another cluster":         {described: func(d *Description) { d.Target.Scope = "cluster-b" }},
		"another repository":      {described: func(d *Description) { d.Source.Repo = "example/other" }},
		"a kind from a pack":      {token: func(d *Description) { d.Subject.Kind = "dns-record" }, described: func(d *Description) { d.Subject.Kind = "dns-record" }},
		"a placeholder tree":      {token: zeroRoot, described: zeroRoot},
		"a token of another kind": {token: func(d *Description) { d.Subject.Kind = "dns-record" }},
	} {
		tok, d := cleared, cleared
		if c.token != nil {
			c.token(&tok)
		}
		d.Source.Commit, d.Source.PR = head('d'), 0
		if c.described != nil {
			c.described(&d)
		}
		_, err := r.VerifyToken(context.Background(), "ch-1", &d, issue(t, a, "ch-1", tok))
		if c.ok != (err == nil) || (err != nil && !errors.Is(err, ErrDigestMismatch)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	plan := Description{Subject: Subject{Kind: KindTerraformPlan, Version: 1, Root: strings.Repeat("ab", 32)}, Target: cleared.Target,
		Source: Source{Repo: "example/web", Commit: head('d')}}
	if _, err := r.VerifyToken(context.Background(), "ch-1", &plan, issue(t, a, "ch-1", cleared)); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("a terraform plan: %v", err)
	}
}

func zeroRoot(d *Description) { d.Subject.Root = strings.Repeat("0", 64) }

func thumb(t *testing.T, s *token.KeySigner) string {
	t.Helper()
	kid, err := token.KeyID(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

func TestPinnedKeyFile(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	srv, reads := keysServer(t, a, b) // a core that serves both keys
	d := packDescription()
	ctx := context.Background()
	r := pinnedRunner(t, srv.URL, []*ecdsa.PublicKey{a.Public()}, nil)
	if !r.Pinned() || !r.RequireToken() {
		t.Fatal("a pin requires a token")
	}
	if p := pinnedRunner(t, srv.URL, nil, []string{thumb(t, a)}); !p.Pinned() || !p.RequireToken() {
		t.Fatal("a pinned thumbprint requires a token")
	}
	if o := pinnedRunner(t, srv.URL, nil, nil); o.Pinned() || o.RequireToken() {
		t.Fatal("no pin: a token is not required")
	}
	// A token of the pinned key verifies, a pack kind included (SDK-2), and the key set is never read.
	c, err := r.VerifyToken(ctx, "ch-1", &d, issue(t, a, "ch-1", d))
	if err != nil || c.Subjects.Kind != "dns-record" {
		t.Fatalf("pinned key: %+v %v", c, err)
	}
	// A token signed by a key the core serves but the gate does not pin is refused.
	_, err = r.VerifyToken(ctx, "ch-1", &d, issue(t, b, "ch-1", d))
	if !errors.Is(err, ErrUnpinnedKey) || !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unpinned key: %v", err)
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("a pinned key file read the core's keys %d times", n)
	}
	// The pack kind's root and kind are bound.
	other := d
	other.Subject.Root = strings.Repeat("b", 64)
	if _, err := r.VerifyToken(ctx, "ch-1", &other, issue(t, a, "ch-1", d)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("another root: %v", err)
	}
	other = d
	other.Subject.Kind = "other-kind"
	if _, err := r.VerifyToken(ctx, "ch-1", &other, issue(t, a, "ch-1", d)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("another kind: %v", err)
	}
	if _, err := r.VerifyToken(ctx, "ch-2", &d, issue(t, a, "ch-1", d)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("another change: %v", err)
	}
	if _, err := r.VerifyToken(ctx, "ch-1", &d, nil); !errors.Is(err, ErrNoToken) {
		t.Fatalf("no token: %v", err)
	}
	empty := d
	empty.Subject.Root = ""
	if _, err := r.VerifyToken(ctx, "ch-1", &empty, issue(t, a, "ch-1", d)); err == nil {
		t.Fatal("a description with no root verified a token")
	}
}

// A pinned thumbprint: a key from GET /v1/keys is used only when its recomputed thumbprint is pinned (SDK-19 Done
// when 4: a core that serves its own key cannot clear a change for a gate pinned to another).
func TestPinnedThumbprint(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	srv, _ := keysServer(t, a, b)
	d := packDescription()
	ctx := context.Background()
	r := pinnedRunner(t, srv.URL, nil, []string{thumb(t, a)})
	if _, err := r.VerifyToken(ctx, "ch-1", &d, issue(t, a, "ch-1", d)); err != nil {
		t.Fatalf("pinned thumbprint: %v", err)
	}
	if _, err := r.VerifyToken(ctx, "ch-1", &d, issue(t, b, "ch-1", d)); !errors.Is(err, ErrUnpinnedKey) {
		t.Fatalf("served, not pinned: %v", err)
	}
	// Rotation: pin the old and the new thumbprint; both verify.
	r2 := pinnedRunner(t, srv.URL, nil, []string{thumb(t, a), thumb(t, b)})
	for _, s := range []*token.KeySigner{a, b} {
		if _, err := r2.VerifyToken(ctx, "ch-1", &d, issue(t, s, "ch-1", d)); err != nil {
			t.Fatalf("rotation: %v", err)
		}
	}
	// A pinned feed: the same rule.
	feed := func(s *token.KeySigner) []byte {
		now := time.Now()
		env, err := token.SignFeed(ctx, s, token.Feed{Type: token.FeedType, Issuer: DefaultIssuer, Cluster: "zone-a",
			Epoch: "e1", Seq: 1, IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix(), RecordsSeq: 1})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		return raw
	}
	if _, err := r.VerifyFeed(ctx, feed(a), FeedOptions{Cluster: "zone-a"}); err != nil {
		t.Fatalf("pinned feed: %v", err)
	}
	if _, err := r.VerifyFeed(ctx, feed(b), FeedOptions{Cluster: "zone-a"}); !errors.Is(err, ErrUnpinnedKey) {
		t.Fatalf("unpinned feed: %v", err)
	}
	// Without a pin the gate trusts what the core serves, as before.
	open := pinnedRunner(t, srv.URL, nil, nil)
	if open.Pinned() {
		t.Fatal("no pin reported as pinned")
	}
	if _, err := open.VerifyToken(ctx, "ch-1", &d, issue(t, b, "ch-1", d)); err != nil {
		t.Fatalf("unpinned gate: %v", err)
	}
}

func TestTrustedKeysConfig(t *testing.T) {
	dir := t.TempDir()
	a := newSigner(t)
	der, err := x509.MarshalPKIXPublicKey(a.Public())
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "core-key.pem")
	if err := os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadTrustedKeys(pub)
	if err != nil || len(keys) != 1 || !keys[0].Equal(a.Public()) {
		t.Fatalf("%v %v", keys, err)
	}
	// A JWKS file reads too.
	j, _ := token.PublicJWK(a.Public())
	raw, _ := json.Marshal(token.JWKS{Keys: []token.JWK{j}})
	jwks := filepath.Join(dir, "keys.json")
	os.WriteFile(jwks, raw, 0o644)
	if keys, err := LoadTrustedKeys(jwks); err != nil || len(keys) != 1 {
		t.Fatalf("jwks: %v %v", keys, err)
	}
	// A private key, an empty file, a missing one: refused.
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o644)
	for _, p := range []string{coretest.NewKey(t), empty, filepath.Join(dir, "missing")} {
		if _, err := LoadTrustedKeys(p); err == nil {
			t.Fatalf("%s: read as trusted keys", p)
		}
	}
	// A thumbprint that is not one is refused at New.
	for _, bad := range []string{"nope", strings.Repeat("A", 42), thumb(t, a) + "="} {
		_, err := New(Config{Core: ClientOptions{BaseURL: "http://127.0.0.1:1", Provider: "p"}, OutboxDir: dir,
			TrustedThumbprints: []string{bad}})
		if err == nil {
			t.Fatalf("thumbprint %q accepted", bad)
		}
	}
}

// Run with a pin against `clearance core`: the core's own key pinned clears and applies; another key pinned refuses,
// and nothing is applied (SDK-19 Done when 2, and 1 for the SDK).
func TestRunWithAPinnedKey(t *testing.T) {
	core := coretest.Start(t, "", nil)
	signer, err := token.LoadKeyFile(core.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		keys   []*ecdsa.PublicKey
		prints []string
		ok     bool
	}{
		{"the core's key file", []*ecdsa.PublicKey{signer.Public()}, nil, true},
		{"the core's thumbprint", nil, []string{thumb(t, signer)}, true},
		{"another key", []*ecdsa.PublicKey{newSigner(t).Public()}, nil, false},
		{"another thumbprint", nil, []string{thumb(t, newSigner(t))}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := New(Config{Core: ClientOptions{BaseURL: core.URL, Token: client.StaticToken(coretest.Principal),
				Provider: coretest.Provider, Timeout: 5 * time.Second}, OutboxDir: t.TempDir(),
				TrustedKeys: c.keys, TrustedThumbprints: c.prints, RequireToken: true})
			if err != nil {
				t.Fatal(err)
			}
			g := tree(head('a'), "pass")
			res, err := r.Run(ctxFor(t, 30*time.Second), g)
			if c.ok {
				if err != nil || !res.Applied {
					t.Fatalf("%+v %v", res, err)
				}
				return
			}
			if !errors.Is(err, ErrUnpinnedKey) || g.applied.Load() != 0 || (res != nil && res.Proceed) {
				t.Fatalf("a wrong pin: %+v %v", res, err)
			}
		})
	}
}

// VerifyFeed follows the pin: a grant feed signed by a key the core serves but the gate does not pin is refused, for a
// pinned key file and for a pinned thumbprint; the pinned key's feed verifies. Without the pin the same feed verifies.
func TestVerifyFeedRefusesAnUnpinnedKey(t *testing.T) {
	pinned, served := newSigner(t), newSigner(t)
	srv, _ := keysServer(t, pinned, served) // the core serves both keys
	ctx := context.Background()
	feed := func(s *token.KeySigner) []byte {
		now := time.Now()
		env, err := token.SignFeed(ctx, s, token.Feed{Type: token.FeedType, Issuer: DefaultIssuer, Cluster: "zone-a",
			Epoch: "e1", Seq: 1, IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix(), RecordsSeq: 1})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		return raw
	}
	opts := FeedOptions{Cluster: "zone-a"}
	for name, r := range map[string]*Runner{
		"key file":   pinnedRunner(t, srv.URL, []*ecdsa.PublicKey{pinned.Public()}, nil),
		"thumbprint": pinnedRunner(t, srv.URL, nil, []string{thumb(t, pinned)}),
	} {
		if f, err := r.VerifyFeed(ctx, feed(served), opts); !errors.Is(err, ErrUnpinnedKey) || f != nil {
			t.Fatalf("%s: a feed of a served, unpinned key: %+v %v", name, f, err)
		}
		if _, err := r.VerifyFeed(ctx, feed(pinned), opts); err != nil {
			t.Fatalf("%s: the pinned key's feed: %v", name, err)
		}
		// A missing feed or signature is refused, and so is a feed whose entry has no token beside it.
		for what, raw := range map[string][]byte{"no feed": nil, "null": []byte("null"), "unsigned": unsigned(t, feed(pinned))} {
			if f, err := r.VerifyFeed(ctx, raw, opts); err == nil || f != nil {
				t.Fatalf("%s: %s: %+v %v", name, what, f, err)
			}
		}
		if err := (&Feed{Entries: make([]token.FeedEntry, 1)}).Match(nil); !errors.Is(err, ErrFeedIncomplete) {
			t.Fatalf("a feed entry with no token: %v", err)
		}
	}
	if _, err := pinnedRunner(t, srv.URL, nil, nil).VerifyFeed(ctx, feed(served), opts); err != nil {
		t.Fatalf("no pin: %v", err)
	}
}

// unsigned is a DSSE envelope with its signatures taken out.
func unsigned(t *testing.T, raw []byte) []byte {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env["signatures"] = []any{}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// outageRunner is a Runner on url with a fast outage policy and the trust settings of cfg.
func outageRunner(t *testing.T, url string, cfg Config) *Runner {
	t.Helper()
	cfg.Core = ClientOptions{BaseURL: url, Token: client.StaticToken(coretest.Principal), Provider: coretest.Provider,
		Timeout: 2 * time.Second, BreakerCooldown: 200 * time.Millisecond}
	cfg.OutboxDir = t.TempDir()
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A core outage right after a tier 1 change was cleared: a gate that pins the key or requires a token holds it until
// its context ends and reports the deny, where the baseline would apply it (TestCoreOutage).
func TestAPinHoldsEveryTierInAnOutage(t *testing.T) {
	core := coretest.Start(t, "", nil)
	signer, err := token.LoadKeyFile(core.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		name string
		cfg  Config
	}{
		{"key file", Config{TrustedKeys: []*ecdsa.PublicKey{signer.Public()}}},
		{"thumbprint", Config{TrustedThumbprints: []string{thumb(t, signer)}}},
		{"RequireToken", Config{RequireToken: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			proxy := coretest.NewProxy(t, core.URL)
			proxy.Drop(func(r *http.Request) bool { return r.Method == http.MethodGet })
			r := outageRunner(t, proxy.URL, c.cfg)
			g := tree(head(byte('a'+i)), "pass")
			res, err := r.Run(ctxFor(t, 2*time.Second), g)
			if !errors.Is(err, ErrNoDecision) || res == nil || res.Change.Tier != 1 || res.Proceed || g.applied.Load() != 0 {
				t.Fatalf("%+v %v", res, err)
			}
			for tier := -1; tier <= 3; tier++ {
				if a := r.outageAction(tier, string(OutageAllowAndRecord)); a != OutageHold {
					t.Errorf("tier %d: %s", tier, a)
				}
			}
			flushed(t, r) // Run's last flush sends nothing when the client's breaker opened just before ctx ended
		})
	}
	recs := devRecords(t, core.URL, "deploy.degraded")
	if len(recs) != 3 {
		t.Fatalf("records %v", recs)
	}
	for _, rec := range recs {
		if op, _ := rec["outage_policy"].(map[string]any); rec["decision"] != "deny" || op["conforms"] != true {
			t.Fatalf("record %v", rec)
		}
	}
}

// The core answers with the cleared change and its token, and then goes silent. A gate that pins the key or requires a
// token goes ahead on the token it holds when the token verifies without the core, as a normal grant; when it does not
// verify, or the key would have to be read from the silent core, nothing is applied.
func TestAPinnedGateGoesAheadOnATokenItHolds(t *testing.T) {
	core := coretest.Start(t, "", nil)
	signer, err := token.LoadKeyFile(core.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	held := []*ecdsa.PublicKey{signer.Public()}
	expired := func() time.Time { return time.Now().Add(25 * time.Hour) } // no token lives over 24 hours
	for i, c := range []struct {
		name string
		cfg  Config
		read bool  // the Runner read the core's keys before the outage
		want error // nil: applied
	}{
		{"key file", Config{TrustedKeys: held}, false, nil},
		{"thumbprint, its key read before", Config{TrustedThumbprints: []string{thumb(t, signer)}}, true, nil},
		{"RequireToken, the keys read before", Config{RequireToken: true}, true, nil},
		{"key file, the token expired", Config{TrustedKeys: held, Now: expired}, false, ErrExpired},
		{"another key file", Config{TrustedKeys: []*ecdsa.PublicKey{newSigner(t).Public()}}, false, ErrUnpinnedKey},
		{"thumbprint, its key never read", Config{TrustedThumbprints: []string{thumb(t, signer)}}, false, client.ErrCoreUnavailable},
		{"RequireToken, the keys never read", Config{RequireToken: true}, false, client.ErrCoreUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			proxy := coretest.NewProxy(t, core.URL)
			r := outageRunner(t, proxy.URL, c.cfg)
			if c.read {
				if _, _, _, err := r.keys.get(ctxFor(t, 10*time.Second), 0); err != nil {
					t.Fatal(err)
				}
			}
			var silent atomic.Bool
			var after atomic.Int32
			proxy.Drop(func(r *http.Request) bool {
				if silent.Load() {
					after.Add(1)
					return true
				}
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/clearances/") {
					silent.Store(true) // this answer, with the token, is the last one
				}
				return false
			})
			g := tree(head(byte('1'+i)), "pass")
			res, err := r.Run(ctxFor(t, 20*time.Second), g)
			if !silent.Load() {
				t.Fatalf("the core never answered with the token: %+v %v", res, err)
			}
			if c.want != nil {
				if !errors.Is(err, c.want) || res == nil || res.Proceed || res.Grant != nil || g.applied.Load() != 0 {
					t.Fatalf("want %v and nothing applied: %+v %v", c.want, res, err)
				}
				return
			}
			if err != nil || !res.Applied || g.grant.Degraded || g.grant.Claims == nil || g.grant.Claims.Clearance.ID != res.Change.ID {
				t.Fatalf("%+v %+v %v", res, g.grant, err)
			}
			if n := after.Load(); n != 0 {
				t.Fatalf("the gate needed the silent core %d times", n)
			}
		})
	}
	if recs := devRecords(t, core.URL, "deploy.degraded"); len(recs) != 0 {
		t.Fatalf("a verified token is no degraded grant: %v", recs)
	}
}

// The outage ends: the held change proceeds once the core answers again with a token the pinned key signed, and
// nothing is applied before that.
func TestAPinnedGateProceedsWhenTheCoreReturns(t *testing.T) {
	core := coretest.Start(t, "", nil)
	signer, err := token.LoadKeyFile(core.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	proxy := coretest.NewProxy(t, core.URL)
	r := outageRunner(t, proxy.URL, Config{TrustedKeys: []*ecdsa.PublicKey{signer.Public()}})
	g := tree(head('a'), "pass")
	var dropped, early atomic.Int32
	proxy.Drop(func(r *http.Request) bool {
		if r.Method != http.MethodGet {
			return false
		}
		early.Add(g.applied.Load())
		return dropped.Add(1) <= 4 // the core is back for the fifth read
	})
	res, err := r.Run(ctxFor(t, 30*time.Second), g)
	if err != nil || !res.Applied || g.grant.Degraded || g.grant.Claims == nil || g.grant.Claims.Clearance.ID != res.Change.ID {
		t.Fatalf("%+v %+v %v", res, g.grant, err)
	}
	if dropped.Load() < 5 || early.Load() != 0 || g.applied.Load() != 1 {
		t.Fatalf("%d reads, applied during the outage %d, applied %d", dropped.Load(), early.Load(), g.applied.Load())
	}
}

// forgedCore answers for the core without its key: it registers every change with reg, answers the first len(waits)
// reads with waits, and then drops every connection.
func forgedCore(t *testing.T, reg string, waits ...string) *httptest.Server {
	t.Helper()
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(body string) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/clearances" {
			answer(reg)
			return
		}
		if r.Method == http.MethodGet {
			if n := int(reads.Add(1)); n <= len(waits) {
				answer(waits[n-1])
				return
			}
		}
		panic(http.ErrAbortHandler) // silent from here on
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Something that answers for the core names tier 0 and then goes silent. No signature covers the tier, so a gate that
// pins the key or requires a token applies nothing; with neither the baseline still applies the change and records it.
func TestAForgedTierThenSilence(t *testing.T) {
	const tier0 = `"tier": 0, "outage": "allow-and-record"}`
	forgeries := map[string][]string{
		"registered as holding, tier 0": {`{"id": "ch-forged", "state": "holding", ` + tier0},
		"registered as cleared, tier 0": {`{"id": "ch-forged", "state": "cleared", ` + tier0},
		"registered at tier 3, then re-classified as tier 0": {`{"id": "ch-forged", "state": "holding", "tier": 3, "outage": "hold"}`,
			`{"id": "ch-forged", "state": "holding", "changed": true, "tier": 0}`},
	}
	for name, answers := range forgeries {
		for _, c := range []struct {
			name  string
			cfg   Config
			lands bool
		}{
			{"key file", Config{TrustedKeys: []*ecdsa.PublicKey{newSigner(t).Public()}}, false},
			{"thumbprint", Config{TrustedThumbprints: []string{thumb(t, newSigner(t))}}, false},
			{"RequireToken", Config{RequireToken: true}, false},
			{"neither", Config{}, true},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				r := outageRunner(t, forgedCore(t, answers[0], answers[1:]...).URL, c.cfg)
				g := tree(head('a'), "pass")
				res, err := r.Run(ctxFor(t, 3*time.Second), g)
				if c.lands {
					if err != nil || !res.Applied || !g.grant.Degraded || g.grant.Tier != 0 {
						t.Fatalf("the baseline: %+v %+v %v", res, g.grant, err)
					}
					return
				}
				if !errors.Is(err, ErrNoDecision) || res == nil || res.Proceed || res.Grant != nil || g.applied.Load() != 0 {
					t.Fatalf("applied on a forged tier: %+v %v", res, err)
				}
			})
		}
	}
}

// New refuses an outage table that would let a tier through beside a pin or RequireToken, and takes one that holds.
func TestNewRefusesAllowAndRecordWithARequiredToken(t *testing.T) {
	base := Config{Core: ClientOptions{BaseURL: "http://127.0.0.1:1", Token: client.StaticToken("x"), Provider: "p"}, OutboxDir: t.TempDir()}
	s := newSigner(t)
	for name, set := range map[string]func(*Config){
		"key file":     func(c *Config) { c.TrustedKeys = []*ecdsa.PublicKey{s.Public()} },
		"thumbprint":   func(c *Config) { c.TrustedThumbprints = []string{thumb(t, s)} },
		"RequireToken": func(c *Config) { c.RequireToken = true },
	} {
		for tier := range 2 {
			cfg := base
			set(&cfg)
			cfg.Outage = map[int]OutageAction{tier: OutageAllowAndRecord}
			if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "holds every tier while the core is unreachable") {
				t.Errorf("%s, tier %d allowed: %v", name, tier, err)
			}
			cfg.Outage = map[int]OutageAction{tier: OutageHold}
			if _, err := New(cfg); err != nil {
				t.Errorf("%s, tier %d held: %v", name, tier, err)
			}
		}
	}
	base.Outage = map[int]OutageAction{0: OutageAllowAndRecord, 1: OutageAllowAndRecord}
	if _, err := New(base); err != nil {
		t.Errorf("neither setting: %v", err)
	}
}

// A render statement of the pinned key, for the very change, is no clearance: only the Argo CD plugin takes one.
func TestARenderStatementIsNoClearanceToken(t *testing.T) {
	s := newSigner(t)
	srv, _ := keysServer(t, s)
	d := packDescription()
	now := time.Now()
	env, err := token.SignRender(context.Background(), s, token.Render{Issuer: DefaultIssuer, ChangeID: "ch-1", TreeRoot: d.Subject.Root, App: d.Target.App,
		Env: d.Target.Environment, Cluster: d.Target.Scope, Repo: "acme/infra", Tier: 1, IssuedAt: now.Unix(), Expires: now.Add(10 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	tv := &TokenView{Nonce: "nonce-1", KeyID: thumb(t, s)}
	if err := json.Unmarshal(raw, &tv.DSSE); err != nil {
		t.Fatal(err)
	}
	r := pinnedRunner(t, srv.URL, []*ecdsa.PublicKey{s.Public()}, nil)
	if _, err := r.VerifyToken(ctxFor(t, 5*time.Second), "ch-1", &d, tv); !errors.Is(err, token.ErrMalformed) {
		t.Fatalf("a render statement: %v", err)
	}
}
