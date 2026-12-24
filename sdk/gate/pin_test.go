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

// A pin stops a false answer, not a blocked one (docs/gate/trust-model.md): when the core cannot be reached after it
// gave a tier 1 change's tier, the outage rule applies the change and records it, though the core's key is not the
// pinned one and RequireToken is set. Config.Outage holds the tier instead.
func TestAPinDoesNotChangeTheOutageRule(t *testing.T) {
	core := coretest.Start(t, "", nil)
	proxy := coretest.NewProxy(t, core.URL)
	proxy.Drop(func(r *http.Request) bool { return r.Method == http.MethodGet })
	run := func(h byte, wait time.Duration, outage map[int]OutageAction) (*Result, *testGate, error) {
		r, err := New(Config{Core: ClientOptions{BaseURL: proxy.URL, Token: client.StaticToken(coretest.Principal),
			Provider: coretest.Provider, Timeout: 2 * time.Second, BreakerCooldown: 200 * time.Millisecond}, OutboxDir: t.TempDir(),
			TrustedKeys: []*ecdsa.PublicKey{newSigner(t).Public()}, RequireToken: true, Outage: outage})
		if err != nil {
			t.Fatal(err)
		}
		g := tree(head(h), "pass")
		res, err := r.Run(ctxFor(t, wait), g)
		return res, g, err
	}
	res, g, err := run('e', 10*time.Second, nil)
	if err != nil || !res.Applied || !g.grant.Degraded || g.grant.Claims != nil || g.grant.Tier != 1 {
		t.Fatalf("allow-and-record: %+v %+v %v", res, g.grant, err)
	}
	if recs := devRecords(t, core.URL, "deploy.degraded"); len(recs) != 1 || recs[0]["decision"] != "allow" {
		t.Fatalf("records %v", recs)
	}
	res, g, err = run('f', 2*time.Second, map[int]OutageAction{0: OutageHold, 1: OutageHold})
	if !errors.Is(err, ErrNoDecision) || res.Proceed || g.applied.Load() != 0 {
		t.Fatalf("configured hold: %+v %v", res, err)
	}
}
