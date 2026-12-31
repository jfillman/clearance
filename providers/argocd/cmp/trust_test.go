package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
)

// signingCore clears every registration and signs its token, as a core with a signing key does. A test changes one thing.
type signingCore struct {
	e      *env
	key    *token.KeySigner   // signs
	serves []*token.KeySigner // GET /v1/keys
	also   []client.JWK       // GET /v1/keys, before those
	life   time.Duration      // the token's
	tier   int                // the token's, and the answer's
	change func(*client.Change)
	claims func(*token.Claims)
	render func(*token.Render) // set: the answer has a render statement and no token, as for a change past its horizon
	bare   bool                // no token (an older core, or one with no key)
	down   bool
	calls  int
	keyed  int
}

func newSigningKey(t *testing.T) *token.KeySigner {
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

func (c *signingCore) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	c.calls++
	if c.down {
		return nil, fmt.Errorf("%w: dial tcp: refused", client.ErrCoreUnavailable)
	}
	now := c.e.now
	ch := &client.Change{ID: "ch-signed", State: "cleared", Tier: c.tier, Outage: "allow-and-record", ExpiresAt: now.Add(72 * time.Hour).Format(time.RFC3339Nano)}
	if c.change != nil {
		c.change(ch)
	}
	out, _ := answered(r, ch, nil)
	if c.bare || out.State != "cleared" {
		return out, nil
	}
	cl := token.Claims{Type: token.Type, Issuer: "clearance", Subject: ch.ID, IssuedAt: now.Unix(), Expires: now.Add(c.life).Unix(), Nonce: "n",
		Clearance: token.Clearance{ID: ch.ID, ClearedBy: "policy"},
		// The commit is the pull request's head: never the merge commit Argo CD syncs.
		Subjects: token.Subjects{Kind: "manifest-tree", Repo: r.Repo, PR: 7, Commit: strings.Repeat("a", 40), TreeRoot: r.TreeDigest},
		Target:   token.Target{Cluster: r.Cluster, Env: r.Env, App: r.App}, Tier: c.tier}
	if c.claims != nil {
		c.claims(&cl)
	}
	if c.render != nil {
		r := token.Render{Issuer: cl.Issuer, ChangeID: ch.ID, TreeRoot: r.TreeDigest, App: r.App, Env: r.Env, Cluster: r.Cluster, Repo: r.Repo,
			Tier: c.tier, IssuedAt: cl.IssuedAt, Expires: cl.Expires}
		c.render(&r)
		env, err := token.SignRender(ctx, c.key, r)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(env)
		out.Render = &client.Envelope{}
		return out, json.Unmarshal(b, out.Render)
	}
	tok, err := token.Issue(ctx, c.key, cl)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(tok.Envelope)
	out.Token = &client.TokenView{Nonce: "n", KeyID: tok.KeyID, JWT: tok.JWT}
	return out, json.Unmarshal(b, &out.Token.DSSE)
}

func (c *signingCore) Keys(context.Context) (*client.JWKS, error) {
	c.keyed++
	if c.down {
		return nil, fmt.Errorf("%w: dial tcp: refused", client.ErrCoreUnavailable)
	}
	out := &client.JWKS{Keys: slices.Clone(c.also)}
	for _, k := range c.serves {
		j, err := token.PublicJWK(k.Public())
		if err != nil {
			return nil, err
		}
		out.Keys = append(out.Keys, client.JWK(j))
	}
	return out, nil
}

// pinnedEnv is a plugin with the pre-render cache on and a signing core. byFile pins the core's key as a key the plugin holds, else by
// its thumbprint, so the key itself comes from the core.
func pinnedEnv(t *testing.T, byFile bool) (*env, *signingCore) {
	t.Helper()
	e := cachedEnv(t)
	key := newSigningKey(t)
	c := &signingCore{e: e, key: key, serves: []*token.KeySigner{key}, life: 15 * time.Minute, tier: 1}
	e.d.Core = c
	e.cfg.Trust = pinTo(t, byFile, key)
	return e, c
}

func pinTo(t *testing.T, byFile bool, keys ...*token.KeySigner) trust.Trust {
	t.Helper()
	var held []*ecdsa.PublicKey
	var prints []string
	for _, k := range keys {
		if byFile {
			held = append(held, k.Public())
		} else {
			prints = append(prints, k.KeyID())
		}
	}
	pin, err := token.NewPin(held, prints)
	if err != nil {
		t.Fatal(err)
	}
	return trust.Trust{Pin: pin, Require: true, Issuer: trust.DefaultIssuer}
}

// remembered is every file that could serve a clearance later.
func remembered(t *testing.T, e *env) []string {
	t.Helper()
	var out []string
	for _, p := range []string{"*.json", "renders/*.json", "lkg/*.json"} {
		m, err := filepath.Glob(filepath.Join(e.d.Cache.Dir, p))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m...)
	}
	return out
}

func TestAPinnedPluginServesATokenOfItsCoreForTheMergeCommit(t *testing.T) {
	for _, byFile := range []bool{true, false} {
		t.Run(fmt.Sprintf("file=%v", byFile), func(t *testing.T) {
			e, c := pinnedEnv(t, byFile)
			first, err := e.run(t)
			if err != nil || !strings.Contains(first, "ch-signed") {
				t.Fatalf("%v: %.200s", err, first)
			}
			if want := map[bool]int{true: 0, false: 1}[byFile]; c.keyed != want {
				t.Fatalf("%d reads of the core's keys, want %d", c.keyed, want)
			}
			e.now = e.now.Add(time.Minute) // the tree cache answers, with no call
			if again, err := e.run(t); err != nil || again != first || c.calls != 1 {
				t.Fatalf("%v, %d calls, the same output: %v", err, c.calls, again == first)
			}
			e.now = e.now.Add(5 * time.Minute) // the core is asked, and the remembered render is served
			renders := e.exec.count("helm", "template")
			if again, err := e.run(t); err != nil || again != first || c.calls != 2 || e.exec.count("helm", "template") != renders {
				t.Fatalf("%v, %d calls, %d renders, the same output: %v", err, c.calls, e.exec.count("helm", "template"), again == first)
			}
		})
	}
}

// A core that also serves a key of a kind the plugin does not know, under the very kid it pins: the token still verifies, now and
// when it is remembered, and when nothing else is served the refusal names the kind.
func TestAPinnedPluginSkipsAKeyOfAnotherKind(t *testing.T) {
	for _, byFile := range []bool{true, false} {
		e, c := pinnedEnv(t, byFile)
		c.also = []client.JWK{{Kty: "AKP", X: "7", Kid: c.key.KeyID()}, {Kty: "AKP", Kid: "other"}}
		first, err := e.run(t)
		if err != nil || !strings.Contains(first, "ch-signed") {
			t.Fatalf("file=%v: %v: %.200s", byFile, err, first)
		}
		e.now = e.now.Add(time.Minute)
		if again, err := e.run(t); err != nil || again != first || c.calls != 1 {
			t.Fatalf("file=%v: remembered: %v, %d calls", byFile, err, c.calls)
		}
	}
	e, c := pinnedEnv(t, false)
	c.serves, c.also = nil, []client.JWK{{Kty: "AKP", Kid: c.key.KeyID()}}
	_, err := e.run(t)
	wantCode(t, err, CodeRefusedToken)
	if !strings.Contains(fmt.Sprint(err), "kty AKP") {
		t.Error(err)
	}
	if m := remembered(t, e); len(m) != 0 {
		t.Errorf("remembered %v", m)
	}
}

// One bad key of ours refuses the whole set, also when the token does not name it: the plugin keeps only the named keys, so it must
// judge the set before.
func TestABadKeyBesideTheNamedOneRefusesTheSet(t *testing.T) {
	good, err := token.PublicJWK(newSigningKey(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	notText, alias := client.JWK(good), client.JWK(good)
	notText.X, alias.Kid = "7", "another"
	for name, bad := range map[string]client.JWK{"an x that is no coordinate": notText, "a kid that is not the thumbprint": alias} {
		for _, pinned := range []bool{true, false} {
			e, c := pinnedEnv(t, false)
			if !pinned {
				e.cfg.Trust = trust.Trust{Require: true, Issuer: trust.DefaultIssuer}
			}
			c.also = []client.JWK{bad}
			_, err := e.run(t)
			wantCode(t, err, CodeRefusedToken)
			if m := remembered(t, e); len(m) != 0 {
				t.Errorf("%s, pinned=%v: remembered %v", name, pinned, m)
			}
		}
	}
}

func TestAPinnedPluginEmitsAndRemembersNothingWithoutATokenItTrusts(t *testing.T) {
	other := newSigningKey(t)
	for name, tc := range map[string]struct {
		code string
		set  func(*signingCore)
	}{
		"no token": {CodeRefusedToken, func(c *signingCore) { c.bare = true }},
		"a key that is not pinned, which the core serves too": {CodeRefusedToken, func(c *signingCore) { c.key, c.serves = other, []*token.KeySigner{other} }},
		"another tree": {CodeRefusedToken, func(c *signingCore) {
			c.claims = func(x *token.Claims) { x.Subjects.TreeRoot = strings.Repeat("c", 64) }
		}},
		"another app":            {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Target.App = "other" } }},
		"another environment":    {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Target.Env = "dev" } }},
		"another cluster":        {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Target.Cluster = "other" } }},
		"another repository":     {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Subjects.Repo = "acme/other" } }},
		"no application":         {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Target.App = "" } }},
		"another kind":           {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Subjects.Kind = "terraform-plan" } }},
		"another issuer":         {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Issuer = "elsewhere" } }},
		"another change's token": {CodeRefusedToken, func(c *signingCore) { c.claims = func(x *token.Claims) { x.Subject, x.Clearance.ID = "ch-x", "ch-x" } }},
		"an expired token": {CodeRefusedToken, func(c *signingCore) {
			c.claims = func(x *token.Claims) { x.IssuedAt -= 3600; x.Expires = x.IssuedAt + 900 }
		}},
		"an answer about another app":  {CodeRefusedAnswer, func(c *signingCore) { c.change = func(x *client.Change) { x.App = "other" } }},
		"an answer about another tree": {CodeRefusedAnswer, func(c *signingCore) { c.change = func(x *client.Change) { x.TreeDigest = strings.Repeat("c", 64) } }},
	} {
		for _, byFile := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/file=%v", name, byFile), func(t *testing.T) {
				e, c := pinnedEnv(t, byFile)
				e.cfg.LKG = true
				tc.set(c)
				_, err := e.run(t) // fails on an error with output
				wantCode(t, err, tc.code)
				if m := remembered(t, e); len(m) != 0 {
					t.Fatalf("remembered %v", m)
				}
			})
		}
	}
}

// The three checks that need no key: they hold for a plugin with no pin.
func TestAnAnswerAboutSomethingElseIsRefusedWithoutAPin(t *testing.T) {
	for name, change := range map[string]func(*client.Change){
		"app":         func(c *client.Change) { c.App = "other" },
		"environment": func(c *client.Change) { c.Env = "dev" },
		"cluster":     func(c *client.Change) { c.Cluster = "other" },
		"repository":  func(c *client.Change) { c.Repo = "acme/other" },
		"tree":        func(c *client.Change) { c.TreeDigest = strings.Repeat("c", 64) },
		"held":        func(c *client.Change) { c.State, c.App = "holding", "other" },
	} {
		t.Run(name, func(t *testing.T) {
			e := cachedEnv(t)
			change(e.core.answer)
			_, err := e.run(t)
			wantCode(t, err, CodeRefusedAnswer)
			if m := remembered(t, e); len(m) != 0 {
				t.Fatalf("remembered %v", m)
			}
		})
	}
	e := cachedEnv(t) // the same repository in another case, and the digest with its algorithm, are the same change
	e.d.Core = coreFunc(func(_ context.Context, r *client.ChangeRequest) (*client.Change, error) {
		return &client.Change{ID: "ch-abc", State: "cleared", Repo: strings.ToUpper(r.Repo), TreeDigest: "sha256:" + trust.Bare(r.TreeDigest)}, nil
	})
	if _, err := e.run(t); err != nil {
		t.Fatal(err)
	}
}

func TestAnOutageWithoutAPinServesOnlyLowTiersAndNotForEver(t *testing.T) {
	for _, tc := range []struct {
		tier   int
		after  time.Duration
		served bool
	}{{0, time.Hour, true}, {1, time.Hour, true}, {2, time.Hour, false}, {3, time.Hour, false}, {-1, time.Hour, false},
		{1, 23 * time.Hour, true}, {1, 24 * time.Hour, false}, {1, 100 * time.Hour, false}, {1, -time.Hour, false}} {
		t.Run(fmt.Sprintf("tier %d after %s", tc.tier, tc.after), func(t *testing.T) {
			e := cachedEnv(t)
			e.core.answer.Tier = tc.tier
			e.core.answer.ExpiresAt = e.now.Add(1000 * time.Hour).Format(time.RFC3339Nano)
			first := e.gen(t)
			e.core.err = fmt.Errorf("%w: dial tcp: refused", client.ErrCoreUnavailable)
			e.now = e.now.Add(tc.after)
			out, err := e.run(t)
			if tc.served {
				if err != nil || out != first {
					t.Fatalf("not served: %v", err)
				}
				return
			}
			wantCode(t, err, CodeRefusedOutageHold)
		})
	}
}

func TestAnOutageWithAPinServesOnlyWhileTheTokenIsValid(t *testing.T) {
	for _, tc := range []struct {
		tier, answers int // the token's tier, and the one the unsigned answer names
		after         time.Duration
		served        bool
	}{{1, 1, 14 * time.Minute, true}, {1, 1, 15 * time.Minute, false}, {1, 1, 16 * time.Minute, false}, {2, 2, 5 * time.Minute, false}, {2, 1, 5 * time.Minute, false}} {
		t.Run(fmt.Sprintf("tier %d (said %d) after %s", tc.tier, tc.answers, tc.after), func(t *testing.T) {
			e, c := pinnedEnv(t, false)
			c.tier = tc.tier
			c.change = func(x *client.Change) { x.Tier = tc.answers }
			first := e.gen(t)
			c.down = true
			e.now = e.now.Add(tc.after)
			out, err := e.run(t)
			if tc.served {
				if err != nil || out != first {
					t.Fatalf("not served: %v", err)
				}
				return
			}
			wantCode(t, err, CodeRefusedOutageHold)
		})
	}
}

// Somebody who can write the cache directory cannot plant a clearance: each edit below is a miss, and with the core gone a miss is a hold.
func TestAPlantedCacheEntryIsNotServed(t *testing.T) {
	edit := func(t *testing.T, path string, f func(m map[string]any)) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		b, _ = json.Marshal(m)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	one := func(t *testing.T, e *env, glob string) string {
		t.Helper()
		m, _ := filepath.Glob(filepath.Join(e.d.Cache.Dir, glob))
		if len(m) != 1 {
			t.Fatalf("%s: %v", glob, m)
		}
		return m[0]
	}
	other := newSigningKey(t)
	for name, plant := range map[string]func(t *testing.T, e *env){
		"no token": func(t *testing.T, e *env) {
			edit(t, one(t, e, "*.json"), func(m map[string]any) { delete(m, "token") })
		},
		"another change id": func(t *testing.T, e *env) {
			edit(t, one(t, e, "*.json"), func(m map[string]any) { m["id"] = "ch-planted" })
		},
		"a confirmation from tomorrow": func(t *testing.T, e *env) {
			edit(t, one(t, e, "*.json"), func(m map[string]any) { m["cachedAt"] = e.now.Add(24 * time.Hour) })
		},
		"a token and key of somebody else": func(t *testing.T, e *env) {
			fake := &signingCore{e: e, key: other, serves: []*token.KeySigner{other}, life: 20 * time.Hour, tier: 0}
			edit(t, one(t, e, "*.json"), func(m map[string]any) {
				ch, err := fake.RegisterChangeWithToken(context.Background(), &client.ChangeRequest{App: e.cfg.App, Env: e.cfg.Env, Cluster: e.cfg.Cluster,
					Repo: "jfillman/gitops-gate-api", TreeDigest: m["tree"].(string)})
				if err != nil {
					t.Fatal(err)
				}
				keys, _ := fake.Keys(context.Background())
				m["token"], m["keys"] = ch.Token.DSSE, keys
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, c := pinnedEnv(t, false)
			e.gen(t)
			plant(t, e)
			c.down = true
			_, err := e.run(t)
			wantCode(t, err, CodeRefusedOutageHold)
		})
	}
	// A genuine token beside other manifests: the stream is not used, the render runs again and gives the cleared one.
	for name, swap := range map[string]func(string) string{
		"other manifests": func(s string) string { return strings.Replace(s, `"kind":"`, `"kind":"Other`, 1) },
		"another grant":   func(s string) string { return strings.Replace(s, "ch-signed", "ch-planted", 1) },
		"one object less": func(s string) string { return s[:strings.LastIndex(s, "---\n")] },
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := pinnedEnv(t, true)
			first := e.gen(t)
			edit(t, one(t, e, "renders/*.json"), func(m map[string]any) {
				var stream []byte
				b, _ := json.Marshal(m["stream"])
				if err := json.Unmarshal(b, &stream); err != nil {
					t.Fatal(err)
				}
				planted := []byte(swap(string(stream)))
				if bytes.Equal(planted, stream) {
					t.Fatal("the edit changed nothing")
				}
				m["stream"], m["streamSha256"] = planted, sumHex(planted)
			})
			out, err := e.run(t)
			if err != nil || out != first {
				t.Fatalf("%v; the cleared output: %v", err, out == first)
			}
			if !strings.Contains(e.err.String(), "is not used") {
				t.Fatalf("nothing said so: %s", e.err.String())
			}
		})
	}
}

func TestBothKeysWorkDuringARotationAndADroppedOneDoesNot(t *testing.T) {
	for _, byFile := range []bool{true, false} {
		t.Run(fmt.Sprintf("file=%v", byFile), func(t *testing.T) {
			e, c := pinnedEnv(t, byFile)
			old, next := c.key, newSigningKey(t)
			c.serves = []*token.KeySigner{old, next}
			e.cfg.Trust = pinTo(t, byFile, old, next)
			e.gen(t)
			c.key = next
			e.now = e.now.Add(5 * time.Minute)
			e.gen(t)
			e.cfg.Trust = pinTo(t, byFile, next)
			e.now = e.now.Add(5 * time.Minute)
			e.gen(t)
			c.key = old
			e.now = e.now.Add(5 * time.Minute)
			_, err := e.run(t)
			wantCode(t, err, CodeRefusedToken)
		})
	}
}

// A pin that is dropped from the plugin's settings is dropped for what it remembered too.
func TestARememberedTokenIsHeldToTheKeysPinnedNow(t *testing.T) {
	e, c := pinnedEnv(t, true)
	e.gen(t)
	e.cfg.Trust = pinTo(t, true, newSigningKey(t))
	c.down = true
	_, err := e.run(t)
	wantCode(t, err, CodeRefusedOutageHold)
}

// The key set could not be read: an outage, which the outage policy answers, never a cleared change nobody checked.
func TestACoreThatGoesAwayBeforeItsKeysAreReadIsAnOutage(t *testing.T) {
	e, c := pinnedEnv(t, false)
	e.d.Core = keysDown{c}
	_, err := e.run(t)
	wantCode(t, err, CodeRefusedOutageHold)
}

type keysDown struct{ *signingCore }

func (keysDown) Keys(context.Context) (*client.JWKS, error) { return nil, client.ErrCoreUnavailable }

// CLEARANCE_REQUIRE_TOKEN with no pin: the core's own keys, so a token for something else is refused and a core without one is too.
func TestRequireTokenWithoutAPin(t *testing.T) {
	e, c := pinnedEnv(t, true)
	e.cfg.Trust = trust.Trust{Require: true, Issuer: trust.DefaultIssuer}
	e.gen(t)
	if c.keyed != 1 {
		t.Fatalf("%d reads of the core's keys", c.keyed)
	}
	c.bare = true
	e.now = e.now.Add(5 * time.Minute)
	_, err := e.run(t)
	wantCode(t, err, CodeRefusedToken)
}

func TestTheTrustSettingsStopThePluginWhenTheyAreWrong(t *testing.T) {
	base := map[string]string{"ARGOCD_APP_NAME": "a", "ARGOCD_APP_NAMESPACE": "a", "PARAM_APP": "a", "PARAM_ENV": "prod", "PARAM_CLUSTER": "c", "CLEARANCE_URL": "https://clearance.example.test"}
	parse := func(k, v string) (Config, error) {
		return ParseConfig(func(n string) string {
			if n == k {
				return v
			}
			return base[n]
		})
	}
	for k, v := range map[string]string{trust.EnvKeyFile: "/does/not/exist", trust.EnvThumbprints: "not-a-thumbprint", trust.EnvRequire: "maybe"} {
		_, err := parse(k, v)
		if err == nil || !strings.HasPrefix(err.Error(), k) || classifyConfig(err).Code != CodeFaultConfig {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
	c, err := parse(trust.EnvThumbprints, newSigningKey(t).KeyID())
	if err != nil || c.Trust.Pin == nil || !c.Trust.Require {
		t.Fatalf("%+v, %v", c.Trust, err)
	}
}

// A held change's wait Job is told what to check, in the form the admission policy and the agent accept, and only with a pin.
func TestTheWaitJobIsGivenWhatItsTokenMustBeFor(t *testing.T) {
	args := func(e *env) []string {
		t.Helper()
		o, objs, err := e.generate(t)
		if err != nil || o != Held {
			t.Fatalf("%v, %v", o, err)
		}
		var first []string
		read := strings.NewReplacer() // what the kubelet puts in for the ordinary Job's two variables
		for _, x := range objs {
			if md, _ := x["metadata"].(map[string]any); x["kind"] == "ConfigMap" && isWaitName(md["name"]) {
				d := x["data"].(map[string]any)
				read = strings.NewReplacer("$(CLEARANCE_WAIT_CHANGE)", d["change"].(string), "$(CLEARANCE_WAIT_TREE)", d["tree"].(string))
			}
			if x["kind"] == "Job" {
				ctr := x["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
				var out []string
				for _, a := range ctr["args"].([]any) {
					out = append(out, read.Replace(a.(string)))
				}
				spec, _ := json.Marshal(x["spec"])
				md := x["metadata"].(map[string]any)
				str := func(m any) map[string]string {
					out := map[string]string{}
					for k, v := range m.(map[string]any) {
						out[k], _ = v.(string)
					}
					return out
				}
				pin := agent.WaitPin{Image: e.cfg.WaitImage, URL: e.cfg.CoreURL}
				if !agent.IsWaitObject(agent.ObjectDetail{Object: agent.Object{APIVersion: "batch/v1", Kind: "Job", Name: md["name"].(string),
					Labels: str(md["labels"]), Annotations: str(md["annotations"])}, Spec: spec}, pin) {
					t.Fatalf("the agent does not take it for the wait Job: %s", spec)
				}
				if first != nil {
					if !slices.Equal(first, out) {
						t.Fatalf("the two Jobs differ: %q and %q", first, out)
					}
					return out
				}
				first = out
			}
		}
		t.Fatal("not two wait Jobs")
		return nil
	}
	e, c := pinnedEnv(t, true)
	c.change = func(x *client.Change) { x.State = "holding" }
	got := args(e)
	if len(got) != 18 || got[4] != "--tree" || len(got[5]) != 64 || got[7] != e.cfg.App || got[9] != e.cfg.Env || got[11] != e.cfg.Cluster ||
		got[13] != "jfillman/gitops-gate-api" || got[15] != "clearance" || got[17] != c.key.KeyID() {
		t.Fatalf("%q", got)
	}
	e.cfg.Trust = trust.Trust{}
	if got := args(e); len(got) != 4 {
		t.Fatalf("without a pin the Job changed: %q", got)
	}
}

// pastHorizon is a core whose change was cleared 8 days ago: its hold is over and it has a render statement and no token.
func pastHorizon(c *signingCore) {
	c.change = func(ch *client.Change) { ch.ExpiresAt = c.e.now.Add(-24 * time.Hour).Format(time.RFC3339Nano) }
	c.render = func(*token.Render) {}
}

func TestAPinnedPluginRendersAChangePastItsHorizonOnTheStatement(t *testing.T) {
	for _, byFile := range []bool{true, false} {
		t.Run(fmt.Sprintf("file=%v", byFile), func(t *testing.T) {
			e, c := pinnedEnv(t, byFile)
			pastHorizon(c)
			first, err := e.run(t)
			if err != nil || !strings.Contains(first, "ch-signed") {
				t.Fatalf("%v: %.200s", err, first)
			}
			e.now = e.now.Add(time.Minute) // what is remembered is checked again, with no call
			if again, err := e.run(t); err != nil || again != first || c.calls != 1 {
				t.Fatalf("%v, %d calls, the same output: %v", err, c.calls, again == first)
			}
			// In an outage it is served while the statement is valid, and held after that.
			c.down = true
			e.now = e.now.Add(9 * time.Minute)
			if again, err := e.run(t); err != nil || again != first {
				t.Fatalf("in an outage: %v, the same output: %v", err, again == first)
			}
			e.now = e.now.Add(6 * time.Minute)
			_, err = e.run(t)
			wantCode(t, err, CodeRefusedOutageHold)
		})
	}
}

func TestAPinnedPluginRefusesARenderStatementItDoesNotTrust(t *testing.T) {
	other := newSigningKey(t)
	for name, set := range map[string]func(*signingCore){
		"a key that is not pinned": func(c *signingCore) { c.key, c.serves = other, []*token.KeySigner{other} },
		"another tree":             func(c *signingCore) { c.render = func(r *token.Render) { r.TreeRoot = strings.Repeat("c", 64) } },
		"another app":              func(c *signingCore) { c.render = func(r *token.Render) { r.App = "other" } },
		"another environment":      func(c *signingCore) { c.render = func(r *token.Render) { r.Env = "dev" } },
		"another cluster":          func(c *signingCore) { c.render = func(r *token.Render) { r.Cluster = "other" } },
		"another repository":       func(c *signingCore) { c.render = func(r *token.Render) { r.Repo = "acme/other" } },
		"another issuer":           func(c *signingCore) { c.render = func(r *token.Render) { r.Issuer = "elsewhere" } },
		"another change":           func(c *signingCore) { c.render = func(r *token.Render) { r.ChangeID = "ch-x" } },
		"expired": func(c *signingCore) {
			c.render = func(r *token.Render) { r.IssuedAt -= 3600; r.Expires = r.IssuedAt + 900 }
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, c := pinnedEnv(t, true)
			pastHorizon(c)
			set(c)
			_, err := e.run(t)
			wantCode(t, err, CodeRefusedToken)
			if m := remembered(t, e); len(m) != 0 {
				t.Fatalf("remembered %v", m)
			}
		})
	}
}

// swapped is a signing core that puts each signed document where the other belongs.
type swapped struct{ *signingCore }

func (s swapped) RegisterChangeWithToken(ctx context.Context, r *client.ChangeRequest) (*client.RegisteredChange, error) {
	out, err := s.signingCore.RegisterChangeWithToken(ctx, r)
	if err != nil {
		return nil, err
	}
	if out.Token != nil {
		out.Render, out.Token = &out.Token.DSSE, nil
	} else if out.Render != nil {
		out.Token, out.Render = &client.TokenView{DSSE: *out.Render}, nil
	}
	return out, nil
}

func TestAPinnedPluginTakesNeitherDocumentInThePlaceOfTheOther(t *testing.T) {
	for _, past := range []bool{false, true} {
		e, c := pinnedEnv(t, true)
		if past {
			pastHorizon(c)
		}
		e.d.Core = swapped{c}
		_, err := e.run(t)
		wantCode(t, err, CodeRefusedToken)
	}
}

// The version that runs stays cleared after its own expiry (#809). It used to be remembered with that expiry, which is past, so
// nothing remembered was ever served: a full render each time, and a hold at the first outage.
func TestTheVersionThatRunsIsRememberedAfterItsOwnExpiry(t *testing.T) {
	type step struct {
		after  time.Duration
		served bool
	}
	for _, tc := range []struct {
		name  string
		pin   bool
		tier  int
		steps []step // during the outage, each after the one before
	}{
		{"with a token, until the token ends", true, 1, []step{{13 * time.Minute, true}, {time.Minute, false}}},
		{"with a token, tier 2", true, 2, []step{{time.Minute, false}}},
		{"without a token, one cache time", false, 1, []step{{30 * time.Second, true}, {time.Minute, false}}},
		{"without a token, tier 2", false, 2, []step{{2 * time.Minute, false}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, c := pinnedEnv(t, true)
			c.tier = tc.tier
			c.change = func(ch *client.Change) {
				ch.ExpiresAt, ch.Tier = e.now.Add(-24*time.Hour).Format(time.RFC3339Nano), tc.tier
			}
			if !tc.pin {
				e.cfg.Trust = trust.Trust{}
			}
			first := e.gen(t)
			e.now = e.now.Add(time.Minute)
			if again, err := e.run(t); err != nil || again != first || c.calls != 1 {
				t.Fatalf("within the cache time: %v, %d calls, the same output: %v", err, c.calls, again == first)
			}
			c.down = true
			for i, s := range tc.steps {
				e.now = e.now.Add(s.after)
				out, err := e.run(t)
				if !s.served {
					wantCode(t, err, CodeRefusedOutageHold)
				} else if err != nil || out != first {
					t.Fatalf("step %d of the outage: not served: %v", i, err)
				}
			}
		})
	}
}

// Nothing of it is served once the core has said no.
func TestTheVersionThatRunsIsForgottenAfterADenial(t *testing.T) {
	e, c := pinnedEnv(t, true)
	c.change = func(ch *client.Change) { ch.ExpiresAt = e.now.Add(-24 * time.Hour).Format(time.RFC3339Nano) }
	e.gen(t)
	e.now = e.now.Add(5 * time.Minute)
	c.change = func(ch *client.Change) { ch.State = "denied" }
	_, err := e.run(t)
	wantCode(t, err, CodeRefusedDenied)
	if left := remembered(t, e); len(left) != 0 {
		t.Fatalf("still remembered: %v", left)
	}
	c.down = true
	_, err = e.run(t)
	wantCode(t, err, CodeRefusedOutageHold)
}
