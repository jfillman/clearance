package main

// The gate's trust in the clearance token (SDK-19, docs/gate/trust-model.md): the flags every CLI gate step that acts
// on a cleared change takes (`clearance hold`, `release`, `register`, and `clearance gate hold`, `release`, `run`), and the
// check they run before saying a change may proceed (`clearance gate` runs it through sdk/gate: gate.go, verifyToken).
//
//   --trusted-key-file       CLEARANCE_TRUSTED_KEY_FILE         pinned public keys (PEM or JWKS), used directly
//   --trusted-key-thumbprint CLEARANCE_TRUSTED_KEY_THUMBPRINTS  pinned RFC 7638 thumbprints (repeatable; env comma separated)
//   --require-token          CLEARANCE_REQUIRE_TOKEN            no token, or one that does not verify, refuses
//
// A flag replaces its environment variable. With a pin, a token verifies only against a pinned key: a key the core
// serves at GET /v1/keys counts only when its recomputed thumbprint is pinned. With --require-token, no token, a token
// that does not verify, one from an unpinned key or one bound to anything else refuses (exit 1). A pin implies
// --require-token, and --require-token=false does not undo that: a substituted core must not pass by sending no token.
// With neither, the gate behaves as before and prints one line saying the token is not pinned or required.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/token"
)

// trustModelDoc is where the one line a gate with neither option prints points.
const trustModelDoc = "https://docs.clearancehq.dev/gate/trust-model/"

// tokenIssuer is the iss a CLI gate accepts: the core's default (CLEARANCE_TOKEN_ISSUER unset).
const tokenIssuer = "clearance"

// trustFlags are the three options, as given.
type trustFlags struct {
	keyFile string
	prints  []string
	require optBool
}

// optBool is a boolean flag that knows whether it was given, so the flag can replace its environment variable.
type optBool struct{ set, v bool }

func (b *optBool) IsBoolFlag() bool { return true }
func (b *optBool) String() string   { return strconv.FormatBool(b.v) }
func (b *optBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	b.set, b.v = true, v
	return nil
}

// bind adds the three flags to fs. when, if not empty, ends each flag's help: when the step checks the token.
func (t *trustFlags) bind(fs *flag.FlagSet, when string) {
	if when != "" {
		when = "; " + when
	}
	fs.StringVar(&t.keyFile, "trusted-key-file", "", "pin the core's token key: a PEM public key or JWKS file; implies --require-token (CLEARANCE_TRUSTED_KEY_FILE)"+when)
	fs.Func("trusted-key-thumbprint", "pin the core's token key by its RFC 7638 thumbprint; implies --require-token (repeatable; CLEARANCE_TRUSTED_KEY_THUMBPRINTS, comma separated)"+when,
		func(s string) error { t.prints = append(t.prints, s); return nil })
	fs.Var(&t.require, "require-token", "refuse unless the change's clearance token verifies (CLEARANCE_REQUIRE_TOKEN)"+when)
}

// registerTrustWhen is when `clearance register` checks the token: only for a change cleared at registration. A held
// change is decided later by the GitHub App's deployment protection rule, in the core.
const registerTrustWhen = "checked only when the change is cleared at registration (exit 0); a held change is not checked here"

// tokenTrust is the options, loaded: what a gate step checks a cleared change's token against.
type tokenTrust struct {
	keys    []*ecdsa.PublicKey // Config.TrustedKeys for a gate built on sdk/gate
	prints  []string           // Config.TrustedThumbprints
	require bool               // Config.RequireToken; always true with a pin
	pin     *token.Pin         // nil: not pinned
	offFlag bool               // --require-token=false was given beside a pin: it has no effect
	notes   bytes.Buffer       // what the key file has that does not count, for note
}

// load reads the options: the flags, else the environment. A key file that does not read, a thumbprint that is not one
// or a CLEARANCE_REQUIRE_TOKEN that is not a boolean is a usage error (nothing is trusted by default on a typo).
func (t *trustFlags) load(env map[string]string) (*tokenTrust, error) {
	tt := &tokenTrust{require: t.require.v}
	if !t.require.set {
		if v := strings.TrimSpace(env["CLEARANCE_REQUIRE_TOKEN"]); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, usagef("CLEARANCE_REQUIRE_TOKEN is %s, not true or false", pycompat.Repr(v))
			}
			tt.require = b
		}
	}
	file := t.keyFile
	if file == "" {
		file = strings.TrimSpace(env["CLEARANCE_TRUSTED_KEY_FILE"])
	}
	if file != "" {
		keys, err := token.ReadPublicKeys(file, "--trusted-key-file", &tt.notes)
		if err != nil {
			return nil, usagef("--trusted-key-file: %s", err)
		}
		tt.keys = keys
	}
	prints := t.prints
	if prints == nil {
		for _, p := range strings.Split(env["CLEARANCE_TRUSTED_KEY_THUMBPRINTS"], ",") {
			if p = strings.TrimSpace(p); p != "" {
				prints = append(prints, p)
			}
		}
	}
	for _, p := range prints {
		if err := token.CheckThumbprint(p); err != nil {
			return nil, usagef("--trusted-key-thumbprint: %s", err)
		}
	}
	tt.prints = prints
	pin, err := token.NewPin(tt.keys, tt.prints)
	if err != nil {
		return nil, usagef("the pinned keys: %s", err)
	}
	tt.pin = pin
	if pin != nil {
		tt.require = true // whatever --require-token says: a missing token refuses, like one of another key
		tt.offFlag = t.require.set && !t.require.v
	}
	return tt, nil
}

// set says whether the gate was given a pin or --require-token.
func (tt *tokenTrust) set() bool { return tt.pin != nil || tt.require }

// noteUntrusted is the one line a gate step with neither option prints when it proceeds.
func noteUntrusted(name string, stderr io.Writer) {
	fmt.Fprintf(stderr, "clearance %s: the clearance token is not pinned or required: this gate trusts the core it calls (%s)\n", name, trustModelDoc)
}

// note says what of the given options has no effect: a key of the key file that is of a kind this release does not know,
// and a --require-token=false beside a pin. Of the latter only the flag counts: a CLEARANCE_REQUIRE_TOKEN=false may be a
// whole job's setting, and the actions pass the flag only for true.
func (tt *tokenTrust) note(name string, stderr io.Writer) {
	_, _ = tt.notes.WriteTo(stderr)
	if tt.offFlag {
		fmt.Fprintf(stderr, "clearance %s: --require-token=false has no effect: a pinned key requires a token\n", name)
	}
}

// tokenWant is what a gate step binds a token to. root is the subject's root as the gate computed it (the plan file's
// digest, the rendered tree's root). The rest is what the step itself registered (hold, register) or, for release,
// which knows only the plan file and the change id, what the core says of the change. An empty commit or repo is not
// checked.
type tokenWant struct {
	kind, root                string
	commit, cluster, env, app string
	repo                      string
}

// wantFrom is the target and commit of a change as the core answered for it (GET /v1/clearances/{id}): the core's
// word, so only for release. A step that sent the registration binds the token to what it sent.
func wantFrom(kind, root string, ans map[string]any) tokenWant {
	s := func(k string) string { v, _ := ans[k].(string); return v }
	return tokenWant{kind: kind, root: root, commit: s("head"), cluster: s("cluster"), env: s("env"), app: s("app")}
}

// check is the gate's last word on a cleared change: exit 0 (proceed) or 1 (do not proceed). ans is the change as
// the core answered (GET /v1/clearances/{id}, with its token); base is the core's URL, for its keys.
func (tt *tokenTrust) check(ctx context.Context, name, base, id string, ans map[string]any, want tokenWant, stderr io.Writer) int {
	if !tt.set() {
		noteUntrusted(name, stderr)
		return exitCleared
	}
	tok, _ := ans["token"].(map[string]any)
	if tok == nil {
		fmt.Fprintf(stderr, "clearance %s: %s has no clearance token and a verified token is required: do not apply: %s\n", name, id,
			noTokenCause(ctx, base, want.kind))
		return exitDenied
	}
	if _, err := tt.verify(ctx, base, id, tok, want); err != nil {
		fmt.Fprintf(stderr, "clearance %s: the clearance token does not verify: %s: do not apply\n", name, err)
		return exitDenied
	}
	return exitCleared
}

// readyTimeout bounds noTokenCause's request: a core that does not answer delays a refusal by this much at most.
var readyTimeout = 5 * time.Second

// noTokenCause says why the core sent no token for a cleared change, and what to do. The answer about the change does not
// tell the causes apart, but GET /readyz says whether the core signs tokens at all. It is asked once, without the
// caller's token, and only after the refusal is certain: what it says chooses the words and nothing else. A core that is
// not ready (503) does not say it, and then both causes are named.
func noTokenCause(ctx context.Context, base, kind string) string {
	const noKey = "the core signs no clearance tokens now (no signing key in use)"
	ended := "the clearance has ended, or is from before the core had a signing key; "
	if kind == gateKindTerraformPlan {
		ended += "make a new plan and register it" // the same plan under a new commit is the same change
	} else {
		ended += "push a new commit and have it cleared"
	}
	switch signs := signsTokens(ctx, base); {
	case signs == nil:
		return "either " + noKey + ", or " + ended
	case *signs:
		return ended
	}
	return noKey
}

// signsTokens is /readyz's tokenSigning.enabled; nil when the core does not say it or cannot be asked.
func signsTokens(ctx context.Context, base string) *bool {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/readyz", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", userAgent())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var ready struct {
		TokenSigning struct {
			Enabled *bool `json:"enabled"`
		} `json:"tokenSigning"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&ready) != nil {
		return nil
	}
	return ready.TokenSigning.Enabled
}

// verify checks the token (the answer's token object) against the trusted keys and want.
func (tt *tokenTrust) verify(ctx context.Context, base, id string, tok map[string]any, want tokenWant) (*token.Claims, error) {
	if id == "" || want.kind == "" || want.root == "" {
		return nil, fmt.Errorf("nothing to bind the token to (change id, kind and root are needed)")
	}
	raw, err := json.Marshal(tok["dsse"])
	if err != nil {
		return nil, err
	}
	nonce, _ := tok["nonce"].(string)
	var keys, served token.KeySet
	var skipped []token.SkippedKey
	if tt.pin != nil && !tt.pin.NeedsFetch() {
		keys = tt.pin.Held() // a pinned key file is used directly: the core's key set is not read
	} else {
		raw, err := fetchJWKS(ctx, base)
		if err == nil {
			served, skipped, err = token.ReadJWKS(raw) // each kid must be its key's thumbprint, recomputed
		}
		if err != nil {
			return nil, fmt.Errorf("the core's keys: %w", err)
		}
		keys = served
		if tt.pin != nil {
			keys = tt.pin.Filter(served)
		}
	}
	exp := token.Expect{ClearanceID: id, Commit: want.commit, Cluster: want.cluster, Kind: want.kind}
	c, err := token.Verify(ctx, raw, keys, token.Options{Issuer: tokenIssuer, Expect: exp, Nonces: liveNonce(nonce)})
	err = token.NoUsableKey(err, served, skipped)
	if tt.pin != nil {
		err = token.Unpinned(err)
	}
	if err != nil {
		return nil, err
	}
	got := c.Subjects.TreeRoot
	if want.kind == gateKindTerraformPlan {
		got = c.Subjects.PlanDigest
	}
	if r := strings.TrimPrefix(want.root, "sha256:"); r == "" || strings.TrimPrefix(got, "sha256:") != r {
		return nil, fmt.Errorf("%w: the token is for %q, not %q", token.ErrDigestMismatch, got, want.root)
	}
	if c.Target.Cluster != want.cluster || c.Target.Env != want.env || c.Target.App != want.app {
		return nil, fmt.Errorf("%w: the token is for %s on %s/%s, not %s on %s/%s", token.ErrDigestMismatch,
			c.Target.App, c.Target.Cluster, c.Target.Env, want.app, want.cluster, want.env)
	}
	if want.repo != "" && !strings.EqualFold(c.Subjects.Repo, want.repo) {
		return nil, fmt.Errorf("%w: the token is for repository %q, not %q", token.ErrDigestMismatch, c.Subjects.Repo, want.repo)
	}
	return c, nil
}

// The subject kinds the CLI gates bind.
const (
	gateKindTerraformPlan = "terraform-plan"
	gateKindManifestTree  = "manifest-tree"
)

// liveNonce accepts only the nonce the core served with the token (as sdk/gate does).
type liveNonce string

func (n liveNonce) CheckNonce(_ context.Context, c *token.Claims) error {
	if n == "" || c.Nonce != string(n) {
		return fmt.Errorf("%w: nonce %q", token.ErrReplay, c.Nonce)
	}
	return nil
}

// checkClearedToken is check for a step that registered the change itself (hold, register): it reads the change and
// its token (GET /v1/clearances/{id}) with the caller's bearer token, then checks it against want, which the step
// builds from the request it sent and never from the answer: the core's answer may not choose what the token has to be
// for. With neither option it only prints the one line and reads nothing.
func checkClearedToken(ctx context.Context, name, base, bearer, id string, want tokenWant, tt *tokenTrust, stderr io.Writer) int {
	if !tt.set() {
		return tt.check(ctx, name, base, id, nil, tokenWant{}, stderr)
	}
	st, ans, err := callJSON(ctx, "GET", base, "/v1/clearances/"+url.PathEscape(id), bearer, nil, 30*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "clearance %s: Clearance unreachable reading the token: %s: do not apply\n", name, err)
		return exitDenied
	}
	if st >= 300 {
		fmt.Fprintln(stderr, refusal(name, st, ans))
		return exitDenied
	}
	if s := pycompat.Str(ans["state"]); s != "cleared" {
		fmt.Fprintf(stderr, "clearance %s: %s is %s, not cleared: do not apply\n", name, id, s)
		return exitDenied
	}
	return tt.check(ctx, name, base, id, ans, want, stderr)
}
