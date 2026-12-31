// Package trust is what a component that acts on a cleared change without a person beside it (the Argo CD plugin, its
// PreSync wait Job, the agent) trusts: the keys a clearance token must be signed with, and what the token must be for.
// The settings are the ones the gates take (docs/gate/trust-model.md).
package trust

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// The settings, by environment variable.
const (
	EnvKeyFile     = "CLEARANCE_TRUSTED_KEY_FILE"
	EnvThumbprints = "CLEARANCE_TRUSTED_KEY_THUMBPRINTS"
	EnvRequire     = "CLEARANCE_REQUIRE_TOKEN"
	EnvIssuer      = "CLEARANCE_TOKEN_ISSUER"
)

// DefaultIssuer is the iss of a core with CLEARANCE_TOKEN_ISSUER unset.
const DefaultIssuer = "clearance"

// What the wait Job may be told: the admission rule (providers/argocd/crd/admission.yaml) takes at most MaxKeys
// thumbprints and an issuer of this form. A setting outside it would make admission refuse every held change's Job, so
// FromEnv refuses it first.
const MaxKeys = 16

var issuerRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~:/-]{0,199}$`)

// ErrNoToken is a cleared change with no token, where one is required.
var ErrNoToken = errors.New("the core sent no clearance token (the clearance has ended: push a new commit and have it cleared; or the core has no signing key, or is a release that does not send one here)")

// Trust is the settings, loaded. The zero value checks nothing.
type Trust struct {
	Pin     *token.Pin // nil: no pinned key
	Require bool       // a token that verifies is required; always true with a pin
	Issuer  string
}

// FromEnv reads the settings. A key file that does not read, a thumbprint that is not one or a boolean that is not one
// is an error that starts with the setting's name: a typo never means "no pin". A pin implies Require, whatever
// CLEARANCE_REQUIRE_TOKEN says.
func FromEnv(get func(string) string) (Trust, error) {
	t := Trust{Issuer: strings.TrimSpace(get(EnvIssuer))}
	if t.Issuer == "" {
		t.Issuer = DefaultIssuer
	}
	if v := strings.TrimSpace(get(EnvRequire)); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Trust{}, fmt.Errorf("%s is true or false, got %q", EnvRequire, v)
		}
		t.Require = b
	}
	var prints []string
	raw := get(EnvThumbprints)
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if err := token.CheckThumbprint(p); err != nil {
			return Trust{}, fmt.Errorf("%s: %w", EnvThumbprints, err)
		}
		prints = append(prints, p)
	}
	if strings.TrimSpace(raw) != "" && len(prints) == 0 {
		return Trust{}, fmt.Errorf("%s names no thumbprint, got %q", EnvThumbprints, raw)
	}
	pin, err := token.NewPin(nil, prints)
	if file := strings.TrimSpace(get(EnvKeyFile)); file != "" {
		keys, kerr := token.ReadPublicKeys(file, EnvKeyFile, os.Stderr)
		if kerr != nil {
			return Trust{}, fmt.Errorf("%s: %w", EnvKeyFile, kerr)
		}
		if len(keys) == 0 {
			return Trust{}, fmt.Errorf("%s: %s holds no key", EnvKeyFile, file)
		}
		pin, err = token.NewPin(keys, prints)
	}
	if err != nil {
		return Trust{}, fmt.Errorf("%s: %w", EnvThumbprints, err)
	}
	if pin != nil {
		if n := len(pin.Thumbprints()); n > MaxKeys {
			name := EnvThumbprints
			if len(prints) == 0 {
				name = EnvKeyFile
			}
			return Trust{}, fmt.Errorf("%s: %d trusted keys, at most %d (the keys of the file and the thumbprints together)", name, n, MaxKeys)
		}
		if !issuerRx.MatchString(t.Issuer) {
			return Trust{}, fmt.Errorf("%s is at most 200 letters, digits and . _ ~ : / -, starting with a letter or a digit, got %q", EnvIssuer, t.Issuer)
		}
	}
	t.Pin = pin
	t.Require = t.Require || pin != nil
	return t, nil
}

// NeedsFetch says whether a token can only be checked with a key read from the core: no pinned key file covers it.
func (t Trust) NeedsFetch() bool { return t.Pin == nil || t.Pin.NeedsFetch() }

// Keys is the set to verify with: the pinned keys held, and of served (the core's key set, or a key kept beside a
// token) those whose recomputed thumbprint is pinned. Without a pin it is served.
func (t Trust) Keys(served token.KeySet) token.KeySet {
	if t.Pin == nil {
		return served
	}
	return t.Pin.Filter(served)
}

// Want is what a manifest tree's token must be for, as the component itself knows it, never as the core answered it.
// The commit is not here: the token names the pull request's head and Argo CD syncs the merge commit, so the tree is
// what binds the two (gate.Service.clearedByTree).
type Want struct {
	ID                      string // the change
	Root                    string // the tree root the component computed, with or without "sha256:"
	App, Env, Cluster, Repo string
}

// Bare is a digest without its "sha256:".
func Bare(digest string) string { return strings.TrimPrefix(digest, "sha256:") }

// Verify checks a token's DSSE envelope: a trusted key's signature, the issuer, the validity at now, and that it is
// for want. Every field of want must be given; an empty one is an error and never "not checked".
func (t Trust) Verify(ctx context.Context, dsse json.RawMessage, keys token.KeySet, now time.Time, want Want) (*token.Claims, error) {
	if len(dsse) == 0 {
		return nil, ErrNoToken
	}
	if err := want.complete(); err != nil {
		return nil, err
	}
	c, err := token.Verify(ctx, dsse, keys, token.Options{Issuer: t.Issuer, Now: func() time.Time { return now },
		Expect: token.Expect{ClearanceID: want.ID, Kind: "manifest-tree"}})
	if err != nil {
		if t.Pin != nil {
			err = token.Unpinned(err)
		}
		return nil, err
	}
	if err := want.is(Want{c.Subject, c.Subjects.TreeRoot, c.Target.App, c.Target.Env, c.Target.Cluster, c.Subjects.Repo}); err != nil {
		return nil, err
	}
	return c, nil
}

// VerifyRender is Verify for a render statement (token.Render), which only the plugin takes: the same keys, issuer and
// comparisons.
func (t Trust) VerifyRender(dsse json.RawMessage, keys token.KeySet, now time.Time, want Want) (*token.Render, error) {
	if len(dsse) == 0 {
		return nil, ErrNoToken
	}
	if err := want.complete(); err != nil {
		return nil, err
	}
	r, err := token.VerifyRender(dsse, keys, t.Issuer, now)
	if err != nil {
		if t.Pin != nil {
			err = token.Unpinned(err)
		}
		return nil, err
	}
	if err := want.is(Want{r.ChangeID, r.TreeRoot, r.App, r.Env, r.Cluster, r.Repo}); err != nil {
		return nil, err
	}
	return r, nil
}

// complete says which field of w is empty, or nil.
func (w Want) complete() error {
	for _, f := range [][2]string{{"change id", w.ID}, {"tree root", Bare(w.Root)}, {"app", w.App},
		{"environment", w.Env}, {"cluster", w.Cluster}, {"repository", w.Repo}} {
		if f[1] == "" {
			return fmt.Errorf("nothing to compare the signed %s with", f[0])
		}
	}
	return nil
}

// is says how what was signed differs from w, or nil.
func (w Want) is(signed Want) error {
	for _, f := range [][3]string{{"change id", signed.ID, w.ID}, {"tree root", Bare(signed.Root), Bare(w.Root)}, {"app", signed.App, w.App},
		{"environment", signed.Env, w.Env}, {"cluster", signed.Cluster, w.Cluster},
		{"repository", strings.ToLower(signed.Repo), strings.ToLower(w.Repo)}} {
		if f[1] != f[2] {
			return fmt.Errorf("%w: the signed %s is %q, not %q", token.ErrDigestMismatch, f[0], f[1], f[2])
		}
	}
	return nil
}
