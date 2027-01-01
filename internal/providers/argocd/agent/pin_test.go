package agent_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token"
)

// pinned is the world's agent with trusted keys: byFile keys it holds, else thumbprints of keys it takes from clearance-api.
func (w *world) pinned(byFile bool, keys ...*token.KeySigner) *agent.Agent {
	w.t.Helper()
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
		w.t.Fatal(err)
	}
	a, err := agent.New(agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod",
		Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin, ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system", Pin: pin},
		w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		w.t.Fatal(err)
	}
	if err := a.Load(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	return a
}

// With a trusted key the agent writes grants from a feed signed by it, and none from a feed signed by another key, even
// when clearance-api serves that key too.
func TestATrustedKeyDecidesWhichFeedWritesGrants(t *testing.T) {
	for _, byFile := range []bool{true, false} {
		w := newWorld(t)
		w.kube.protect("app-a", nil)
		w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
		core := w.feeds.signer
		other, err := newSignerFor(t)
		if err != nil {
			t.Fatal(err)
		}

		w.a = w.pinned(byFile, core)
		w.feeds.signer = other // it signs, and Keys serves it
		w.feeds.publish()
		if err := w.sync(); !errors.Is(err, token.ErrUnpinnedKey) {
			t.Fatalf("file=%v: a feed of another key: %v", byFile, err)
		}
		if n := len(w.kube.grants); n != 0 {
			t.Fatalf("file=%v: %d grants from a feed no trusted key signed", byFile, n)
		}

		w.feeds.signer = core
		w.feeds.publish()
		if err := w.sync(); err != nil {
			t.Fatalf("file=%v: %v", byFile, err)
		}
		if n := len(w.kube.grants); n != 1 {
			t.Fatalf("file=%v: %d grants, want 1", byFile, n)
		}

		// A rotation: both keys are trusted, and the core signs with the new one.
		w.a = w.pinned(byFile, core, other)
		w.feeds.signer = other
		w.feeds.publish()
		if err := w.sync(); err != nil {
			t.Fatalf("file=%v: both keys trusted: %v", byFile, err)
		}
	}
}

// A key of a kind the agent does not know, beside the core's or alone, with the core's own kid.
func TestTheAgentSkipsAKeyOfAnotherKind(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		w := newWorld(t)
		w.kube.protect("app-a", nil)
		w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
		if pinned {
			w.a = w.pinned(false, w.feeds.signer)
		}
		unknown := `{"kty":"AKP","x":7,"kid":"` + w.feeds.signer.KeyID() + `"}`
		w.feeds.keys = func(string) string { return unknown }
		w.feeds.publish()
		if err := w.sync(); !errors.Is(err, token.ErrUnknownKey) || !strings.Contains(err.Error(), "kty AKP") || errors.Is(err, token.ErrUnpinnedKey) != pinned {
			t.Fatalf("pinned=%v: only an unknown kind: %v", pinned, err)
		}
		if n := len(w.kube.grants); n != 0 {
			t.Fatalf("pinned=%v: %d grants", pinned, n)
		}
		w.feeds.keys = func(ours string) string { return unknown + "," + ours }
		w.feeds.publish()
		if err := w.sync(); err != nil {
			t.Fatalf("pinned=%v: beside ours: %v", pinned, err)
		}
		if n := len(w.kube.grants); n != 1 {
			t.Fatalf("pinned=%v: %d grants, want 1", pinned, n)
		}
	}
}

// A render statement in a signed feed, where a token belongs, writes no grant, although the feed lists it by its digest.
func TestARenderStatementInTheFeedWritesNoGrant(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	s, now := w.feeds.signer, w.clock.now()
	env, err := token.SignRender(context.Background(), s, token.Render{Issuer: "clearance", ChangeID: ch2, TreeRoot: hex("c"), App: "web", Env: "prod",
		Cluster: "hangar-prod", Repo: "acme/gitops", Tier: 1, IssuedAt: now.Unix(), Expires: now.Add(15 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	d, err := token.PayloadDigest(env)
	if err != nil {
		t.Fatal(err)
	}
	feed, err := token.SignFeed(context.Background(), s, token.Feed{Type: token.FeedType, Issuer: "clearance", Cluster: "hangar-prod", Epoch: "epoch-one", Seq: 1,
		IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix(), RecordsSeq: 10,
		Entries: []token.FeedEntry{{ChangeID: ch2, Nonce: "n", Expires: now.Add(15 * time.Minute).Unix(), PayloadSHA256: d}}})
	if err != nil {
		t.Fatal(err)
	}
	w.feeds.raw, _ = json.Marshal(map[string]any{"cluster": "hangar-prod", "seq": 1, "feed": feed, "tokens": []map[string]any{{"change_id": ch2, "dsse": env}}})
	w.a = w.pinned(true, s)
	if err := w.sync(); !errors.Is(err, token.ErrMalformed) || len(w.kube.grants) != 0 {
		t.Fatalf("%d grants: %v", len(w.kube.grants), err)
	}
}
