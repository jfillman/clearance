package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/token/trust"
)

// The double's answers are what the conformance test says they are: only the token of an app in no list verifies under the pin, and
// a held change has none before its release.
func TestTheDoublesTokens(t *testing.T) {
	ctx := context.Background()
	s, err := newSigning("none", "key,heldkey", "tree", "held,heldkey")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := token.NewPin(nil, []string{s.pinned.KeyID()})
	if err != nil {
		t.Fatal(err)
	}
	tr := trust.Trust{Pin: pin, Require: true, Issuer: trust.DefaultIssuer}
	served := token.KeySet{s.pinned.KeyID(): s.pinned.Public(), s.other.KeyID(): s.other.Public()}
	root := "sha256:" + strings.Repeat("ab", 32)
	verify := func(ch map[string]any) error {
		tok, _ := ch["token"].(map[string]any)
		if tok == nil {
			return trust.ErrNoToken
		}
		raw, err := json.Marshal(tok["dsse"])
		if err != nil {
			t.Fatal(err)
		}
		_, err = tr.Verify(ctx, raw, tr.Keys(served), time.Now(), trust.Want{ID: ch["id"].(string), Root: root, App: ch["app"].(string), Env: "ci",
			Cluster: "cluster-a", Repo: "acme/gitops"})
		return err
	}
	for app, ok := range map[string]bool{"good": true, "none": false, "key": false, "tree": false, "held": true, "heldkey": false} {
		ch := map[string]any{"id": "chg-smoke", "app": app, "env": "ci", "cluster": "cluster-a", "repo": "acme/gitops", "head": strings.Repeat("a", 40),
			"tree_digest": root, "state": "cleared", "tier": 1}
		if err := s.answer(ctx, ch); err != nil {
			t.Fatal(app, err)
		}
		if strings.HasPrefix(app, "held") {
			if ch["state"] != "holding" || ch["token"] != nil {
				t.Fatalf("%s: before its release: %v", app, ch)
			}
			if err := s.release(ctx, app); err != nil {
				t.Fatal(err)
			}
			ch = s.read(heldID(app))
		}
		if err := verify(ch); ch["state"] != "cleared" || (err == nil) != ok {
			t.Errorf("%s: %v: %v", app, ch["state"], err)
		}
	}
}
