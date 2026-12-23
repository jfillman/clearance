package core

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/kinds/kindstest"
)

// SDK-2: the core loads the configured kind packs at start, hands them to the gate, and refuses to start on a pack
// that does not verify.
func TestTheCoreLoadsSignedKindPacksAndRefusesToStartOnABadOne(t *testing.T) {
	key, other := kindstest.NewKey(t), kindstest.NewKey(t)
	dir := t.TempDir()
	pack := kindstest.Pack(t)
	good := kindstest.WritePack(t, dir, "good.json", pack, key.Sign(t, pack))
	bad := kindstest.WritePack(t, dir, "bad.json", pack, other.Sign(t, pack))
	signers, _ := json.Marshal([]map[string]string{{"publicKeyFile": kindstest.Write(t, dir, "k.pem", key.PEM)}})
	build := func(packs string) (*Core, error) {
		cfg, err := FromEnv(env(map[string]string{"CLEARANCE_KIND_PACKS": packs, "CLEARANCE_KIND_SIGNERS": string(signers)}))
		if err != nil {
			return nil, err
		}
		cfg.Memory = true
		return Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	if _, err := build(bad); err == nil || !strings.Contains(err.Error(), "kind packs") {
		t.Fatalf("a pack by an unlisted signer: %v", err)
	}
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_KIND_PACKS": good})); err == nil {
		t.Fatal("packs without signers are accepted")
	}
	c, err := build(good)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, ok := c.Kinds.Kind(kindstest.KindName); !ok {
		t.Fatal("the pack's kind is not loaded")
	}
	if c.Gate == nil || c.Gate.Kinds == nil {
		t.Fatal("the gate does not have the kinds")
	}
	if _, ok := c.Gate.Kinds.Kind(kindstest.KindName); !ok {
		t.Fatal("the gate does not see the pack's kind")
	}
}
