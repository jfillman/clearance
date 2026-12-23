package kinds_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
)

func trustKey(t *testing.T, k kindstest.Key) *kinds.Trust {
	t.Helper()
	dir := t.TempDir()
	p := kindstest.Write(t, dir, "signer.pem", k.PEM)
	tr, err := kinds.NewTrust([]kinds.Signer{{PublicKeyFile: p}}, "", os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func renamed(t *testing.T, name string) []byte {
	t.Helper()
	k := kindstest.Kind()
	k["name"] = name
	raw, _ := json.Marshal(k)
	return raw
}

// SDK-2 Done when 1 (the load half): a pack signed with a throwaway key loads against that key, and names its kind,
// version and digest.
func TestASignedPackLoadsAgainstItsListedKey(t *testing.T) {
	key := kindstest.NewKey(t)
	pack := kindstest.Pack(t)
	p, err := kinds.LoadPack("pack.json", pack, key.Sign(t, pack), trustKey(t, key))
	if err != nil {
		t.Fatal(err)
	}
	set, err := kinds.NewSet([]*kinds.Pack{p})
	if err != nil {
		t.Fatal(err)
	}
	k, ok := set.Kind(kindstest.KindName)
	if !ok {
		t.Fatal("the kind is not in the set")
	}
	if ref := k.Ref(); ref.Name != kindstest.KindName || ref.PackVersion != "1" || ref.PackDigest != kinds.PackDigest(pack) ||
		!strings.HasPrefix(ref.PackDigest, "sha256:") {
		t.Fatalf("%+v", ref)
	}
}

// A keyless signer: the certificate's identity and issuer must be the listed ones, exactly.
func TestAKeylessSignedPackLoadsOnlyForItsExactIdentity(t *testing.T) {
	const id = "https://github.com/example/kinds/.github/workflows/release.yml@refs/heads/main"
	kl := kindstest.NewKeyless(t, id)
	pack := kindstest.Pack(t)
	bundle := kl.Sign(t, pack)
	dir := t.TempDir()
	root := kindstest.Write(t, dir, "trusted-root.json", kl.TrustedRoot)
	for name, tc := range map[string]struct {
		signer kinds.Signer
		ok     bool
	}{
		"the listed identity":    {kinds.Signer{Identity: id, Issuer: kindstest.Issuer}, true},
		"another identity":       {kinds.Signer{Identity: id + "x", Issuer: kindstest.Issuer}, false},
		"a prefix of it":         {kinds.Signer{Identity: "https://github.com/example/kinds/", Issuer: kindstest.Issuer}, false},
		"another issuer":         {kinds.Signer{Identity: id, Issuer: "https://issuer.example"}, false},
		"a pattern is not a key": {kinds.Signer{Identity: "https://github.com/example/*", Issuer: kindstest.Issuer}, false},
	} {
		tr, err := kinds.NewTrust([]kinds.Signer{tc.signer}, root, os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		_, err = kinds.LoadPack("pack.json", pack, bundle, tr)
		if (err == nil) != tc.ok {
			t.Errorf("%s: loaded %v, want %v (%v)", name, err == nil, tc.ok, err)
		}
	}
	if _, err := kinds.NewTrust([]kinds.Signer{{Identity: id, Issuer: kindstest.Issuer}}, "", os.ReadFile); err == nil {
		t.Error("a keyless signer without a trusted root is accepted")
	}
}

// SDK-2 Done when 2: an unsigned pack, an unlisted signer, a reserved prefix and a name collision each refuse.
func TestPackRefusals(t *testing.T) {
	key, other := kindstest.NewKey(t), kindstest.NewKey(t)
	trust := trustKey(t, key)
	pack := kindstest.Pack(t)
	tampered := append([]byte(nil), pack...)
	tampered = append(tampered[:len(tampered)-1], []byte(`,"description":"changed after signing"}`)...)
	var tamperedKind map[string]any
	if err := json.Unmarshal(tampered, &tamperedKind); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		pack, bundle []byte
		want         string
	}{
		"unsigned":                    {pack, nil, "unsigned"},
		"an empty bundle":             {pack, []byte{}, "unsigned"},
		"signed by a key not listed":  {pack, other.Sign(t, pack), "no listed signer"},
		"changed after signing":       {tampered, key.Sign(t, pack), "does not name subject"},
		"another predicate type":      {pack, key.SignStatement(t, kindstest.Statement(t, pack, "https://example.com/other/v1")), "predicateType"},
		"a bundle that is not one":    {pack, []byte(`{"x":1}`), "no listed signer"},
		"under dev.clearancehq.":      {renamed(t, "dev.clearancehq.db-migration"), nil, "reserved"},
		"under dev.clearance.":        {renamed(t, "dev.clearance.db-migration"), nil, "reserved"},
		"named like a built-in kind":  {renamed(t, "terraform-plan"), nil, "reserved"},
		"named like the other one":    {renamed(t, "manifest-tree"), nil, "reserved"},
		"a pack listing a kind twice": {[]byte("[" + string(pack) + "," + string(pack) + "]"), nil, "twice"},
	} {
		bundle := tc.bundle
		if bundle == nil && !strings.HasPrefix(name, "unsigned") {
			bundle = key.Sign(t, tc.pack) // signed by the listed key: the refusal is the name's
		}
		_, err := kinds.LoadPack("pack.json", tc.pack, bundle, trust)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error naming %q, got %v", name, tc.want, err)
		}
	}
	// No signers at all: nothing is trusted.
	if _, err := kinds.LoadPack("pack.json", pack, key.Sign(t, pack), &kinds.Trust{}); err == nil {
		t.Error("a pack loads with no signer listed")
	}
	// A name collision between two packs.
	a, err := kinds.LoadPack("a.json", pack, key.Sign(t, pack), trust)
	if err != nil {
		t.Fatal(err)
	}
	two := []byte("[" + string(renamed(t, "com.example.other")) + "," + string(pack) + "]")
	b, err := kinds.LoadPack("b.json", two, key.Sign(t, two), trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kinds.NewSet([]*kinds.Pack{a, b}); err == nil || !strings.Contains(err.Error(), "also in a.json") {
		t.Errorf("a collision between packs: %v", err)
	}
}

func TestParseSigners(t *testing.T) {
	for in, ok := range map[string]bool{
		``:                             true,
		`[{"publicKeyFile":"/k.pem"}]`: true,
		`[{"identity":"i","issuer":"https://x"}]`:                          true,
		`[{"publicKeyFile":"/k.pem","identity":"i","issuer":"https://x"}]`: false,
		`[{"identity":"i"}]`:              false,
		`[{"issuer":"https://x"}]`:        false,
		`[{}]`:                            false,
		`[{"identityRegexp":"i.*"}]`:      false,
		`{"publicKeyFile":"/k.pem"}`:      false,
		`[{"publicKeyFile":"/k.pem"}] []`: false,
		// A stray closing delimiter after the list (CodeRabbit, PR #514); trailing whitespace is fine.
		`[{"publicKeyFile":"/k.pem"}]]`:         false,
		`[{"publicKeyFile":"/k.pem"}]}`:         false,
		"[{\"publicKeyFile\":\"/k.pem\"}] \n\t": true,
	} {
		if _, err := kinds.ParseSigners(in); (err == nil) != ok {
			t.Errorf("%s: ok %v, want %v (%v)", in, err == nil, ok, err)
		}
	}
}
