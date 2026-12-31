package token_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/token"
)

// The key set vectors: schemas/vectors/jwks-v1.json, which entries of a key set a verifier uses and which it skips. The
// Python client reads the same file (clients/python/tests/test_verify.py), and sdk/gate and the Python client also serve
// each set to a real client and verify a token with it. The keys are those of token-v1.json, so the file is the same each
// time it is written: CLEARANCE_UPDATE_VECTORS=1 go test ./internal/token -run TestJWKSVectors

type jwksCase struct {
	Name string          `json:"name"`
	JWKS json.RawMessage `json:"jwks"`
	// Usable are the kids of the keys that count, sorted; null when the set is refused as a whole.
	Usable []string `json:"usable"`
	// Skipped are the kty of the entries that were skipped, in order.
	Skipped []string `json:"skipped"`
}

type jwksVectors struct {
	Suite string     `json:"suite"`
	Cases []jwksCase `json:"cases"`
}

// tokenVectorKeys are the two keys of token-v1.json: "key", which signs its valid tokens, and "other".
func tokenVectorKeys(t testing.TB) (key, other token.JWK) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "schemas", "vectors", "token-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys map[string]struct{ JWKS token.JWKS }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Keys["key"].JWKS.Keys[0], v.Keys["other"].JWKS.Keys[0]
}

type members = map[string]any

func newJWKSVectors(t testing.TB) jwksVectors {
	t.Helper()
	key, other := tokenVectorKeys(t)
	// ours is k as an entry, with the given members instead; nil leaves a member out.
	ours := func(k token.JWK, with members) members {
		m := members{"kty": k.Kty, "crv": k.Crv, "x": k.X, "y": k.Y, "kid": k.Kid, "alg": k.Alg, "use": k.Use}
		for name, v := range with {
			if v == nil {
				delete(m, name)
			} else {
				m[name] = v
			}
		}
		return m
	}
	akp := members{"kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "akp-1", "pub": "AAAA"}
	good := ours(key, nil)
	null := json.RawMessage("null")

	v := jwksVectors{Suite: "clearance.jwks/v1"}
	add := func(name string, usable, skipped []string, entries ...any) {
		raw, err := json.Marshal(members{"keys": append([]any{}, entries...)})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(usable)
		v.Cases = append(v.Cases, jwksCase{name, raw, usable, skipped})
	}
	uses := func(ks ...token.JWK) []string {
		out := []string{}
		for _, k := range ks {
			out = append(out, k.Kid)
		}
		return out
	}
	none := []string{}
	add("our key alone", uses(key), none, good)
	add("two of our keys", uses(key, other), none, good, ours(other, nil))
	add("our key without alg and use", uses(key), none, ours(key, members{"alg": nil, "use": nil}))
	add("an unknown kind before ours", uses(key), []string{"AKP"}, akp, good)
	add("an unknown kind after ours", uses(key), []string{"AKP"}, good, akp)
	add("an unknown kind between two of ours", uses(key, other), []string{"AKP"}, good, akp, ours(other, nil))
	add("a P-384 key", uses(key), []string{"EC"}, members{"kty": "EC", "crv": "P-384", "alg": "ES384", "use": "sig", "kid": "p384", "x": "AA", "y": "AA"}, good)
	add("an RSA key", uses(key), []string{"RSA"}, members{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "rsa", "n": "AQAB", "e": "AQAB"}, good)
	add("an unknown kind whose x is a number", uses(key), []string{"NEW"}, members{"kty": "NEW", "x": 7, "kid": "new"}, good)
	add("an unknown kind whose other members are no text", uses(key), []string{"NEW"},
		members{"kty": "NEW", "crv": 1, "alg": []any{}, "use": members{}, "kid": 5, "x": true, "y": null}, good)
	add("an unknown kind with nothing but a kty", uses(key), []string{"NEW"}, members{"kty": "NEW"}, good)
	add("an unknown kind with our kid before ours", uses(key), []string{"AKP"}, members{"kty": "AKP", "kid": key.Kid}, good)
	add("an unknown kind with our kid after ours", uses(key), []string{"AKP"}, good, members{"kty": "AKP", "kid": key.Kid})
	add("an unknown kind with our kid alone", none, []string{"AKP"}, members{"kty": "AKP", "kid": key.Kid})
	add("only unknown kinds", none, []string{"AKP", "RSA"}, akp, members{"kty": "RSA", "kid": "rsa"})
	add("no key", none, none)
	// A member of ours with any other value makes it another kind: absent is absent, and nothing else is.
	for _, c := range []struct {
		name string
		with members
	}{
		{"our key with another alg", members{"alg": "ES384"}},
		{"our key with an empty alg", members{"alg": ""}},
		{"our key with a null alg", members{"alg": null}},
		{"our key with another use", members{"use": "enc"}},
		{"our key with an empty use", members{"use": ""}},
		{"our key with a null use", members{"use": null}},
		{"our key without a crv", members{"crv": nil}},
		{"our key with a crv that is a number", members{"crv": 256}},
		{"our key with its kty in small letters", members{"kty": "ec"}},
	} {
		kty := "EC"
		if k, ok := c.with["kty"].(string); ok {
			kty = k
		}
		add(c.name, uses(other), []string{kty}, ours(key, c.with), ours(other, nil))
	}

	// Refused as a whole: alone, beside a good key, and with an unknown kind before or after.
	y := []byte(key.Y)
	y[0] = map[bool]byte{true: 'B', false: 'A'}[y[0] == 'A']
	for _, c := range []struct {
		name string
		bad  any
	}{
		{"our kind of key with a wrong kid", ours(other, members{"kid": "not-the-thumbprint"})},
		{"our kind of key under the kid of another", ours(other, members{"kid": key.Kid})},
		{"our kind of key without a kid", ours(other, members{"kid": nil})},
		{"our kind of key whose kid is a number", ours(other, members{"kid": 5})},
		{"our kind of key with short coordinates", ours(other, members{"x": "AAAA"})},
		{"our kind of key without x", ours(other, members{"x": nil})},
		{"our kind of key whose x is a number", ours(other, members{"x": 7})},
		{"our kind of key off the curve", ours(key, members{"y": string(y)})},
		{"an entry without a kty", members{"kid": "x"}},
		{"our key without its kty", ours(other, members{"kty": nil})},
		{"an entry whose kty is a number", members{"kty": 5}},
		{"an entry whose kty is null", members{"kty": null}},
		{"an entry whose kty is empty", members{"kty": ""}},
		{"an entry that is text", "EC"},
		{"an entry that is null", null},
		{"an entry that is a list", []any{good}},
	} {
		add(c.name, nil, nil, c.bad)
		add(c.name+", beside a good key", nil, nil, good, c.bad)
		add(c.name+", after an unknown kind", nil, nil, akp, c.bad)
		add(c.name+", before an unknown kind", nil, nil, c.bad, akp)
	}
	return v
}

func TestJWKSVectors(t *testing.T) {
	want, err := json.MarshalIndent(newJWKSVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "schemas", "vectors", "jwks-v1.json")
	if os.Getenv("CLEARANCE_UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatal("jwks-v1.json is stale: CLEARANCE_UPDATE_VECTORS=1 go test ./internal/token -run TestJWKSVectors")
	}
	var v jwksVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		ks, skipped, err := token.ReadJWKS(c.JWKS)
		if c.Usable == nil {
			if !errors.Is(err, token.ErrMalformed) || ks != nil {
				t.Errorf("%s: %v %v, want the set refused", c.Name, ks, err)
			}
			if _, err := token.ParsePublicKeys(c.JWKS); err == nil {
				t.Errorf("%s: read as a key file", c.Name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		got, kinds := []string{}, []string{}
		for kid := range ks {
			got = append(got, kid)
		}
		slices.Sort(got)
		for _, s := range skipped {
			kinds = append(kinds, s.Kty)
		}
		if !slices.Equal(got, c.Usable) || !slices.Equal(kinds, c.Skipped) {
			t.Errorf("%s: uses %v and skips %v, want %v and %v", c.Name, got, kinds, c.Usable, c.Skipped)
		}
		// A key file with no usable key is an error, and one with only unknown kinds names them.
		_, err = token.ParsePublicKeys(c.JWKS)
		if (err != nil) != (len(got) == 0) || len(got) == 0 && len(kinds) > 0 && !strings.Contains(err.Error(), "does not know (kty AKP") {
			t.Errorf("%s: as a key file: %v", c.Name, err)
		}
	}
}

func TestASkippedKeyIsSaid(t *testing.T) {
	key, _ := tokenVectorKeys(t)
	good := mustJSON(t, key)
	file := []byte(`{"keys":[` + good + `,{"kty":"AKP","kid":"second"},{"kty":"EC","crv":"P-384","alg":"ES384","kid":"a\nb"},{"kty":"` + strings.Repeat("z", 100) + `"}]}`)
	var said bytes.Buffer
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := token.ReadPublicKeys(path, "--trusted-key-file", &said)
	if err != nil || len(ks) != 1 {
		t.Fatalf("%v %v", ks, err)
	}
	want := "clearance: --trusted-key-file: the key second is skipped and does not count: this release does not know its kind (kty AKP)\n" +
		"clearance: --trusted-key-file: the key \"a\\nb\" is skipped and does not count: this release does not know its kind (kty EC crv P-384 alg ES384)\n" +
		"clearance: --trusted-key-file: the key without a kid is skipped and does not count: this release does not know its kind (kty " + strings.Repeat("z", 64) + "...)\n"
	if said.String() != want {
		t.Errorf("said:\n%swant:\n%s", said.String(), want)
	}

	// A verification that found no key says so when the whole set was of kinds it does not know, and only then.
	only := []token.SkippedKey{{Kty: "RSA"}, {Kty: "AKP"}, {Kty: "RSA"}}
	if err := token.NoUsableKey(token.ErrUnknownKey, token.KeySet{}, only); !errors.Is(err, token.ErrUnknownKey) || !strings.Contains(err.Error(), "(kty AKP, RSA)") {
		t.Error(err)
	}
	usable, _ := token.ParseJWKS([]byte(`{"keys":[` + good + `]}`))
	for name, got := range map[string]error{
		"a usable key was served": token.NoUsableKey(token.ErrUnknownKey, usable, only),
		"an empty set":            token.NoUsableKey(token.ErrUnknownKey, token.KeySet{}, nil),
	} {
		if got != token.ErrUnknownKey {
			t.Errorf("%s: %v", name, got)
		}
	}
	if err := token.NoUsableKey(token.ErrExpired, token.KeySet{}, only); err != token.ErrExpired {
		t.Error(err)
	}
}
