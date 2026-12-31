package gate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/token"
)

// Every key set of schemas/vectors/jwks-v1.json, served by a core to a real gate that verifies a good token: it verifies when
// the set's usable keys hold the token's key, whether the gate pins nothing or the thumbprint. A gate that holds the key does
// not read the set.
func TestVerifyTokenWithTheKeySetVectors(t *testing.T) {
	read := func(name string, into any) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "schemas", "vectors", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	var sets struct {
		Cases []struct {
			Name            string
			JWKS            json.RawMessage
			Usable, Skipped []string
		}
	}
	read("jwks-v1.json", &sets)
	var tv tokenVectors
	read(tokenVectorsFile, &tv)
	kid := tv.Keys["key"].Thumbprint
	held, err := token.ParsePublicKeys([]byte(tv.Keys["key"].PEM))
	if err != nil {
		t.Fatal(err)
	}
	good := tv.Cases[slices.IndexFunc(tv.Cases, func(c tvCase) bool { return c.Name == "valid manifest-tree token" })]
	accepted, refused := 0, 0
	for _, c := range sets.Cases {
		good.Keys = "set"
		tv.Keys["set"] = tvKey{JWKS: c.JWKS}
		want := slices.Contains(c.Usable, kid)
		for pin, cfg := range map[string]Config{"no pin": {}, "a thumbprint": {TrustedThumbprints: []string{kid}}} {
			err := verifyVector(t, tv, good, cfg)
			if (err == nil) != want {
				t.Errorf("%s, %s: %v, want accepted %v", c.Name, pin, err, want)
			}
			if !want && c.Usable != nil && !errors.Is(err, ErrUnknownKey) {
				t.Errorf("%s, %s: %v", c.Name, pin, err)
			}
			if only := c.Usable != nil && len(c.Usable) == 0 && len(c.Skipped) > 0; only != (err != nil && strings.Contains(err.Error(), "only keys of a kind this release does not know (kty ")) {
				t.Errorf("%s, %s: %v", c.Name, pin, err)
			}
		}
		if err := verifyVector(t, tv, good, Config{TrustedKeys: []*ecdsa.PublicKey{held[kid]}}); err != nil {
			t.Errorf("%s, the key held: %v", c.Name, err)
		}
		if want {
			accepted++
		} else {
			refused++
		}
	}
	if accepted < 10 || refused < 50 {
		t.Fatalf("%d sets with the key and %d without", accepted, refused)
	}
}

// The pins tell apart a key of ours that is not pinned and one that is, beside a kind the gate does not know, also when that
// entry carries the pinned kid.
func TestPinsWithAMixedKeySet(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	ja, _ := token.PublicJWK(a.Public())
	jb, _ := token.PublicJWK(b.Public())
	set := fmt.Sprintf(`{"keys":[{"kty":"AKP","kid":%q,"x":1},%s,%s]}`, thumb(t, a), mustRaw(t, ja), mustRaw(t, jb))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, set) }))
	defer srv.Close()
	d, ctx := packDescription(), context.Background()
	for name, r := range map[string]*Runner{
		"a thumbprint": pinnedRunner(t, srv.URL, nil, []string{thumb(t, a)}),
		"a key":        pinnedRunner(t, srv.URL, []*ecdsa.PublicKey{a.Public()}, nil),
	} {
		if _, err := r.VerifyToken(ctx, "ch-1", &d, issue(t, a, "ch-1", d)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := r.VerifyToken(ctx, "ch-1", &d, issue(t, b, "ch-1", d)); !errors.Is(err, ErrUnpinnedKey) {
			t.Errorf("%s: a key that is not pinned: %v", name, err)
		}
	}
}

func mustRaw(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A file that pins two keys, one of a kind this release does not know: one key counts, and stderr names the other.
func TestLoadTrustedKeysSaysWhatItSkips(t *testing.T) {
	j, _ := token.PublicJWK(newSigner(t).Public())
	path := filepath.Join(t.TempDir(), "keys.json")
	load := func(set string) ([]*ecdsa.PublicKey, error, string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(set), 0o600); err != nil {
			t.Fatal(err)
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stderr
		os.Stderr = w
		keys, err := LoadTrustedKeys(path)
		os.Stderr = old
		w.Close()
		var said bytes.Buffer
		_, _ = said.ReadFrom(r)
		return keys, err, said.String()
	}
	keys, err, said := load(fmt.Sprintf(`{"keys":[{"kty":"AKP","kid":"second"},%s]}`, mustRaw(t, j)))
	if err != nil || len(keys) != 1 || !strings.Contains(said, "the key second is skipped") || strings.Count(said, "\n") != 1 {
		t.Errorf("%v %v %q", keys, err, said)
	}
	if keys, err, _ := load(`{"keys":[{"kty":"AKP","kid":"second"}]}`); err == nil || !strings.Contains(err.Error(), "kty AKP") {
		t.Errorf("no usable key: %v %v", keys, err)
	}
}
