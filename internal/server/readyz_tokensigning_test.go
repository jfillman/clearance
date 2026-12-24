package server_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// SDK-18: /readyz says whether tokens are signed and with which key; no key is still ready.
func TestReadyzTokenSigning(t *testing.T) {
	l := newRevLab(t, "", nil)
	type body struct {
		OK           bool `json:"ok"`
		TokenSigning *struct {
			Enabled bool   `json:"enabled"`
			KeyID   string `json:"keyId"`
		} `json:"tokenSigning"`
	}
	for _, tc := range []struct {
		name    string
		enabled bool
		kid     string
	}{{"signing", true, "abc"}, {"no key", false, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := l.serverOnSigning(t, tc.enabled, tc.kid, &fakeClock{t: time.Now()})
			rec := serve(srv.Handler(), context.Background(), "GET", "/readyz", "", nil)
			var b body
			if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || rec.Code != 200 || !b.OK || b.TokenSigning == nil {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			if b.TokenSigning.Enabled != tc.enabled || b.TokenSigning.KeyID != tc.kid {
				t.Fatalf("%+v", b.TokenSigning)
			}
			if !tc.enabled {
				var raw map[string]map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &raw)
				if _, has := raw["tokenSigning"]["keyId"]; has {
					t.Fatal("keyId present with no key")
				}
			}
		})
	}
}

// SDK-18 done-when 1 and 2 through a built core: with a signing key, /readyz's keyId is the kid GET /v1/keys serves and
// the signer's own key id; with none, the core is ready and says off.
func TestCoreReadyzTokenSigningMatchesKeys(t *testing.T) {
	type rz struct {
		OK           bool `json:"ok"`
		TokenSigning *struct {
			Enabled bool    `json:"enabled"`
			KeyID   *string `json:"keyId"`
		} `json:"tokenSigning"`
	}
	get := func(f *fixture) rz {
		t.Helper()
		a := f.do("GET", "/readyz", "", nil)
		raw, _ := json.Marshal(a.body)
		var r rz
		if a.status != 200 || json.Unmarshal(raw, &r) != nil || !r.OK || r.TokenSigning == nil {
			t.Fatalf("readyz: %d %v", a.status, a.body)
		}
		return r
	}
	t.Run("with a key", func(t *testing.T) {
		f, s := tokenFixture(t)
		r := get(f)
		keys := f.do("GET", "/v1/keys", "", nil)
		list, _ := keys.body["keys"].([]any)
		if len(list) != 1 {
			t.Fatalf("keys: %v", keys.body)
		}
		kid, _ := list[0].(map[string]any)["kid"].(string)
		if !r.TokenSigning.Enabled || r.TokenSigning.KeyID == nil || *r.TokenSigning.KeyID != kid || kid != s.KeyID() {
			t.Fatalf("readyz %+v, /v1/keys kid %q, signer %q", r.TokenSigning, kid, s.KeyID())
		}
	})
	t.Run("without a key", func(t *testing.T) {
		f := memFixture(t)
		r := get(f)
		if r.TokenSigning.Enabled || r.TokenSigning.KeyID != nil {
			t.Fatalf("%+v", r.TokenSigning)
		}
	})
}
