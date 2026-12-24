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
