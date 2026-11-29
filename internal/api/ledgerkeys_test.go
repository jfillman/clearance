package api

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// clearance-api serves the ledger's public keys from the core's table: public, 503 before a key is minted.
func TestLedgerKeysRoutes(t *testing.T) {
	t.Run("before a key is minted", func(t *testing.T) {
		each(t, world{}, func(t *testing.T, h *harness) {
			for _, p := range []string{"/v1/ledger/keys", "/v1/ledger/vkeys"} {
				if r := h.get(p, ""); r.status != 503 || strings.TrimSpace(string(r.body)) != `{"error":"ledger key not minted"}` {
					t.Fatalf("%s: %d %s", p, r.status, r.body)
				}
			}
		})
	})
	t.Run("with a key", func(t *testing.T) {
		w := world{lkeys: []store.LedgerKey{{KeyID: "k0a1b2c3d4e5f6071", Origin: "example-log", Generation: 1, PublicKey: bytes.Repeat([]byte{0x11}, 32),
			NotBefore: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)}}}
		each(t, w, func(t *testing.T, h *harness) {
			r := h.get("/v1/ledger/keys", "") // no token: public
			want := `{"keys":[{"key_id":"k0a1b2c3d4e5f6071","public_key":"ERERERERERERERERERERERERERERERERERERERERERE=","not_before":"2026-11-28T10:00:00Z","not_after":null}]}`
			if r.status != 200 || strings.TrimSpace(string(r.body)) != want {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if v := h.get("/v1/ledger/vkeys", ""); v.status != 200 || !strings.HasPrefix(string(v.body), "example-log+") {
				t.Fatalf("vkeys %d %s", v.status, v.body)
			}
		})
	})
}
