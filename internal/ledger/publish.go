package ledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

// PublishedKey is one key of GET /v1/ledger/keys. The field set is the contract a consumer decodes strictly (unknown
// fields refused), so it never grows: the origin is in the vkeys form, not here.
type PublishedKey struct {
	// KeyID is "k" plus the first 16 hex of the SHA-256 of the raw public key.
	KeyID string `json:"key_id"`
	// PublicKey is standard base64 of the raw 32-byte Ed25519 key.
	PublicKey string `json:"public_key"`
	// NotBefore is when the key starts signing (RFC 3339, UTC).
	NotBefore string `json:"not_before"`
	// NotAfter is when it stops (RFC 3339, UTC): null for the newest key, which is the key in use or, during a rotation, the
	// pending key (its not_before is ahead; the key in use then has this not_before as its not_after).
	NotAfter *string `json:"not_after"`
}

// PublishedKeys is GET /v1/ledger/keys's answer: every key the log ever signed with, oldest first, retired ones
// included, so every old checkpoint stays verifiable.
type PublishedKeys struct {
	Keys []PublishedKey `json:"keys"`
}

// Publish is the answer for rows (oldest first).
func Publish(rows []store.LedgerKey) PublishedKeys {
	out := PublishedKeys{Keys: make([]PublishedKey, 0, len(rows))}
	for _, k := range rows {
		p := PublishedKey{KeyID: k.KeyID, PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey), NotBefore: k.NotBefore.UTC().Format(time.RFC3339)}
		if k.NotAfter != nil {
			at := k.NotAfter.UTC().Format(time.RFC3339)
			p.NotAfter = &at
		}
		out.Keys = append(out.Keys, p)
	}
	return out
}

// VKeys is GET /v1/ledger/vkeys's body: one C2SP signed-note verifier key per line, oldest first, under each key's origin.
func VKeys(rows []store.LedgerKey) string {
	var b strings.Builder
	for _, k := range rows {
		b.WriteString(VKey(k.Origin, ed25519.PublicKey(k.PublicKey)))
		b.WriteByte('\n')
	}
	return b.String()
}

// WriteKeys answers a read of the published keys: 503 {"error":"ledger key not minted"} while there is none (never an
// empty list), else the JSON (or, with text, the vkeys), with Cache-Control: no-cache (a rotation must be seen at once)
// and an ETag of the body that If-None-Match is honoured against. A GET never mints.
func WriteKeys(w http.ResponseWriter, r *http.Request, rows []store.LedgerKey, text bool) {
	if len(rows) == 0 {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"ledger key not minted"}` + "\n"))
		return
	}
	var body []byte
	ctype := "application/json"
	if text {
		body, ctype = []byte(VKeys(rows)), "text/plain; charset=utf-8"
	} else {
		body, _ = json.Marshal(Publish(rows))
		body = append(body, '\n')
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		for _, c := range strings.Split(inm, ",") {
			if c = strings.TrimSpace(c); c == etag || c == "*" || c == "W/"+etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	w.Header().Set("Content-Type", ctype)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
