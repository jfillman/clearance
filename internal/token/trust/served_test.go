package trust

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/token"
)

// A key set read through the client gives the same keys as the bytes the core sent: an alg or use that was sent empty or null
// is another kind of key, and one that was not sent is ours.
func TestServedJSONReadsLikeTheBytesTheCoreSent(t *testing.T) {
	pub, err := token.PublicJWK(signer(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, member string
		value        any // nil is null
		drop, ours   bool
	}{
		{name: "alg not sent", member: "alg", drop: true, ours: true},
		{name: "use not sent", member: "use", drop: true, ours: true},
		{name: "alg empty", member: "alg", value: ""},
		{name: "use empty", member: "use", value: ""},
		{name: "alg null", member: "alg"},
		{name: "use null", member: "use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var k map[string]any
			if err := json.Unmarshal(raw, &k); err != nil {
				t.Fatal(err)
			}
			if tc.drop {
				delete(k, tc.member)
			} else {
				k[tc.member] = tc.value
			}
			sent, err := json.Marshal(map[string]any{"keys": []any{k}})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(sent)
			}))
			defer srv.Close()
			c, err := client.New(client.Options{BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			set, err := c.Keys(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			served, err := ServedJSON(set)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.ours {
				want = 1
			}
			for what, b := range map[string][]byte{"the bytes": sent, "through the client": served} {
				keys, skip, err := token.ReadJWKS(b)
				if err != nil || len(keys) != want || len(skip) != 1-want {
					t.Errorf("%s: %d keys, %d skipped, err %v; want %d of ours: %s", what, len(keys), len(skip), err, want, b)
				}
			}
		})
	}
}
