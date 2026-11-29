package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

var keyT0 = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// ledgerKeysServer is a core's HTTP surface over st, with the minted ledger key on or off.
func ledgerKeysServer(t *testing.T, st store.Store, on bool) http.Handler {
	t.Helper()
	c, err := core.Build(context.Background(), core.Config{Memory: true, Auth: core.DevAuthenticator()}, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	srv, err := server.New(context.Background(), server.Options{Store: st, Engine: c.Engine, Auth: core.DevAuthenticator(), LedgerKeys: on,
		Clock: func() time.Time { return keyT0 }, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func getPath(h http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// fixedKeys is the golden's world: a retired key and the key in use. The bytes are fixed, not secret.
func fixedKeys(t *testing.T, st store.Store) {
	t.Helper()
	end := keyT0.Add(24 * time.Hour)
	err := st.Atomic(context.Background(), func(tx store.Tx) error {
		w := tx.(store.LedgerKeyWriter)
		if err := w.AddLedgerKey(context.Background(), store.LedgerKey{KeyID: "k0a1b2c3d4e5f6071", Origin: "example-log", Generation: 1, PublicKey: bytes.Repeat([]byte{0x11}, 32), NotBefore: keyT0}); err != nil {
			return err
		}
		// A rotation: the second key is the pending one, and the first is closed at its not_before in the same transaction.
		return w.RotateLedgerKey(context.Background(), store.LedgerKey{KeyID: "k8f7e6d5c4b3a2910", Origin: "example-log", Generation: 2, PublicKey: bytes.Repeat([]byte{0x22}, 32), NotBefore: end}, keyT0)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Before a key is minted the route is a 503 with a named error, never an empty list; a GET never mints.
func TestLedgerKeysAre503BeforeAKeyIsMinted(t *testing.T) {
	st := memory.New()
	h := ledgerKeysServer(t, st, true)
	for _, p := range []string{"/v1/ledger/keys", "/v1/ledger/vkeys"} {
		rec := getPath(h, p)
		if rec.Code != 503 || strings.TrimSpace(rec.Body.String()) != `{"error":"ledger key not minted"}` {
			t.Fatalf("%s: %d %q", p, rec.Code, rec.Body)
		}
	}
	if ks, _ := st.LedgerKeys(context.Background()); len(ks) != 0 {
		t.Fatal("a GET minted a key")
	}
	// Positive: with a key, 200 and no token asked.
	fixedKeys(t, st)
	if rec := getPath(h, "/v1/ledger/keys"); rec.Code != 200 {
		t.Fatalf("after the mint: %d %s", rec.Code, rec.Body)
	}
}

// With the key not minted by the core (source file) both routes are 404, even with keys in the table.
func TestLedgerKeysAre404WhenTheCoreDoesNotMint(t *testing.T) {
	st := memory.New()
	fixedKeys(t, st)
	h := ledgerKeysServer(t, st, false)
	for _, p := range []string{"/v1/ledger/keys", "/v1/ledger/vkeys"} {
		if rec := getPath(h, p); rec.Code != 404 {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
	}
}

// A write is not a read: only GET is routed.
func TestLedgerKeysTakeNoWrites(t *testing.T) {
	h := ledgerKeysServer(t, memory.New(), true)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/v1/ledger/keys", strings.NewReader("{}")))
		if rec.Code < 400 {
			t.Errorf("%s answered %d", m, rec.Code)
		}
	}
}

// The adapter-decoder fixture. The body is the golden checked into testdata, byte for byte. A strict decoder shaped like the
// consumer's (unknown fields refused, base64 of 32 raw bytes, RFC 3339 times, key id of 1 to 64 of A-Za-z0-9._-,
// not_after null or after not_before, oldest first) reads it, and it validates against the contract's own schema.
func TestLedgerKeysMatchTheAdapterDecoderFixture(t *testing.T) {
	st := memory.New()
	fixedKeys(t, st)
	rec := getPath(ledgerKeysServer(t, st, true), "/v1/ledger/keys", "Accept", "application/json")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	golden, err := os.ReadFile("testdata/ledger-keys.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Body.Bytes(), golden) {
		t.Fatalf("the response is not the golden:\n%s\nwant\n%s", rec.Body, golden)
	}
	checkAdapterShape(t, golden)

	// Negative: the decoder refuses a field the fixture does not have, so the fixture is a real fence.
	if err := strictDecode([]byte(`{"keys":[],"private_key":"x"}`)); err == nil {
		t.Fatal("the strict decoder accepted an unknown field")
	}
	if err := strictDecode([]byte(`{"keys":[{"key_id":"k1","origin":"x","public_key":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + `","not_before":"2026-01-01T00:00:00Z","not_after":null}]}`)); err == nil {
		t.Fatal("the strict decoder accepted an origin field")
	}
	if err := strictDecode([]byte(`{"keys":[{"key_id":"k1","public_key":"AAAA","not_before":"2026-01-01T00:00:00Z","not_after":null}]}`)); err == nil {
		t.Fatal("the strict decoder accepted a short key")
	}

	// The same bytes validate against the contract's schema for the answer (and a bad one does not).
	contract, err := os.ReadFile("../../contract/clearance-core.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(contract, &doc); err != nil {
		t.Fatal(err)
	}
	// The answer's schema with its one $ref resolved into $defs: the contract's own text, not a copy of it.
	entry := strings.ReplaceAll(string(doc.Components.Schemas["LedgerPublishedKeys"]), "#/components/schemas/", "#/$defs/")
	root := `{"$defs":{"LedgerPublishedKey":` + string(doc.Components.Schemas["LedgerPublishedKey"]) + `},` + strings.TrimPrefix(strings.TrimSpace(entry), "{")
	c := jsonschema.NewCompiler()
	rv, err := jsonschema.UnmarshalJSON(strings.NewReader(root))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource("https://example.invalid/schemas/entry", rv); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("https://example.invalid/schemas/entry")
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(golden))
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("the golden does not match the contract: %v", err)
	}
	bad, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"keys":[{"key_id":"k1","public_key":"x","not_before":"x"}]}`))
	if sch.Validate(bad) == nil {
		t.Fatal("the schema accepted a key with no not_after")
	}
}

// A rotation in progress (C-20): the key in use is closed at the pending key's not_before, which is still ahead of the core's
// clock. The cloud adapter's strict decoder accepts a future not_before, and the two instants are the same.
func TestLedgerKeysShowAPendingKey(t *testing.T) {
	st := memory.New()
	fixedKeys(t, st) // the second key starts a day after keyT0, the server's clock: it is pending
	rec := getPath(ledgerKeysServer(t, st, true), "/v1/ledger/keys")
	var got struct {
		Keys []struct {
			KeyID     string  `json:"key_id"`
			NotBefore string  `json:"not_before"`
			NotAfter  *string `json:"not_after"`
		} `json:"keys"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got.Keys) != 2 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if err := strictDecode(rec.Body.Bytes()); err != nil {
		t.Fatalf("the adapter's decoder refused a pending key: %v", err)
	}
	old, next := got.Keys[0], got.Keys[1]
	if nb, _ := time.Parse(time.RFC3339, next.NotBefore); !nb.After(keyT0) {
		t.Fatalf("the pending key starts %s, not after the clock %s", next.NotBefore, keyT0)
	}
	if old.NotAfter == nil || *old.NotAfter != next.NotBefore || next.NotAfter != nil {
		t.Fatalf("the key in use is closed at the pending key's not_before: %+v", got.Keys)
	}
	// Negative: the decoder still refuses a pending key that starts before the key it replaces (periods may not overlap).
	if err := strictDecode([]byte(`{"keys":[{"key_id":"k1","public_key":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + `","not_before":"2026-11-29T10:00:00Z","not_after":null},` +
		`{"key_id":"k2","public_key":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)) + `","not_before":"2026-11-29T09:00:00Z","not_after":null}]}`)); err == nil {
		t.Fatal("the decoder accepted keys out of order")
	}
}

var adapterKeyID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// strictDecode is the shape of a consumer's strict decoder of this answer.
func strictDecode(body []byte) error {
	type wireKey struct {
		KeyID     string  `json:"key_id"`
		PublicKey string  `json:"public_key"`
		NotBefore string  `json:"not_before"`
		NotAfter  *string `json:"not_after"`
	}
	var w struct {
		Keys []wireKey `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	var prev time.Time
	for _, k := range w.Keys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(pub) != 32 || bytes.Equal(pub, make([]byte, 32)) || !adapterKeyID.MatchString(k.KeyID) {
			return io.ErrUnexpectedEOF
		}
		nb, err := time.Parse(time.RFC3339, k.NotBefore)
		if err != nil || nb.Before(prev) {
			return io.ErrUnexpectedEOF
		}
		prev = nb
		if k.NotAfter != nil {
			na, err := time.Parse(time.RFC3339, *k.NotAfter)
			if err != nil || na.Before(nb) {
				return io.ErrUnexpectedEOF
			}
		}
	}
	return nil
}

func checkAdapterShape(t *testing.T, body []byte) {
	t.Helper()
	if err := strictDecode(body); err != nil {
		t.Fatalf("the strict decoder refused the golden: %v", err)
	}
	var w struct {
		Keys []struct {
			NotAfter *string `json:"not_after"`
		} `json:"keys"`
	}
	_ = json.Unmarshal(body, &w)
	if len(w.Keys) != 2 || w.Keys[0].NotAfter == nil || w.Keys[1].NotAfter != nil {
		t.Fatalf("the golden is a retired key then the key in use: %+v", w.Keys)
	}
}

// The ETag changes with the keys, so a rotation is seen at once; a matching If-None-Match is a 304.
func TestLedgerKeysETag(t *testing.T) {
	st := memory.New()
	fixedKeys(t, st)
	h := ledgerKeysServer(t, st, true)
	first := getPath(h, "/v1/ledger/keys")
	if first.Header().Get("Cache-Control") != "no-cache" || first.Header().Get("ETag") == "" {
		t.Fatalf("%v", first.Header())
	}
	if rec := getPath(h, "/v1/ledger/keys", "If-None-Match", first.Header().Get("ETag")); rec.Code != 304 {
		t.Fatalf("conditional: %d", rec.Code)
	}
	if rec := getPath(h, "/v1/ledger/keys", "If-None-Match", `"other"`); rec.Code != 200 {
		t.Fatalf("a different tag: %d", rec.Code)
	}
}
