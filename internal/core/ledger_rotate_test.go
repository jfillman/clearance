package core

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

var rotT0 = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)

type rotClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *rotClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *rotClock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// rotCore is a core with a minted ledger key on an injected clock and one admin, user:admin.
func rotCore(t *testing.T, edit func(map[string]string)) (*Core, *rotClock, *ledger.MemoryKeyStore) {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	m := ledgerFiles(t, srv.URL, nil)
	delete(m, "CLEARANCE_LEDGER_KEY_FILE")
	m["CLEARANCE_LEDGER_KEY_SOURCE"], m["CLEARANCE_LEDGER_KEY_SECRET_PREFIX"], m["CLEARANCE_LEDGER_ORIGIN"] = "minted", "rel-ledger-key", "test-rotate-log"
	if edit != nil {
		edit(m)
	}
	lcfg, err := ledger.FromEnv(env(m))
	if err != nil {
		t.Fatal(err)
	}
	ks := &ledger.MemoryKeyStore{}
	clk := &rotClock{t: rotT0}
	cfg := Config{Memory: true, Auth: DevAuthenticator(), Ledger: lcfg, LedgerKeys: ks}
	cfg.Gate.Admins = []string{"user:admin"}
	c, err := Build(context.Background(), cfg, clk.Now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, clk, ks
}

func call(c *Core, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	c.Server.Handler().ServeHTTP(rec, req)
	return rec
}

func publishedKeys(t *testing.T, c *Core) ledger.PublishedKeys {
	t.Helper()
	rec := call(c, "GET", "/v1/ledger/keys", "", "")
	var got ledger.PublishedKeys
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return got
}

func rotateRecords(t *testing.T, c *Core) []map[string]any {
	t.Helper()
	recs, err := c.Store.Records(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, r := range recs {
		if r["tool"] == ledger.ToolKeyRotate {
			out = append(out, r)
		}
	}
	return out
}

func TestRotateRouteRefusesANonAdmin(t *testing.T) {
	c, _, ks := rotCore(t, nil)
	for name, token := range map[string]string{"a person who is not an admin": "user:dana", "a workload": "ns/sa/pipeline"} {
		if rec := call(c, "POST", "/v1/ledger/keys/rotate", token, `{}`); rec.Code != 403 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := call(c, "POST", "/v1/ledger/keys/rotate", "", `{}`); rec.Code != 401 {
		t.Errorf("no token: %d", rec.Code)
	}
	if n := len(publishedKeys(t, c).Keys); n != 1 || ks.Held() != 1 || len(rotateRecords(t, c)) != 0 {
		t.Fatalf("a refused caller changed something: %d keys, %d held, %d records", n, ks.Held(), len(rotateRecords(t, c)))
	}
}

// An admin's rotation: the pending key and the closed old key show correctly in the endpoint, the chain records it, and a
// second one while it is pending is 409.
func TestRotateRoutePublishesThePendingKey(t *testing.T) {
	c, clk, ks := rotCore(t, nil)
	rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{"reason":"scheduled by the owner"}`)
	var out map[string]any
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out["emergency"] != false || out["not_before"] != "2026-11-29T09:10:00Z" || out["seq"] == nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := publishedKeys(t, c)
	if len(got.Keys) != 2 {
		t.Fatalf("%+v", got)
	}
	old, next := got.Keys[0], got.Keys[1]
	if old.KeyID != out["previous_key_id"] || next.KeyID != out["key_id"] || next.NotBefore != "2026-11-29T09:10:00Z" || next.NotAfter != nil ||
		old.NotAfter == nil || *old.NotAfter != next.NotBefore {
		t.Fatalf("the pending key and the closed key: %+v", got)
	}
	if nb, _ := time.Parse(time.RFC3339, next.NotBefore); !nb.After(clk.Now()) {
		t.Fatal("the pending key is not in the future")
	}
	if vk := call(c, "GET", "/v1/ledger/vkeys", "", ""); strings.Count(vk.Body.String(), "\n") != 2 {
		t.Fatalf("vkeys: %q", vk.Body)
	}
	recs := rotateRecords(t, c)
	if len(recs) != 1 || recs[0]["principal"] != "user:admin" || recs[0]["ledger_key"].(map[string]any)["key_id"] != next.KeyID {
		t.Fatalf("the chain: %v", recs)
	}
	var sizes strings.Builder // CF-49: the rotation counts as the admin's, not as the core's own
	if err := c.Store.(store.WrittenCounter).Written().WriteMetrics(&sizes); err != nil || !strings.Contains(sizes.String(), `clearance_record_size_bytes_count{sender="caller"} 1`+"\n") {
		t.Errorf("the rotation's size: %v\n%s", err, sizes.String())
	}
	// Negative: a second rotation while one is pending.
	again := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{}`)
	if again.Code != 409 || !strings.Contains(again.Body.String(), next.KeyID) {
		t.Fatalf("%d %s", again.Code, again.Body)
	}
	if len(publishedKeys(t, c).Keys) != 2 || ks.Held() != 2 || len(rotateRecords(t, c)) != 1 {
		t.Fatal("the refused rotation changed something")
	}
	// Once the new key is in use, another rotation goes through (the switch needed no restart: the clock moved).
	clk.Add(10 * time.Minute)
	if rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(publishedKeys(t, c).Keys) != 3 {
		t.Fatal("the third key is not published")
	}
	// Negatives: an unknown field, a bad reason, and an emergency without one.
	clk.Add(time.Hour)
	for name, body := range map[string]string{"an unknown field": `{"lead":"1s"}`, "a control character in the reason": "{\"reason\":\"a\\u0007b\"}",
		"an emergency without a reason": `{"emergency":true}`, "not json": `nope`} {
		if rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", body); rec.Code != 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestEmergencyRotateRouteStartsTheKeyNow(t *testing.T) {
	c, clk, _ := rotCore(t, nil)
	clk.Add(time.Hour)
	rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{"emergency":true,"reason":"key exposed"}`)
	var out map[string]any
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out["emergency"] != true || out["not_before"] != "2026-11-29T10:00:00Z" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := publishedKeys(t, c)
	if got.Keys[1].NotBefore != "2026-11-29T10:00:00Z" || got.Keys[0].NotAfter == nil || *got.Keys[0].NotAfter != got.Keys[1].NotBefore {
		t.Fatalf("%+v", got)
	}
	if recs := rotateRecords(t, c); len(recs) != 1 || recs[0]["ledger_key"].(map[string]any)["emergency"] != true {
		t.Fatalf("%v", recs)
	}
}

// An emergency over a pending routine rotation: the route answers 200 naming what it superseded, a routine one is still 409,
// and the endpoint lists all three keys, the superseded one with a zero-length period.
func TestEmergencyRotateRouteSupersedesAPendingOne(t *testing.T) {
	c, clk, _ := rotCore(t, nil)
	var routine map[string]any
	if rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{}`); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &routine) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{}`); rec.Code != 409 {
		t.Fatalf("a routine rotation during a pending one: %d", rec.Code)
	}
	if rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:dana", `{"emergency":true,"reason":"x"}`); rec.Code != 403 {
		t.Fatalf("a non-admin emergency: %d", rec.Code)
	}
	clk.Add(2 * time.Minute)
	var em map[string]any
	rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{"emergency":true,"reason":"key exposed"}`)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &em) != nil || em["supersedes"] != routine["key_id"] || em["previous_key_id"] != routine["previous_key_id"] ||
		em["not_before"] != "2026-11-29T09:02:00Z" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := publishedKeys(t, c)
	if len(got.Keys) != 3 {
		t.Fatalf("%+v", got)
	}
	inUse, emergency, superseded := got.Keys[0], got.Keys[1], got.Keys[2]
	if inUse.KeyID != em["previous_key_id"] || inUse.NotAfter == nil || *inUse.NotAfter != "2026-11-29T09:02:00Z" ||
		emergency.KeyID != em["key_id"] || emergency.NotBefore != "2026-11-29T09:02:00Z" || emergency.NotAfter != nil ||
		superseded.KeyID != routine["key_id"] || superseded.NotAfter == nil || *superseded.NotAfter != superseded.NotBefore || superseded.NotBefore != "2026-11-29T09:10:00Z" {
		t.Fatalf("the three keys: %+v", got)
	}
	if vk := call(c, "GET", "/v1/ledger/vkeys", "", ""); strings.Count(vk.Body.String(), "\n") != 3 {
		t.Fatalf("vkeys: %q", vk.Body)
	}
	if recs := rotateRecords(t, c); len(recs) != 2 || recs[1]["ledger_key"].(map[string]any)["supersedes"] != routine["key_id"] {
		t.Fatalf("%v", recs)
	}
}

// A core whose key is a file refuses a rotation with a clear error, after the admin check.
func TestRotateRouteRefusesAFileKey(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	lcfg, err := ledger.FromEnv(env(ledgerFiles(t, srv.URL, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Memory: true, Auth: DevAuthenticator(), Ledger: lcfg}
	cfg.Gate.Admins = []string{"user:admin"}
	c, err := Build(context.Background(), cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.LedgerRotator != nil {
		t.Fatal("a file key has a rotator")
	}
	rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:admin", `{}`)
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "CLEARANCE_LEDGER_KEY_SOURCE=minted") || !strings.Contains(rec.Body.String(), "by hand") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := call(c, "POST", "/v1/ledger/keys/rotate", "user:dana", `{}`); rec.Code != 403 {
		t.Fatalf("a non-admin on a file-key core: %d", rec.Code)
	}
	// And a core with no ledger at all.
	offCfg := Config{Memory: true, Auth: DevAuthenticator()}
	offCfg.Gate.Admins = []string{"user:admin"}
	off, err := Build(context.Background(), offCfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	if rec := call(off, "POST", "/v1/ledger/keys/rotate", "user:admin", `{}`); rec.Code != 404 {
		t.Fatalf("a core with no ledger: %d %s", rec.Code, rec.Body)
	}
}

// The expiry loop's turn rotates a key older than CLEARANCE_LEDGER_KEY_MAX_AGE, once.
func TestTheExpiryLoopRotatesAKeyPastMaxAge(t *testing.T) {
	c, clk, _ := rotCore(t, func(m map[string]string) {
		m["CLEARANCE_LEDGER_KEY_MAX_AGE"] = "48h"
		m["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"] = "5m"
	})
	ctx := context.Background()
	clk.Add(48 * time.Hour)
	c.rotateLedgerKey(ctx)
	if n := len(publishedKeys(t, c).Keys); n != 1 {
		t.Fatalf("a key exactly maxAge old was rotated (%d keys)", n)
	}
	clk.Add(time.Second)
	c.rotateLedgerKey(ctx)
	got := publishedKeys(t, c)
	if len(got.Keys) != 2 || got.Keys[1].NotBefore != "2026-12-01T09:05:01Z" {
		t.Fatalf("%+v", got)
	}
	c.rotateLedgerKey(ctx)
	if recs := rotateRecords(t, c); len(publishedKeys(t, c).Keys) != 2 || len(recs) != 1 || recs[0]["ledger_key"].(map[string]any)["trigger"] != "scheduled" {
		t.Fatalf("a second turn rotated again, or the record is wrong: %v", recs)
	}
}

func TestRotationSettingsInTheEnvironment(t *testing.T) {
	cfg, err := FromEnv(env(mintedEnv(t)))
	if err != nil || cfg.Ledger.Minted.RotationLead != 10*time.Minute || cfg.Ledger.Minted.MaxAge != 0 {
		t.Fatalf("the defaults: %+v %v", cfg.Ledger.Minted, err)
	}
	m := mintedEnv(t)
	m["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"], m["CLEARANCE_LEDGER_KEY_MAX_AGE"] = "30m", "8760h"
	if cfg, err := FromEnv(env(m)); err != nil || cfg.Ledger.Minted.RotationLead != 30*time.Minute || cfg.Ledger.Minted.MaxAge != 8760*time.Hour {
		t.Fatalf("%+v %v", cfg.Ledger.Minted, err)
	}
	for name, edit := range map[string]func(map[string]string){
		"a max age under 24h":          func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_MAX_AGE"] = "23h" },
		"a max age over 8760h":         func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_MAX_AGE"] = "8761h" },
		"a max age that is not a time": func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_MAX_AGE"] = "a year" },
		"a lead under 1s":              func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"] = "0s" },
		"a negative lead":              func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"] = "-5m" },
		"a lead over 168h":             func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_ROTATION_LEAD"] = "169h" },
		"no generations":               func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_GENERATIONS"] = "0" },
		"too many generations":         func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_GENERATIONS"] = "1001" },
		"generations that are not one": func(m map[string]string) { m["CLEARANCE_LEDGER_KEY_GENERATIONS"] = "many" },
	} {
		m := mintedEnv(t)
		edit(m)
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A file key takes neither: it is rotated by hand, and the setting would silently do nothing.
	m = mintedEnv(t)
	m["CLEARANCE_LEDGER_KEY_GENERATIONS"] = "16"
	if cfg, err := FromEnv(env(m)); err != nil || cfg.Ledger.Minted.Generations != 16 {
		t.Fatalf("%+v %v", cfg.Ledger.Minted, err)
	}
	for _, k := range []string{"CLEARANCE_LEDGER_KEY_ROTATION_LEAD", "CLEARANCE_LEDGER_KEY_MAX_AGE", "CLEARANCE_LEDGER_KEY_GENERATIONS"} {
		files := ledgerFiles(t, "http://witness.invalid", nil)
		files[k] = "48h"
		if _, err := FromEnv(env(files)); err == nil {
			t.Errorf("the file source accepted %s", k)
		}
		if _, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://x", k: "48h"})); err == nil {
			t.Errorf("%s with the ledger off was accepted", k)
		}
	}
}
