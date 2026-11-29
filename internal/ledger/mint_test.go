package ledger_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

var t0 = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// lockedBuf is a log sink that concurrent mints write (each EnsureKey call gets its own handler over it).
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type mintRig struct {
	st   *memory.Store
	ks   *ledger.MemoryKeyStore
	logs *lockedBuf
	clk  *testClock
}

func newRig() *mintRig {
	return &mintRig{st: memory.New(), ks: &ledger.MemoryKeyStore{}, logs: &lockedBuf{}, clk: &testClock{t: t0}}
}

func (r *mintRig) cfg() ledger.MintConfig {
	return ledger.MintConfig{Origin: "test-log", Keys: r.ks, Store: r.st, Clock: r.clk.Now, Version: "0.0.0-test",
		Log: slog.New(slog.NewTextHandler(r.logs, nil))}
}

func (r *mintRig) keys(t *testing.T) []store.LedgerKey {
	t.Helper()
	ks, err := r.st.LedgerKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func (r *mintRig) mintRecords(t *testing.T) []store.Record {
	t.Helper()
	recs, err := r.st.Records(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Record
	for _, rec := range recs {
		if rec["tool"] == ledger.ToolKeyMint {
			out = append(out, rec)
		}
	}
	return out
}

func signNote(t *testing.T, k ledger.LogKey, text string) []byte {
	t.Helper()
	b, err := note.Sign(&note.Note{Text: text}, k.Signer)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The first start mints a key and records it in the chain; the next start loads the same key and mints nothing.
func TestMintOnFirstStartThenTheSameKeyOnRestart(t *testing.T) {
	r := newRig()
	first, err := ledger.EnsureKey(context.Background(), r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	rows := r.keys(t)
	if len(rows) != 1 || rows[0].NotAfter != nil || !rows[0].NotBefore.Equal(t0) || rows[0].Origin != "test-log" {
		t.Fatalf("the key table: %+v", rows)
	}
	if id := ledger.KeyID(ed25519.PublicKey(rows[0].PublicKey)); id != rows[0].KeyID || !strings.HasPrefix(id, "k") || len(id) != 17 {
		t.Fatalf("key id %q is not derived from the key", rows[0].KeyID)
	}
	recs := r.mintRecords(t)
	if len(recs) != 1 {
		t.Fatalf("%d mint records in the chain, want 1", len(recs))
	}
	if first.Origin() != "test-log" || r.ks.Held() != 1 {
		t.Fatalf("origin %q, %d keys held", first.Origin(), r.ks.Held())
	}

	again, err := ledger.EnsureKey(context.Background(), r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.keys(t)) != 1 || r.ks.Held() != 1 || len(r.mintRecords(t)) != 1 {
		t.Fatal("a restart minted a second key")
	}
	// The same key: a note the first signed verifies under the second's verifiers.
	if _, err := note.Open(signNote(t, first, "x\n"), note.VerifierList(again.Verifiers...)); err != nil {
		t.Fatalf("the restarted key is another key: %v", err)
	}
	if first.Signer.KeyHash() != again.Signer.KeyHash() {
		t.Fatal("the restarted signer is another key")
	}
}

// A crash between storing the private half and recording the row: the next start adopts the stored key.
func TestACrashBetweenTheStoreAndTheRowAdoptsTheStoredKey(t *testing.T) {
	r := newRig()
	m, err := ledger.NewKey("test-log")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ks.Create(context.Background(), 1, ledger.StoredKey{KeyID: m.ID, Secret: m.Secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.EnsureKey(context.Background(), r.cfg()); err != nil {
		t.Fatal(err)
	}
	rows := r.keys(t)
	if len(rows) != 1 || rows[0].KeyID != m.ID || r.ks.Held() != 1 {
		t.Fatalf("adopted %+v, %d held: want the stored key %s and no second one", rows, r.ks.Held(), m.ID)
	}
	// Negative: a stored key whose recorded id is not its own is refused, never adopted.
	r2 := newRig()
	_ = r2.ks.Create(context.Background(), 1, ledger.StoredKey{KeyID: "k0000000000000000", Secret: m.Secret})
	if _, err := ledger.EnsureKey(context.Background(), r2.cfg()); err == nil || len(r2.keys(t)) != 0 {
		t.Fatalf("a mislabelled stored key was adopted: %v", err)
	}
}

// A failed store write mints nothing: no row, no chain record.
func TestAFailedStoreWriteMintsNothing(t *testing.T) {
	r := newRig()
	r.ks.FailCreate = errors.New("the API server is down")
	if _, err := ledger.EnsureKey(context.Background(), r.cfg()); err == nil {
		t.Fatal("a key was minted without a place to keep it")
	}
	if len(r.keys(t)) != 0 || len(r.mintRecords(t)) != 0 {
		t.Fatal("a row or a record was written for a key that was not kept")
	}
}

// A current key whose private half is gone, or is another key, is an error: the core never mints a replacement quietly.
func TestAMissingOrForeignPrivateHalfIsRefused(t *testing.T) {
	r := newRig()
	if _, err := ledger.EnsureKey(context.Background(), r.cfg()); err != nil {
		t.Fatal(err)
	}
	gone := &mintRig{st: r.st, ks: &ledger.MemoryKeyStore{}, logs: r.logs, clk: r.clk}
	if _, err := ledger.EnsureKey(context.Background(), gone.cfg()); err == nil {
		t.Fatal("started with no private key")
	}
	other, _ := ledger.NewKey("test-log")
	foreign := &mintRig{st: r.st, ks: &ledger.MemoryKeyStore{}, logs: r.logs, clk: r.clk}
	_ = foreign.ks.Create(context.Background(), 1, ledger.StoredKey{KeyID: r.keys(t)[0].KeyID, Secret: other.Secret})
	if _, err := ledger.EnsureKey(context.Background(), foreign.cfg()); err == nil {
		t.Fatal("started with another key's private half")
	}
	if len(r.keys(t)) != 1 {
		t.Fatal("a refusal minted a key")
	}
}

// Two concurrent mints produce one key (the key store is create-only; the table refuses a second open key).
func TestConcurrentMintsProduceOneKey(t *testing.T) {
	r := newRig()
	var wg sync.WaitGroup
	hashes := make([]uint32, 8)
	errs := make([]error, 8)
	for i := range hashes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := ledger.EnsureKey(context.Background(), r.cfg())
			errs[i] = err
			if err == nil {
				hashes[i] = k.Signer.KeyHash()
			}
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil || hashes[i] != hashes[0] {
			t.Fatalf("caller %d: %v, key %x against %x: every concurrent start gets the one key", i, err, hashes[i], hashes[0])
		}
	}
	if n := len(r.keys(t)); n != 1 || r.ks.Held() != 1 || len(r.mintRecords(t)) != 1 {
		t.Fatalf("%d keys, %d held, %d records after concurrent mints", n, r.ks.Held(), len(r.mintRecords(t)))
	}
}

// A checkpoint signed by a retired key still verifies after the log moved to a new key (what C-20 does by rotation:
// here the rotation is done by hand with the store's primitives).
func TestACheckpointOfARetiredKeyStillVerifies(t *testing.T) {
	ctx := context.Background()
	r := newRig()
	old, err := ledger.EnsureKey(ctx, r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	oldNote := signNote(t, old, "clearance-ledger checkpoint\n")
	oldID := r.keys(t)[0].KeyID

	next, _ := ledger.NewKey("test-log")
	if err := r.ks.Create(ctx, 2, ledger.StoredKey{KeyID: next.ID, Secret: next.Secret}); err != nil {
		t.Fatal(err)
	}
	if err := r.st.Atomic(ctx, func(tx store.Tx) error {
		return tx.(store.LedgerKeyWriter).RotateLedgerKey(ctx, store.LedgerKey{KeyID: next.ID, Origin: "test-log", Generation: 2, PublicKey: next.Public, NotBefore: t0.Add(time.Hour)}, t0)
	}); err != nil {
		t.Fatal(err)
	}
	if ks := r.keys(t); ks[0].KeyID != oldID || ks[0].NotAfter == nil || !ks[0].NotAfter.Equal(t0.Add(time.Hour)) {
		t.Fatalf("the old key is closed at the new key's not_before: %+v", ks[0])
	}
	r.clk.Set(t0.Add(2 * time.Hour)) // past the switch
	cur, err := ledger.EnsureKey(ctx, r.cfg())
	if err != nil {
		t.Fatal(err)
	}
	if cur.Signer.KeyHash() == old.Signer.KeyHash() || len(cur.Verifiers) != 2 {
		t.Fatalf("after the rotation: %d verifiers, signer unchanged %v", len(cur.Verifiers), cur.Signer.KeyHash() == old.Signer.KeyHash())
	}
	if cur.Verifiers[0].KeyHash() != cur.Signer.KeyHash() {
		t.Fatal("the key in use is not the first verifier")
	}
	if _, err := note.Open(oldNote, note.VerifierList(cur.Verifiers...)); err != nil {
		t.Fatalf("the retired key's checkpoint no longer verifies: %v", err)
	}
	if _, err := note.Open(signNote(t, cur, "new\n"), note.VerifierList(cur.Verifiers...)); err != nil {
		t.Fatalf("the new key's checkpoint does not verify: %v", err)
	}
	// Negative: with only the key in use, the old checkpoint does not verify (the retired verifier is what makes it).
	if _, err := note.Open(oldNote, note.VerifierList(cur.Verifiers[0])); err == nil {
		t.Fatal("the old checkpoint verified without the retired key")
	}
	// Negative: a note signed by a key the log never had does not verify.
	stranger, _ := ledger.NewKey("test-log")
	if _, err := note.Open(forge(t, stranger, "x\n"), note.VerifierList(cur.Verifiers...)); err == nil {
		t.Fatal("a stranger's checkpoint verified")
	}
}

func forge(t *testing.T, m ledger.MintedKey, text string) []byte {
	t.Helper()
	k := keyFrom(t, m)
	return signNote(t, k, text)
}

func keyFrom(t *testing.T, m ledger.MintedKey) ledger.LogKey {
	t.Helper()
	f := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(f, append(m.Secret, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := ledger.LoadLogKey(f, "")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The private key's bytes appear nowhere a reader can see: not the log, not the chain, not the published keys, not an error.
func TestThePrivateKeyIsNeverPublishedOrLogged(t *testing.T) {
	r := newRig()
	if _, err := ledger.EnsureKey(context.Background(), r.cfg()); err != nil {
		t.Fatal(err)
	}
	held, _ := r.ks.Get(context.Background(), 1)
	secret := string(held.Secret)
	seed := strings.SplitN(strings.TrimSpace(secret), "+", 5)[4] // the base64 may itself hold a "+"
	recs, _ := r.st.Records(context.Background(), 0, 100)
	chain, _ := json.Marshal(recs)
	pub, _ := json.Marshal(ledger.Publish(r.keys(t)))
	for name, hay := range map[string]string{"log": r.logs.String(), "chain": string(chain), "keys": string(pub), "vkeys": ledger.VKeys(r.keys(t))} {
		if strings.Contains(hay, strings.TrimSpace(seed)) || strings.Contains(hay, "PRIVATE+KEY") {
			t.Errorf("the %s carries key material", name)
		}
	}
}

func TestVKeyIsTheSignedNoteVerifierKey(t *testing.T) {
	skey, vkey, err := note.GenerateKey(nil, "some-log")
	if err != nil {
		t.Fatal(err)
	}
	_ = skey
	pub, err := ledger.PublicOf(vkey)
	if err != nil {
		t.Fatal(err)
	}
	if got := ledger.VKey("some-log", pub); got != vkey {
		t.Fatalf("VKey %q, the library's %q", got, vkey)
	}
	for _, bad := range []string{"", "a+b", "a+00000000+AAAA", "a+b+c+d"} {
		if _, err := ledger.PublicOf(bad); err == nil {
			t.Errorf("PublicOf(%q) accepted", bad)
		}
	}
}

// ---- the secret store, against a fake API server ----

type fakeKube struct {
	mu      sync.Mutex
	secrets map[string]map[string]any
	auth    []string
	failGet int
}

func (f *fakeKube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	const base = "/api/v1/namespaces/tenant-ns/secrets"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base:
		var o map[string]any
		_ = json.NewDecoder(r.Body).Decode(&o)
		name := o["metadata"].(map[string]any)["name"].(string)
		if _, ok := f.secrets[name]; ok {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if f.secrets == nil {
			f.secrets = map[string]map[string]any{}
		}
		f.secrets[name] = o
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(o)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/"):
		if f.failGet != 0 {
			w.WriteHeader(f.failGet)
			return
		}
		o, ok := f.secrets[strings.TrimPrefix(r.URL.Path, base+"/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(o)
	default:
		w.WriteHeader(http.StatusForbidden) // the Role grants create and get on secrets, nothing else
	}
}

func secretRig(t *testing.T) (*ledger.SecretStore, *fakeKube) {
	t.Helper()
	fk := &fakeKube{}
	srv := httptest.NewServer(fk)
	t.Cleanup(srv.Close)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ledger.NewSecretStoreIn("tenant-ns", "rel-ledger-key")
	if err != nil {
		t.Fatal(err)
	}
	s.API, s.TokenFile, s.Do = srv.URL, tok, srv.Client().Do
	return s, fk
}

func TestTheSecretStoreCreatesAndReadsBackAndNeverOverwrites(t *testing.T) {
	ctx := context.Background()
	s, fk := secretRig(t)
	m, _ := ledger.NewKey("test-log")
	if _, err := s.Get(ctx, 1); !errors.Is(err, ledger.ErrKeyStoreNotFound) {
		t.Fatalf("before the first key: %v", err)
	}
	if err := s.Create(ctx, 1, ledger.StoredKey{KeyID: m.ID, Secret: m.Secret}); err != nil {
		t.Fatal(err)
	}
	o := fk.secrets["rel-ledger-key-1"]
	if o == nil || o["kind"] != "Secret" || o["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/component"] != "ledger-key" {
		t.Fatalf("the Secret created: %v", o)
	}
	got, err := s.Get(ctx, 1)
	if err != nil || got.KeyID != m.ID || !bytes.Equal(got.Secret, m.Secret) {
		t.Fatalf("read back %v %v", got.KeyID, err)
	}
	// Negative: create-only. A second create of the generation is refused and the Secret is the first one.
	other, _ := ledger.NewKey("test-log")
	if err := s.Create(ctx, 1, ledger.StoredKey{KeyID: other.ID, Secret: other.Secret}); !errors.Is(err, ledger.ErrKeyStoreExists) {
		t.Fatalf("overwrote a key: %v", err)
	}
	if again, _ := s.Get(ctx, 1); again.KeyID != m.ID {
		t.Fatal("the stored key changed")
	}
	for _, a := range fk.auth {
		if a != "Bearer sa-token" {
			t.Fatalf("the call carried %q, not the pod's own token", a)
		}
	}
	// Negative: an API error names the Secret and never the key.
	fk.failGet = http.StatusForbidden
	_, err = s.Get(ctx, 1)
	if err == nil || strings.Contains(err.Error(), "PRIVATE") || !strings.Contains(err.Error(), "rel-ledger-key-1") {
		t.Fatalf("error %v", err)
	}
	// Negative: names are validated.
	if _, err := ledger.NewSecretStoreIn("Bad Ns", "p"); err == nil {
		t.Fatal("a bad namespace was accepted")
	}
	if _, err := ledger.NewSecretStoreIn("ns", "Bad_Prefix"); err == nil {
		t.Fatal("a bad prefix was accepted")
	}
}

// The whole path with the secret store: mint through the fake API server, restart against it.
func TestMintThroughTheSecretStoreAndRestart(t *testing.T) {
	ctx := context.Background()
	s, fk := secretRig(t)
	st := memory.New()
	cfg := ledger.MintConfig{Origin: "test-log", Keys: s, Store: st, Clock: func() time.Time { return t0 }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	first, err := ledger.EnsureKey(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ledger.EnsureKey(ctx, cfg)
	if err != nil || first.Signer.KeyHash() != second.Signer.KeyHash() || len(fk.secrets) != 1 {
		t.Fatalf("restart: %v, %d Secrets", err, len(fk.secrets))
	}
}

// ---- the published answer ----

func TestPublishAndWriteKeys(t *testing.T) {
	end := t0.Add(time.Hour)
	rows := []store.LedgerKey{
		{KeyID: "k1", Origin: "log", PublicKey: bytes.Repeat([]byte{1}, 32), NotBefore: t0, NotAfter: &end},
		{KeyID: "k2", Origin: "log", PublicKey: bytes.Repeat([]byte{2}, 32), NotBefore: end},
	}
	rec := httptest.NewRecorder()
	ledger.WriteKeys(rec, httptest.NewRequest("GET", "/v1/ledger/keys", nil), rows, false)
	want := `{"keys":[{"key_id":"k1","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","not_before":"2026-11-28T10:00:00Z","not_after":"2026-11-28T11:00:00Z"},` +
		`{"key_id":"k2","public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","not_before":"2026-11-28T11:00:00Z","not_after":null}]}` + "\n"
	if rec.Code != 200 || rec.Body.String() != want || rec.Header().Get("Cache-Control") != "no-cache" || rec.Header().Get("ETag") == "" {
		t.Fatalf("%d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// If-None-Match is honoured.
	req := httptest.NewRequest("GET", "/v1/ledger/keys", nil)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	rec2 := httptest.NewRecorder()
	ledger.WriteKeys(rec2, req, rows, false)
	if rec2.Code != 304 || rec2.Body.Len() != 0 {
		t.Fatalf("conditional read: %d", rec2.Code)
	}
	// vkeys: one per line, oldest first.
	rec3 := httptest.NewRecorder()
	ledger.WriteKeys(rec3, httptest.NewRequest("GET", "/v1/ledger/vkeys", nil), rows, true)
	lines := strings.Split(strings.TrimSpace(rec3.Body.String()), "\n")
	if rec3.Code != 200 || len(lines) != 2 || !strings.HasPrefix(lines[0], "log+") || !strings.HasPrefix(rec3.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("vkeys %d %q", rec3.Code, rec3.Body.String())
	}
	// Negative: no key yet is a 503 with the named error, never an empty list.
	rec4 := httptest.NewRecorder()
	ledger.WriteKeys(rec4, httptest.NewRequest("GET", "/v1/ledger/keys", nil), nil, false)
	if rec4.Code != 503 || strings.TrimSpace(rec4.Body.String()) != `{"error":"ledger key not minted"}` {
		t.Fatalf("before the mint: %d %q", rec4.Code, rec4.Body.String())
	}
}

// An origin the signed-note format refuses fails before anything is stored: no Secret, no row, so a corrected origin mints.
func TestARefusedOriginStoresNothing(t *testing.T) {
	r := newRig()
	c := r.cfg()
	c.Origin = "bad\u00a0name"
	if _, err := ledger.EnsureKey(context.Background(), c); err == nil {
		t.Fatal("a key was minted for an origin the signed-note format refuses")
	}
	if r.ks.Held() != 0 || len(r.keys(t)) != 0 {
		t.Fatalf("a refused origin left %d stored keys and %d rows", r.ks.Held(), len(r.keys(t)))
	}
	if _, err := ledger.EnsureKey(context.Background(), r.cfg()); err != nil {
		t.Fatalf("the corrected origin does not mint: %v", err)
	}
}

// A Secret under a generation's name that is not Opaque was not made by the core: Get refuses it, so it is never adopted.
func TestTheSecretStoreRefusesASecretThatIsNotOpaque(t *testing.T) {
	ctx := context.Background()
	s, fk := secretRig(t)
	m, _ := ledger.NewKey("test-log")
	if err := s.Create(ctx, 1, ledger.StoredKey{KeyID: m.ID, Secret: m.Secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, 1); err != nil {
		t.Fatalf("the core's own Opaque Secret: %v", err)
	}
	fk.secrets["rel-ledger-key-1"]["type"] = "kubernetes.io/service-account-token"
	_, err := s.Get(ctx, 1)
	if err == nil || !strings.Contains(err.Error(), "not Opaque") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("a service-account-token Secret was adopted: %v", err)
	}
	// And through the mint: the foreign Secret in the first generation's slot stops the start and records nothing.
	st := memory.New()
	cfg := ledger.MintConfig{Origin: "test-log", Keys: s, Store: st, Clock: func() time.Time { return t0 }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := ledger.EnsureKey(ctx, cfg); err == nil {
		t.Fatal("started with a foreign Secret in the key's slot")
	}
	if ks, _ := st.LedgerKeys(ctx); len(ks) != 0 {
		t.Fatal("a row was recorded for a foreign Secret")
	}
}

// A stored key named for another log than the configured origin is refused before a row is written; one whose name matches is adopted.
func TestAStoredKeyOfAnotherOriginIsNotRecorded(t *testing.T) {
	ctx := context.Background()
	other, _ := ledger.NewKey("another-log")
	r := newRig()
	_ = r.ks.Create(ctx, 1, ledger.StoredKey{KeyID: other.ID, Secret: other.Secret})
	if _, err := ledger.EnsureKey(ctx, r.cfg()); err == nil || !strings.Contains(err.Error(), "another log") {
		t.Fatalf("a key of another origin was adopted: %v", err)
	}
	if len(r.keys(t)) != 0 || len(r.mintRecords(t)) != 0 {
		t.Fatal("a row or a record was written for a key of another origin")
	}
	// Positive: a stored key whose origin matches is adopted.
	r2 := newRig()
	mine, _ := ledger.NewKey("test-log")
	_ = r2.ks.Create(ctx, 1, ledger.StoredKey{KeyID: mine.ID, Secret: mine.Secret})
	if _, err := ledger.EnsureKey(ctx, r2.cfg()); err != nil || len(r2.keys(t)) != 1 || r2.keys(t)[0].KeyID != mine.ID {
		t.Fatalf("a matching stored key was not adopted: %v", err)
	}
}

// The private half is found by the generation the row records, not by the row's place in the ordering: after the origin
// changes (a new key, with an earlier clock, so it sorts first) and changes back (a rollback), each start gets its own key.
func TestTheGenerationIsStoredNotDerivedFromOrder(t *testing.T) {
	ctx := context.Background()
	r := newRig()
	cfgAt := func(origin string, at time.Time) ledger.MintConfig {
		c := r.cfg()
		c.Origin, c.Clock = origin, func() time.Time { return at }
		return c
	}
	a1, err := ledger.EnsureKey(ctx, cfgAt("log-a", t0))
	if err != nil {
		t.Fatal(err)
	}
	b1, err := ledger.EnsureKey(ctx, cfgAt("log-b", t0.Add(-time.Hour))) // an origin change, on a clock that runs earlier
	if err != nil {
		t.Fatal(err)
	}
	rows := r.keys(t)
	if len(rows) != 2 || rows[0].Origin != "log-b" || rows[0].Generation != 2 || rows[1].Origin != "log-a" || rows[1].Generation != 1 {
		t.Fatalf("the new key sorts first and keeps its own generation: %+v", rows)
	}
	if a1.Signer.KeyHash() == b1.Signer.KeyHash() {
		t.Fatal("the origins share a key")
	}
	// The rollback: the first origin again must load generation 1's key, which is second in the ordering.
	a2, err := ledger.EnsureKey(ctx, cfgAt("log-a", t0.Add(time.Hour)))
	if err != nil || a2.Signer.KeyHash() != a1.Signer.KeyHash() {
		t.Fatalf("the rollback loaded another log's key: %v", err)
	}
	b2, err := ledger.EnsureKey(ctx, cfgAt("log-b", t0.Add(2*time.Hour)))
	if err != nil || b2.Signer.KeyHash() != b1.Signer.KeyHash() || r.ks.Held() != 2 || len(r.keys(t)) != 2 {
		t.Fatalf("log-b again: %v, %d held", err, r.ks.Held())
	}
}

// testClock is an injected clock: tests move it, nothing sleeps.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *testClock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
