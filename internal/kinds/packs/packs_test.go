package packs_test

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

	"github.com/jfillman/clearance/internal/bundles"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/kinds/packs"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func signers(t *testing.T, dir string, keys ...kindstest.Key) string {
	t.Helper()
	var out []map[string]string
	for i, k := range keys {
		out = append(out, map[string]string{"publicKeyFile": kindstest.Write(t, dir, "signer"+string(rune('a'+i))+".pem", k.PEM)})
	}
	raw, _ := json.Marshal(out)
	return string(raw)
}

func withName(t *testing.T, name string, version int) []byte {
	t.Helper()
	k := kindstest.Kind()
	k["name"], k["version"] = name, version
	raw, _ := json.Marshal(k)
	return raw
}

func load(t *testing.T, vars map[string]string) (*packs.Loader, error) {
	t.Helper()
	pol, err := bundles.FromEnv(env(vars))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := packs.FromEnv(env(vars), pol)
	if err != nil {
		return nil, err
	}
	return packs.Load(context.Background(), cfg, quiet())
}

func TestFromEnvRefusesPacksWithoutSignersAndUnknownSources(t *testing.T) {
	for name, vars := range map[string]map[string]string{
		"packs, no signers":  {"CLEARANCE_KIND_PACKS": "/p.json"},
		"an unknown source":  {"CLEARANCE_KIND_PACKS": "source:nope", "CLEARANCE_KIND_SIGNERS": `[{"publicKeyFile":"/k"}]`},
		"a pack twice":       {"CLEARANCE_KIND_PACKS": "/p.json,/p.json", "CLEARANCE_KIND_SIGNERS": `[{"publicKeyFile":"/k"}]`},
		"a malformed signer": {"CLEARANCE_KIND_PACKS": "/p.json", "CLEARANCE_KIND_SIGNERS": `[{"identity":"x"}]`},
	} {
		pol, _ := bundles.FromEnv(env(vars))
		if _, err := packs.FromEnv(env(vars), pol); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Nothing set: no packs, and nothing in force.
	l, err := load(t, map[string]string{})
	if err != nil || len(l.Set().Names()) != 0 {
		t.Fatalf("%v %v", err, l.Set().Names())
	}
}

// SDK-2 Done when 2 at the start: each refusal fails the whole load.
func TestTheStartFailsOnAnyPackThatDoesNotVerifyOrFit(t *testing.T) {
	key, other := kindstest.NewKey(t), kindstest.NewKey(t)
	dir := t.TempDir()
	pack := kindstest.Pack(t)
	good := kindstest.WritePack(t, dir, "good.json", pack, key.Sign(t, pack))
	unsigned := kindstest.WritePack(t, dir, "unsigned.json", pack, nil)
	unlisted := kindstest.WritePack(t, dir, "unlisted.json", pack, other.Sign(t, pack))
	reserved := withName(t, "dev.clearancehq.db-migration", 1)
	res := kindstest.WritePack(t, dir, "reserved.json", reserved, key.Sign(t, reserved))
	dup := kindstest.WritePack(t, dir, "dup.json", pack, key.Sign(t, pack))
	sig := signers(t, dir, key)
	for name, tc := range map[string]struct {
		entries, want string
	}{
		"an unsigned pack":   {unsigned, "unsigned"},
		"an unlisted signer": {unlisted, "no listed signer"},
		"a reserved prefix":  {res, "reserved"},
		"a name collision":   {good + "," + dup, "also in"},
		"a missing pack":     {dir + "/nope.json", "no such file"},
	} {
		_, err := load(t, map[string]string{"CLEARANCE_KIND_PACKS": tc.entries, "CLEARANCE_KIND_SIGNERS": sig})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want a refusal naming %q, got %v", name, tc.want, err)
		}
	}
	l, err := load(t, map[string]string{"CLEARANCE_KIND_PACKS": good, "CLEARANCE_KIND_SIGNERS": sig})
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := l.Kind(kindstest.KindName); !ok || k.Pack.Source != good {
		t.Fatalf("%v %+v", ok, k)
	}
}

func TestASourcePackIsReadThroughTheBundleSources(t *testing.T) {
	key := kindstest.NewKey(t)
	dir := t.TempDir()
	pack := kindstest.Pack(t)
	p := kindstest.WritePack(t, dir, "kinds.json", pack, key.Sign(t, pack))
	l, err := load(t, map[string]string{"CLEARANCE_KIND_PACKS": "source:kinds", "CLEARANCE_KIND_SIGNERS": signers(t, dir, key),
		"CLEARANCE_BUNDLE_SOURCES": `{"kinds": {"file": "` + p + `"}}`})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Kind(kindstest.KindName); !ok {
		t.Fatal("the source's kind is not loaded")
	}
}

// served is a pack server whose answer a test changes.
type served struct {
	mu           sync.Mutex
	pack, bundle []byte
	down         bool
}

func (s *served) set(pack, bundle []byte, down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pack, s.bundle, s.down = pack, bundle, down
}

func (s *served) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if strings.HasSuffix(r.URL.Path, packs.BundleSuffix) {
		if s.bundle == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(s.bundle)
		return
	}
	_, _ = w.Write(s.pack)
}

// Reload follows the bundle Watch rule: a new good pack replaces the last; a source that stops answering, or answers
// with a pack that does not verify, leaves the last good one in force.
func TestRefreshKeepsTheLastGoodPack(t *testing.T) {
	key, other := kindstest.NewKey(t), kindstest.NewKey(t)
	dir := t.TempDir()
	v1 := kindstest.Pack(t)
	srv := &served{}
	srv.set(v1, key.Sign(t, v1), false)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	l, err := load(t, map[string]string{"CLEARANCE_KIND_PACKS": "source:kinds", "CLEARANCE_KIND_SIGNERS": signers(t, dir, key),
		"CLEARANCE_BUNDLE_SOURCES": `{"kinds": {"url": "` + ts.URL + `/kinds/pack.json"}}`, "CLEARANCE_BUNDLE_SOURCE_WAIT": "0s"})
	if err != nil {
		t.Fatal(err)
	}
	version := func() int {
		k, ok := l.Kind(kindstest.KindName)
		if !ok {
			return 0
		}
		return k.Version
	}
	if version() != 1 {
		t.Fatal("v1 is not in force")
	}
	ctx := context.Background()
	v2 := withName(t, kindstest.KindName, 2)
	v2b := append(append([]byte(nil), v2...), '\n')
	v3 := withName(t, kindstest.KindName, 3)
	for _, step := range []struct {
		name         string
		pack, bundle []byte
		down         bool
		changed      bool
		want         int
	}{
		{"the source is down", nil, nil, true, false, 1},
		{"an unsigned pack", v2, nil, false, false, 1},
		{"a pack by an unlisted signer", v2, other.Sign(t, v2), false, false, 1},
		{"a pack that does not parse", []byte("{"), key.Sign(t, []byte("{")), false, false, 1},
		{"a good new pack", v2, key.Sign(t, v2), false, true, 2},
		{"the same pack again", v2, key.Sign(t, v2), false, false, 2},
		{"down again", nil, nil, true, false, 2},
		// A validly signed older pack is a rollback: refused, v2 stays (review of SDK-2, fix 4).
		{"the older v1, signed", v1, key.Sign(t, v1), false, false, 2},
		{"v2 re-released under another digest", v2b, key.Sign(t, v2b), false, true, 2},
		{"v3", v3, key.Sign(t, v3), false, true, 3},
		{"back to v2", v2, key.Sign(t, v2), false, false, 3},
	} {
		srv.set(step.pack, step.bundle, step.down)
		if got := l.Refresh(ctx); got != step.changed || version() != step.want {
			t.Errorf("%s: changed %v (want %v), version %d (want %d)", step.name, got, step.changed, version(), step.want)
		}
	}
}

// A source that does not answer at the start is the bundle rule: the core starts without its kinds, and they load
// once it answers.
func TestASourceDownAtTheStartLoadsLater(t *testing.T) {
	key := kindstest.NewKey(t)
	dir := t.TempDir()
	srv := &served{down: true}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	l, err := load(t, map[string]string{"CLEARANCE_KIND_PACKS": "source:kinds", "CLEARANCE_KIND_SIGNERS": signers(t, dir, key),
		"CLEARANCE_BUNDLE_SOURCES": `{"kinds": {"url": "` + ts.URL + `/pack.json"}}`, "CLEARANCE_BUNDLE_SOURCE_WAIT": "0s"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Kind(kindstest.KindName); ok {
		t.Fatal("a kind is in force before its source answered")
	}
	pack := kindstest.Pack(t)
	srv.set(pack, key.Sign(t, pack), false)
	packs.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Watch(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := l.Kind(kindstest.KindName); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the kind never loaded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}
