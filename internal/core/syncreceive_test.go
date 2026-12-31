package core

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"clearancehq.dev/clearance/internal/gate"
	"clearancehq.dev/clearance/internal/server"
	"clearancehq.dev/clearance/internal/syncrecv"
)

// A receiver refuses to start when no one could use it (no appender and no admin), and with the dev authenticator; with an
// appender, or with an admin alone, it starts.
func TestSyncReceiveNeedsAWayIn(t *testing.T) {
	appender := server.Provider{Name: "sender", Version: "1", Principals: []string{"site-1/event-sender"}, Kinds: []string{"audit.event"},
		Routes: []string{server.RouteSyncEntries}}
	gateway := server.Provider{Name: "gateway", Version: "1", Principals: []string{"site-1/gateway"}}
	build := func(c Config) error {
		c.Memory, c.Version, c.Auth = true, "test", DevAuthenticator()
		core, err := Build(context.Background(), c, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err == nil {
			core.Close()
		}
		return err
	}
	on := &syncrecv.Config{}
	for name, c := range map[string]struct {
		cfg  Config
		want string
	}{
		"nothing configured":             {Config{SyncReceive: on}, "no one could use"},
		"a provider that is no appender": {Config{SyncReceive: on, Providers: []server.Provider{gateway}}, "no one could use"},
		"the dev authenticator":          {Config{SyncReceive: on, Providers: []server.Provider{appender}, DevRecords: true}, "insecure-dev-auth"},
	} {
		if err := build(c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if err := build(Config{SyncReceive: on, Providers: []server.Provider{appender}}); err != nil {
		t.Errorf("an appender: %v", err)
	}
	if err := build(Config{SyncReceive: on, Gate: gate.Config{Admins: []string{"user:admin"}}}); err != nil {
		t.Errorf("an admin alone bootstraps a receiver: %v", err)
	}
	if err := build(Config{SyncReceive: &syncrecv.Config{Registrars: []string{"ops/provisioner"}}}); err != nil {
		t.Errorf("a registrar alone bootstraps a receiver: %v", err)
	}
	if err := build(Config{}); err != nil {
		t.Errorf("off: %v", err)
	}
}

// FromEnv reads the receiver, and the same refusal applies to what it read.
func TestSyncReceiveFromEnv(t *testing.T) {
	env := map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_MAX_ENTRIES": "50", "CLEARANCE_AUDIENCE": "receiver.example.test"}
	get := func(k string) string { return env[k] }
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "no one could use") {
		t.Fatalf("no way in: %v", err)
	}
	env["CLEARANCE_ADMINS"] = "user:admin"
	cfg, err := FromEnv(get)
	if err != nil || cfg.SyncReceive == nil || cfg.SyncReceive.MaxEntries != 50 {
		t.Fatalf("%+v %v", cfg.SyncReceive, err)
	}
	env["CLEARANCE_SYNC_RECEIVE"] = "false"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "CLEARANCE_SYNC_MAX_ENTRIES") {
		t.Fatalf("a setting with the receiver off: %v", err)
	}
}
