package core

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const dirDoc = `apiVersion: clearance.directory/v1
groups:
  team-web:
    members: [user:alice]
  team-other:
    members: [user:bob]
apps:
  web:
    owner: team-web
`

func writeDir(t *testing.T, path, doc string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The core refuses to start with both directories set, and with an invalid file; each error is named.
func TestDirectoryFileConfigRefusals(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yaml"), filepath.Join(dir, "bad.yaml")
	writeDir(t, good, dirDoc)
	writeDir(t, bad, "apiVersion: clearance.directory/v1\napps:\n  web:\n    owner: ghost\n")
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"both set":     {map[string]string{"CLEARANCE_DIRECTORY_FILE": good, "BACKSTAGE_URL": "http://backstage.example"}, "both set"},
		"invalid file": {map[string]string{"CLEARANCE_DIRECTORY_FILE": bad}, `group "ghost", which is not defined`},
		"missing file": {map[string]string{"CLEARANCE_DIRECTORY_FILE": filepath.Join(dir, "none.yaml")}, "CLEARANCE_DIRECTORY_FILE"},
		"bad poll":     {map[string]string{"CLEARANCE_DIRECTORY_FILE": good, "CLEARANCE_DIRECTORY_POLL_SECONDS": "0"}, "CLEARANCE_DIRECTORY_POLL_SECONDS"},
	} {
		_, err := FromEnv(env(c.env))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_DIRECTORY_FILE": good})); err != nil {
		t.Fatalf("a valid file: %v", err)
	}
}

func newFileDirFixture(t *testing.T, path string) (*gateFixture, *Core) {
	t.Helper()
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DIRECTORY_FILE": path, "CLEARANCE_VERIFIERS": "glidepath-system/verifier"}))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth = true, DevAuthenticator()
	g := &gateFixture{t: t, now: time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)}
	c, err := Build(context.Background(), cfg, g.clock, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	g.core = httptest.NewServer(c.Server.Handler())
	t.Cleanup(g.core.Close)
	return g, c
}

func directoryRecords(t *testing.T, c *Core) []string {
	t.Helper()
	recs, err := c.Store.Records(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		if r["tool"] == "directory.load" {
			out = append(out, r["args_sha256"].(string))
		}
	}
	return out
}

// The gate's approver rules with the file directory in place of the Backstage fake: a member of the owner group
// named in the file clears a tier-2 change, a person in no group and a member of another group are refused.
func TestGateClearsByFileDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.yaml")
	writeDir(t, path, dirDoc)
	g, _ := newFileDirFixture(t, path)
	id := g.register(1)
	for _, who := range []string{"user:bob", "user:nobody"} {
		if status, out := g.post(who, "/v1/clearances/"+id+"/clear", map[string]any{}); status != 403 || out["rule"] != "DG-FORBIDDEN" {
			t.Fatalf("%s: %d %v", who, status, out)
		}
	}
	status, out := g.post("user:alice", "/v1/clearances/"+id+"/clear", map[string]any{})
	if status != 200 || out["state"] != "cleared" || out["owner"] != "group:default/team-web" {
		t.Fatalf("alice: %d %v", status, out)
	}
}

// A changed file is picked up without a restart and writes one config record with the new hash; an invalid change
// keeps the last good file and writes no record.
func TestDirectoryFileReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.yaml")
	writeDir(t, path, dirDoc)
	g, c := newFileDirFixture(t, path)
	ctx := context.Background()
	if r := directoryRecords(t, c); len(r) != 1 {
		t.Fatalf("records at start: %v", r)
	}
	first := c.Directory.Dir.Snapshot().Hash

	writeDir(t, path, strings.Replace(dirDoc, "[user:alice]", "[user:alice, user:carol]", 1))
	c.Directory.Poll(ctx)
	recs := directoryRecords(t, c)
	if len(recs) != 2 || recs[0] != first || recs[1] == first || recs[1] != c.Directory.Dir.Snapshot().Hash {
		t.Fatalf("records after a valid change: %v", recs)
	}
	c.Directory.Poll(ctx) // unchanged: no record
	if len(directoryRecords(t, c)) != 2 {
		t.Fatal("an unchanged file wrote a record")
	}

	writeDir(t, path, "apiVersion: clearance.directory/v1\ngroups:\n  a:\n    members: [carol]\n")
	c.Directory.Poll(ctx)
	if len(directoryRecords(t, c)) != 2 || c.Directory.Dir.Snapshot().Hash != recs[1] {
		t.Fatal("an invalid file took effect or wrote a record")
	}
	st := c.Directory.Status()
	if st.Error == "" || st.Hash != recs[1] {
		t.Fatalf("readiness: %+v", st)
	}
	// The change from before is in force: carol, added by the valid change, clears.
	id := g.register(2)
	if status, out := g.post("user:carol", "/v1/clearances/"+id+"/clear", map[string]any{}); status != 200 {
		t.Fatalf("carol: %d %v", status, out)
	}
}
