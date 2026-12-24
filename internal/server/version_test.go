package server_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/store/pg"
)

func versioned(t *testing.T, dsn string) *fixture {
	t.Helper()
	cfg := config(t, dsn)
	cfg.Version = "v0.58.0"
	return newFixture(t, cfg)
}

func TestVersionAnswersTheCompatTable(t *testing.T) {
	f := versioned(t, "")
	f.do("GET", "/v1/version", "", nil).want(t, 401, "")
	a := f.do("GET", "/v1/version", "anyone", nil).want(t, 200, "")
	if a.body["core"] != "v0.58.0" {
		t.Fatalf("core: %v", a.body["core"])
	}
	if _, ok := a.body["schema"]; ok {
		t.Fatalf("the in-memory store has no schema: %v", a.body["schema"])
	}
	c := a.body["compat"].(map[string]any)
	rows := c["releases"].([]any)
	var last map[string]any // the row of the release the core says it is: the table also lists later releases
	for _, r := range rows {
		if r.(map[string]any)["core"] == "0.58.0" {
			last = r.(map[string]any)
		}
	}
	if last == nil || last["providers"].(map[string]any)["argocd-agent"] == nil {
		t.Fatalf("the table: %v", last)
	}
}

func TestVersionAnswersThePostgresSchema(t *testing.T) {
	f := versioned(t, pgDSN(t))
	a := f.do("GET", "/v1/version", "anyone", nil).want(t, 200, "")
	s := a.body["schema"].(map[string]any)
	if s["version"] != float64(9) || s["min_core"] != "0.0.0" || s["no_rollback"] != false {
		t.Fatalf("schema: %v", s)
	}
	if ms := s["migrations"].([]any); len(ms) != 9 || ms[0].(map[string]any)["name"] != "baseline" || ms[1].(map[string]any)["name"] != "ledger-keys" || ms[2].(map[string]any)["name"] != "sync-streams" || ms[3].(map[string]any)["name"] != "outcome-lookups" || ms[4].(map[string]any)["name"] != "verified-checkpoints" || ms[5].(map[string]any)["name"] != "chain-suspect" || ms[6].(map[string]any)["name"] != "sync-stream-readers" || ms[7].(map[string]any)["name"] != "change-ever-cleared" || ms[8].(map[string]any)["name"] != "sync-index" {
		t.Fatalf("migrations: %v", ms)
	}
}

func TestAProviderOutsideTheRangeIsRefusedWithTheCode(t *testing.T) {
	f := versioned(t, "")
	get := func(header string) answer {
		req, _ := http.NewRequest("GET", f.srv.URL+"/v1/version", nil)
		req.Header.Set("Authorization", "Bearer anyone")
		if header != "" {
			req.Header.Set("Clearance-Provider", header)
		}
		return f.send(req)
	}
	// Negative: older than the table's minimum for argocd-agent.
	a := get("argocd-agent/0.50.0").want(t, http.StatusPreconditionFailed, "argocd-agent 0.50.0 is older than 0.57.0")
	if a.body["code"] != "provider_version_unsupported" {
		t.Fatalf("code: %v", a.body)
	}
	// Positive: in range, with a v prefix, a later patch, and an unlisted program.
	for _, h := range []string{"argocd-agent/0.57.0", "observe-k8s/v0.58.1", "observe-aws/0.58.0", "someone-else/0.0.1", "argocd-agent/dev", ""} {
		get(h).want(t, 200, "")
	}
	// A refusal is before the route: the evaluate route refuses it too.
	req, _ := http.NewRequest("POST", f.srv.URL+"/v1/records", nil)
	req.Header.Set("Authorization", "Bearer anyone")
	req.Header.Set("Clearance-Provider", "observe-k8s/0.1.0")
	f.send(req).want(t, http.StatusPreconditionFailed, "")
}

// A core one version older than the schema's min_core refuses to start, with the named code, through the whole core's
// build (core.Build on Postgres); a core that meets it starts.
func TestACoreOlderThanTheSchemaRefusesToBuild(t *testing.T) {
	dsn := pgDSN(t)
	first := versioned(t, dsn) // 0.58.0 creates the schema
	first.core.Close()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	// What a later release's contract migration leaves behind: the version after the last one this core carries.
	if _, err := conn.Exec(context.Background(), `INSERT INTO clearance_schema (version, name, kind, release, min_core, checksum, core)
VALUES ($1, 'drop-x', 'contract', '0.61.0', '0.61.0', 'x', '0.61.0')`, len(pg.Migrations())+1); err != nil {
		t.Fatal(err)
	}
	cfg := config(t, dsn)
	cfg.Version = "0.58.0"
	_, err = core.Build(context.Background(), cfg, nil, quiet)
	if !errors.Is(err, pg.ErrCoreTooOld) || !strings.Contains(err.Error(), "schema_requires_newer_core:") {
		t.Fatalf("a 0.58.0 core on a schema that needs 0.61.0: %v", err)
	}
	cfg.Version = "0.61.0"
	c, err := core.Build(context.Background(), cfg, nil, quiet)
	if err != nil {
		t.Fatalf("a 0.61.0 core: %v", err)
	}
	c.Close()
}
