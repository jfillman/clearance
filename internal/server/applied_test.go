package server_test

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
)

// GET /v1/clearances?target=&applied=true&since=&until= (SDK-11, D-12): a target's applied changes in a window, in
// outcome order, for a registered provider whose protection entries name the caller for the scope; a failed or unapplied change is not listed.
func TestTheAppliedChangesReadListsATargetsAppliedChangesInOutcomeOrder(t *testing.T) {
	cfg := config(t, "")
	ps, err := server.ParseProviders(`[{"name": "db-gate", "version": "1", "principals": ["ci/db-*"], "kinds": ["deploy.outcome", "deploy.exception"],
  "protection": ["ci/db-main-job=db-main"]},
 {"name": "other-gate", "version": "1", "principals": ["ci/other-*"], "kinds": [], "protection": ["ci/other-job=db-other"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Providers = ps
	f := newFixture(t, cfg)
	const gateJob, otherJob = "ci/db-main-job", "ci/other-job"
	put := func(id, cluster, env string, oc *gate.Outcome, kind ...string) {
		c := gate.Change{ID: id, App: "billing", Env: env, Cluster: cluster, Repo: "example/app", Head: headSHA, State: gate.StateCleared,
			Outcome: oc}
		if len(kind) > 0 {
			c.Kind = &kinds.Ref{Name: kind[0]}
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.core.Store.Atomic(context.Background(), func(tx store.Tx) error {
			return tx.PutChange(context.Background(), store.Change{ID: id, App: c.App, Env: env, State: c.State, Repo: c.Repo,
				Head: c.Head, ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Record: raw})
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("ch-000000000000000a", "db-main", "prod", &gate.Outcome{Seq: 20, Applied: true, At: "2026-02-01T10:20:00Z"}, "com.example.flyway-migration")
	put("ch-000000000000000b", "db-main", "prod", &gate.Outcome{Seq: 10, Applied: true, At: "2026-02-01T10:10:00Z"}, "com.example.flyway-migration")
	put("ch-000000000000000f", "db-main", "prod", &gate.Outcome{Seq: 12, Applied: true, At: "2026-02-01T10:12:00Z"}, "com.example.other")
	put("ch-000000000000000c", "db-main", "prod", &gate.Outcome{Seq: 15, Applied: false, At: "2026-02-01T10:15:00Z"})
	put("ch-000000000000000d", "db-main", "prod", nil)
	put("ch-000000000000000e", "db-other", "prod", &gate.Outcome{Seq: 16, Applied: true, At: "2026-02-01T10:16:00Z"})

	path := func(target, applied, since, until string) string {
		q := url.Values{}
		for k, v := range map[string]string{"target": target, "applied": applied, "since": since, "until": until} {
			if v != "" {
				q.Set(k, v)
			}
		}
		return "/v1/clearances?" + q.Encode()
	}
	const since, until = "2026-02-01T10:00:00Z", "2026-02-01T11:00:00Z"
	idsOf := func(a answer) []string {
		var ids []string
		for _, it := range a.body["items"].([]any) {
			ids = append(ids, it.(map[string]any)["id"].(string))
		}
		return ids
	}
	a := f.do("GET", path("db-main/prod", "true", since, until), gateJob, nil).want(t, 200, "")
	if ids := idsOf(a); len(ids) != 3 || ids[0] != "ch-000000000000000b" || ids[1] != "ch-000000000000000f" || ids[2] != "ch-000000000000000a" ||
		a.body["complete"] != true {
		t.Fatalf("got %v complete %v", ids, a.body["complete"])
	}
	a = f.do("GET", path("db-main/prod", "true", since, until)+"&kind=com.example.flyway-migration", gateJob, nil).want(t, 200, "")
	if ids := idsOf(a); len(ids) != 2 || ids[0] != "ch-000000000000000b" || ids[1] != "ch-000000000000000a" {
		t.Fatalf("kind: got %v", ids)
	}
	// Negative: another provider's target is refused, as is a scope the caller's own entries do not name.
	f.do("GET", path("db-main/prod", "true", since, until), otherJob, nil).want(t, 403, "may not read the applied changes")
	f.do("GET", path("db-other/prod", "true", since, until), gateJob, nil).want(t, 403, "may not read the applied changes")
	f.do("GET", path("db-main/prod", "true", since, until), "ci/db-other-job", nil).want(t, 403, "may not read the applied changes")
	f.do("GET", path("db-other/prod", "true", since, until), otherJob, nil).want(t, 200, "")
	// Negative: a person, a verifier and an unknown caller are not registered providers.
	f.do("GET", path("db-main/prod", "true", since, until), "user:erin", nil).want(t, 403, "")
	f.do("GET", path("db-main/prod", "true", since, until), argo, nil).want(t, 403, "")
	f.do("GET", path("db-main/prod", "true", since, until), "", nil).want(t, 401, "")
	// Negative: the parameters are checked.
	f.do("GET", path("db-main/prod", "", since, until), gateJob, nil).want(t, 400, "applied=true")
	f.do("GET", path("db-main", "true", since, until), gateJob, nil).want(t, 400, "<scope>/<environment>")
	f.do("GET", path("db-main/prod", "true", "yesterday", until), gateJob, nil).want(t, 400, "since")
	f.do("GET", path("db-main/prod", "true", until, since), gateJob, nil).want(t, 400, "since is before until")
	f.do("GET", path("db-main/prod", "true", since, until)+"&color=x", gateJob, nil).want(t, 400, "unknown query parameter")
}
