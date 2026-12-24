package server_test

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
)

// GET /v1/clearances?target=&applied=true&since=&until= (SDK-11, D-12): a target's applied changes in a window, in
// outcome order, for a registered provider only; a failed or unapplied change is not listed.
func TestTheAppliedChangesReadListsATargetsAppliedChangesInOutcomeOrder(t *testing.T) {
	f := newFixture(t, config(t, ""))
	put := func(id, cluster, env string, oc *gate.Outcome) {
		c := gate.Change{ID: id, App: "billing", Env: env, Cluster: cluster, Repo: "example/app", Head: headSHA, State: gate.StateCleared,
			Outcome: oc}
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
	put("ch-000000000000000a", "db-main", "prod", &gate.Outcome{Seq: 20, Applied: true, At: "2026-02-01T10:20:00Z"})
	put("ch-000000000000000b", "db-main", "prod", &gate.Outcome{Seq: 10, Applied: true, At: "2026-02-01T10:10:00Z"})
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
	a := f.do("GET", path("db-main/prod", "true", since, until), argo, nil).want(t, 200, "")
	items, _ := a.body["items"].([]any)
	var ids []string
	for _, it := range items {
		ids = append(ids, it.(map[string]any)["id"].(string))
	}
	if len(ids) != 2 || ids[0] != "ch-000000000000000b" || ids[1] != "ch-000000000000000a" || a.body["complete"] != true {
		t.Fatalf("got %v complete %v", ids, a.body["complete"])
	}
	// Negative: a person, a verifier and an unknown caller are not registered providers.
	f.do("GET", path("db-main/prod", "true", since, until), "user:erin", nil).want(t, 403, "")
	f.do("GET", path("db-main/prod", "true", since, until), "", nil).want(t, 401, "")
	// Negative: the parameters are checked.
	f.do("GET", path("db-main/prod", "", since, until), argo, nil).want(t, 400, "applied=true")
	f.do("GET", path("db-main", "true", since, until), argo, nil).want(t, 400, "<scope>/<environment>")
	f.do("GET", path("db-main/prod", "true", "yesterday", until), argo, nil).want(t, 400, "since")
	f.do("GET", path("db-main/prod", "true", until, since), argo, nil).want(t, 400, "since is before until")
	f.do("GET", path("db-main/prod", "true", since, until)+"&kind=x", argo, nil).want(t, 400, "unknown query parameter")
}
