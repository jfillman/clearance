package memory

import (
	"context"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// CF-45: a stored change that is cleared counts as ever cleared even when its flag was never set (on Postgres, a change
// cleared by a core that does not know the column), and moving it on sets the flag.
func TestAStoredClearedChangeCountsWithoutTheFlag(t *testing.T) {
	bg := context.Background()
	s := New()
	defer s.Close()
	put := func(state string) {
		t.Helper()
		if err := s.Atomic(bg, func(tx store.Tx) error {
			return tx.PutChange(bg, store.Change{ID: "v3", App: "a", Env: "prod", State: state, Repo: "org/repo", Head: "v3",
				ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Record: []byte(`{}`)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		_, err := tx.Append(bg, store.Event{"tool": "deploy.request", "target": "org/repo@v3",
			"change":         map[string]any{"id": "v3", "app": "a", "env": "prod", "cluster": "c1", "state": "holding"},
			"serving_models": []any{map[string]any{"apiVersion": "serving.kserve.io/v1beta1", "kind": "InferenceService", "namespace": "ns", "name": "llm"}}}, storetest.Writer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	llm := store.ServingObject{Group: "serving.kserve.io", Kind: "InferenceService", Namespace: "ns", Name: "llm"}
	put(store.StateCleared)
	delete(s.cleared, "v3")
	if _, err := s.LatestModel(bg, "a", "prod", "c1", llm, ""); err != nil {
		t.Fatalf("cleared, flag unset: %v", err)
	}
	put("superseded")
	if _, err := s.LatestModel(bg, "a", "prod", "c1", llm, ""); err != nil {
		t.Fatalf("then superseded: %v", err)
	}
}
