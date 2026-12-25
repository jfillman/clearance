package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// Every gate record of a change holds its result to the bound, whatever built the sentence.
func TestAGateRecordCutsItsResult(t *testing.T) {
	s := NewService(Config{}, memory.New(), time.Now)
	var rec store.Record
	err := s.op(context.Background(), func(_ store.Tx, w *writer) error {
		rec = w.record("policy", nil, "deploy.deny", &Change{ID: "ch-0000000000000000", App: "a", Env: "prod", Cluster: "c"},
			"deny", nil, strings.Repeat("x", 1<<20), map[string]any{})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if said, _ := rec["result"].(string); len(said) != evidence.MaxResult || !strings.HasSuffix(said, "8192 bytes]") {
		t.Errorf("a result of %d bytes", len(said))
	}
}
