package gate

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/jfillman/clearance/internal/store"
)

// A store in chain-suspect (FS-5) is the core refusing everything, so the gate answers 503, never a 4xx or a bare 500.
func TestChainSuspectIs503(t *testing.T) {
	w := httptest.NewRecorder()
	(&Handler{}).fail(w, fmt.Errorf("gate: %w", fmt.Errorf("pg: %w (record 4: x)", store.ErrChainSuspect)))
	if w.Code != 503 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
