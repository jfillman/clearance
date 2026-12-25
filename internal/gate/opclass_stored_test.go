package gate

import (
	"slices"
	"testing"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

// A change under a kind pack stored as none before #549 keeps the class it was given: a later record of it copies what
// the change stores and computes nothing again.
func TestALaterRecordKeepsTheStoredClass(t *testing.T) {
	c := &Change{Kind: &kinds.Ref{Name: "com.example.db", PackVersion: "1", PackDigest: "sha256:00"},
		Description:        &describe.Description{Items: []describe.Item{{Type: "table", ID: "t", Op: "update"}}},
		OperationalClasses: []string{OpClassNone}, ClassMapping: OperationalClassMapping()}
	if now := OperationalClasses(c, Policy{}); !slices.Equal(now, []string{ClassAvailability}) {
		t.Fatalf("a new change like it is %v", now)
	}
	ev := map[string]any{}
	stampClass(ev, c, Policy{})
	if got, _ := ev["operational_class"].([]string); !slices.Equal(got, []string{OpClassNone}) {
		t.Fatalf("the record says %v, the change stores none", ev["operational_class"])
	}
}
