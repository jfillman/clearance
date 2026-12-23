package receiver

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
)

// SEP-18: observe-k8s's own annotations follow its step: the receiver marks a cut body under the legacy key at step 1
// (and with no migration), under both at step 2 and under the domain's alone at step 3; the collector reads the mark
// under either at every step, counting a legacy mark at step 3 as deprecated.
func TestOwnAnnotationsFollowTheStep(t *testing.T) {
	defer SetDomain(product.Migration{})
	const old, nu = "observe-k8s.clearance.hangar.io/", "observe-k8s.clearance.example/"
	for step, want := range map[string][]string{"": {old}, "1": {old}, "2": {nu, old}, "3": {nu}} {
		d := "clearance.example"
		if step == "" {
			d = ""
		}
		m, err := product.NewMigration(d, step)
		if err != nil {
			t.Fatal(err)
		}
		SetDomain(m)
		ev := `{"auditID":"a","level":"RequestResponse","objectRef":{"resource":"secrets","name":"s"},"requestObject":{"kind":"Secret"}}`
		items, stripped, err := SanitizeItems([]json.RawMessage{json.RawMessage(ev)})
		if err != nil || stripped != 1 {
			t.Fatal(err, stripped)
		}
		var got struct {
			Annotations map[string]string `json:"annotations"`
		}
		_ = json.Unmarshal(items[0], &got)
		var keys []string
		for k := range got.Annotations {
			keys = append(keys, k)
		}
		var wantKeys []string
		for _, p := range want {
			wantKeys = append(wantKeys, p+NameStripped)
		}
		sort.Strings(keys)
		sort.Strings(wantKeys)
		if !reflect.DeepEqual(keys, wantKeys) {
			t.Errorf("step %q: marks %v, want %v", step, keys, wantKeys)
		}
		beat := WriteKeys(NameBeat)
		if len(beat) != len(want) || beat[0] != want[0]+NameBeat {
			t.Errorf("step %q: heartbeat keys %v", step, beat)
		}
		for _, p := range []string{old, nu} {
			if step == "" && p == nu {
				continue
			}
			before := deprecation.Default.Count(deprecation.LegacyGateKeys)
			if !Marked(map[string]string{p + NameStripped: "true"}, NameStripped) {
				t.Errorf("step %q: a mark under %s is not read", step, p)
			}
			if dep := deprecation.Default.Count(deprecation.LegacyGateKeys) > before; dep != (step == "3" && p == old) {
				t.Errorf("step %q, %s: deprecated %v", step, p, dep)
			}
		}
	}
}
