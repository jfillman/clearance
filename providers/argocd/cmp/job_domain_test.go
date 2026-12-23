package main

import (
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/product"
)

// SEP-18: the wait Job's injected label (on the Job and its pod) and its own annotations follow the step: the legacy
// keys at step 1 and with no migration, both at step 2, the domain's alone at step 3.
func TestTheWaitJobKeysFollowTheStep(t *testing.T) {
	const old, nu = "clearance.hangar.io/", "clearance.example/"
	for step, prefixes := range map[string][]string{"": {old}, "1": {old}, "2": {nu, old}, "3": {nu}} {
		d := "clearance.example"
		if step == "" {
			d = ""
		}
		m, err := product.NewMigration(d, step)
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{WaitImage: "registry.test/wait@sha256:abc", CoreURL: "https://core.test:8443", Destination: "prod", WaitTimeout: time.Hour, Product: m}
		job, err := WaitJob(cfg, "ch-1")
		if err != nil {
			t.Fatal(err)
		}
		md := job["metadata"].(map[string]any)
		pod := job["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)
		for where, labels := range map[string]map[string]any{"job": md["labels"].(map[string]any), "pod": pod["labels"].(map[string]any)} {
			var got []string
			for k, v := range labels {
				if k != "app.kubernetes.io/managed-by" && v == "wait" {
					got = append(got, k)
				}
			}
			var want []string
			for _, p := range prefixes {
				want = append(want, p+"injected")
			}
			sort.Strings(got)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) || len(labels) != len(want)+1 {
				t.Errorf("step %q %s labels %v, want %v", step, where, labels, want)
			}
		}
		ann := md["annotations"].(map[string]any)
		if len(ann) != 2+2*len(prefixes) {
			t.Errorf("step %q: annotations %v", step, ann)
		}
		for _, p := range prefixes {
			if ann[p+"change"] != "ch-1" || ann[p+"injected"] == nil {
				t.Errorf("step %q: annotations %v lack %s", step, ann, p)
			}
		}
	}
}
