package main

import (
	"strconv"
	"testing"
	"time"
)

// The wait Job is in a wave before the application's own PreSync hooks. Argo CD parses the wave with strconv.Atoi and sorts by the
// difference of two waves, so both must fit an int of 32 bits.
func TestTheWaitJobIsInTheFirstWave(t *testing.T) {
	job, err := WaitJob(Config{Destination: "ns", App: "web", Env: "prod", Cluster: "example-cluster", WaitImage: "ghcr.io/example/wait:test",
		WaitTimeout: time.Hour, CoreURL: "https://clearance.example.test"}, "ch-1")
	if err != nil {
		t.Fatal(err)
	}
	text, _ := job["metadata"].(map[string]any)["annotations"].(map[string]any)["argocd.argoproj.io/sync-wave"].(string)
	wave, err := strconv.ParseInt(text, 10, 32)
	if err != nil {
		t.Fatalf("the wave %q: %v", text, err)
	}
	for _, other := range []int64{-1000000, -1, 0, 1000000} {
		if d := wave - other; d >= 0 || int64(int32(d)) != d {
			t.Errorf("wave %d does not sort before %d in 32 bits", wave, other)
		}
	}
}
