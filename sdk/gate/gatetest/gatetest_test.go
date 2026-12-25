package gatetest

import (
	"context"
	"testing"
	"time"
)

// TestOptions: a kind the suite cannot build changes of is an error before anything runs. (The kit's runs are in
// sdk/gate/example's tests, against the example gate.)
func TestOptions(t *testing.T) {
	flow := func(context.Context, *Env) error { t.Fatal("the flow ran"); return nil }
	if _, err := run(t, Options{Kind: "com.example.flyway"}, flow); err == nil {
		t.Fatal("a pack kind was accepted")
	}
	root := func([]byte) (string, error) { return "", nil }
	quiet := func(context.Context, *Env) error { return nil } // should a run start, it ends and the test says so
	for name, f := range map[string]func([]byte) (string, error){"merkle/1": root, "tree/v1": root, "tree/1": nil} {
		if _, err := run(t, Options{Timeout: time.Second, Roots: map[string]func([]byte) (string, error){name: f}}, quiet); err == nil {
			t.Fatalf("Roots[%q] was accepted", name)
		}
	}
}
