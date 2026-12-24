package gatetest

import (
	"context"
	"testing"
)

// TestOptions: a kind the suite cannot build changes of is an error before anything runs. (The kit's runs are in
// sdk/gate/example's tests, against the example gate.)
func TestOptions(t *testing.T) {
	flow := func(context.Context, *Env) error { t.Fatal("the flow ran"); return nil }
	if _, err := run(t, Options{Kind: "com.example.flyway"}, flow); err == nil {
		t.Fatal("a pack kind was accepted")
	}
}
