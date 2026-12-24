package main

import (
	"bytes"
	"os"
	"testing"
)

// TestPackJSONIsWhatMkpackPrints keeps pack.json from drifting from the rules and fixtures in main.go.
func TestPackJSONIsWhatMkpackPrints(t *testing.T) {
	want, err := Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../pack.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("pack.json is not what mkpack prints: run `go run ./examples/gates/db-migration/mkpack > examples/gates/db-migration/pack.json`")
	}
}
