// Package opclass holds the versioned operational-class mapping (I-1, opclass.json) as data, so the packages that
// only need the list of class names (internal/kinds, which checks the class a rule names) and the one that computes
// classes (internal/gate) read the same file without importing each other.
package opclass

import (
	_ "embed"
	"encoding/json"
	"slices"
)

// JSON is the embedded mapping: its version, the six classes, the "none" result and the tables internal/gate reads.
//
//go:embed opclass.json
var JSON []byte

var classes = func() []string {
	var m struct {
		Classes []string `json:"classes"`
	}
	if err := json.Unmarshal(JSON, &m); err != nil || len(m.Classes) == 0 {
		panic("opclass: opclass.json has no classes")
	}
	return m.Classes
}()

// Classes are the operational classes a rule may name, in the mapping's order. "none" is not one: it is the result
// for a change that changes nothing operational, never a class a rule assigns.
func Classes() []string { return slices.Clone(classes) }

var fallback = func() []string {
	var m struct {
		Fallback []string `json:"fallback"`
	}
	if err := json.Unmarshal(JSON, &m); err != nil || len(m.Fallback) == 0 {
		panic("opclass: opclass.json has no fallback")
	}
	return m.Fallback
}()

// Fallback are the classes of a real change the mapping gives none: a Kubernetes kind or Terraform type it does not
// name, or a change under a kind pack no fired rule of which names a class.
func Fallback() []string { return slices.Clone(fallback) }

// Valid says whether name is one of Classes.
func Valid(name string) bool { return slices.Contains(classes, name) }
