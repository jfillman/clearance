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

// Valid says whether name is one of Classes.
func Valid(name string) bool { return slices.Contains(classes, name) }
