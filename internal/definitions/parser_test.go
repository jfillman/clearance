package definitions_test

import (
	"clearancehq.dev/clearance/internal/vocab/vocabtest"
	"fmt"
	"os"
	"testing"

	"clearancehq.dev/clearance/internal/definitions"
	"clearancehq.dev/clearance/internal/definitions/deftest"
	"clearancehq.dev/clearance/internal/profile"
)

// parseDef is the definition parser these tests use: deftest's stand-in, then (TestMain runs the package twice)
// the real one, profile.Parser, so the ported tests hold for the parser production wires in.
var parseDef definitions.Parser = deftest.Parse

func TestMain(m *testing.M) {
	vocabtest.UseMainVocabulary()
	code := m.Run()
	if code == 0 {
		fmt.Println("again with profile.Parser")
		parseDef = profile.Parser()
		code = m.Run()
	}
	os.Exit(code)
}
