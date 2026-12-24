package provenance_test

import (
	"os"
	"testing"

	"clearancehq.dev/clearance/internal/vocab/vocabtest"
)

// The tests are written against the lab deployment's vocabulary (vocabtest.Lab).
func TestMain(m *testing.M) { os.Exit(vocabtest.Main(m)) }
