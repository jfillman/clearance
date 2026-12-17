package main

import (
	"os"
	"testing"
)

// TestMain lets the test binary stand in for clearance-cmp when OSRun re-executes itself as the sandbox shim, and for a
// misbehaving tool (CMP_TEST_HOG) in the limit tests.
func TestMain(m *testing.M) {
	maybeShim()
	if dir := os.Getenv("CMP_TEST_METRICS_RECORD"); dir != "" { // a render process recording its run (metrics_test.go)
		recordForTest(dir)
	}
	if os.Getenv("CMP_TEST_STDERR_SIGNAL") == "1" { // a plugin run killed mid-run (stderr_test.go)
		stderrSignalChild()
	}
	if os.Getenv("CMP_TEST_MAIN") == "1" { // the plugin itself, as Argo CD runs it (domain_test.go)
		os.Args = os.Args[:1]
		main()
		os.Exit(0)
	}
	switch os.Getenv("CMP_TEST_HOG") {
	case "memory": // a step that keeps allocating: the Go runtime fails at the data-segment bound
		var keep [][]byte
		for i := 0; i < 16; i++ { // 256 MiB
			b := make([]byte, 16<<20)
			for j := 0; j < len(b); j += 4096 {
				b[j] = 1
			}
			keep = append(keep, b)
		}
		os.Stdout.Write([]byte{keep[0][0]})
		os.Exit(0)
	}
	useRaceFreeShim() // after the child modes: they never run the shim, and os.Exit would skip cleanupShim
	code := m.Run()
	cleanupShim()
	os.Exit(code)
}
