//go:build race

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
)

// raceEnabled: the race detector maps its shadow memory as data, so a race-built binary cannot run under RLIMIT_DATA.
const raceEnabled = true

var shimDir string

// useRaceFreeShim: OSRun re-executes the running binary as the sandbox shim, which sets RLIMIT_DATA (512 MiB) in its own
// process and then execs the tool. Were that binary the race-built test binary, ThreadSanitizer would keep allocating
// shadow and metadata after the limit is set and abort ("ThreadSanitizer failed to allocate ... errno: 12", exit 66),
// or the step would be read as out of memory, depending on when the runtime next grew. The product ships the shim race
// free, so under -race the tests build the same package without the detector (-race=false beats a GOFLAGS=-race) and
// use that as the shim. The limits themselves are unchanged.
func useRaceFreeShim() {
	if !shimSupported {
		return
	}
	// The build needs this package's source. A test binary run elsewhere (copied out, or only listing its tests)
	// skips it, and its shim stays the race-built binary, as before this helper.
	if !inPackageDir() {
		fmt.Fprintln(os.Stderr, "race-free shim: package source not in the working directory; the shim runs race-built")
		return
	}
	dir, err := os.MkdirTemp("", "cmp-shim-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "race-free shim:", err)
		os.Exit(2)
	}
	shimDir = dir
	bin := filepath.Join(dir, "clearance-cmp")
	if out, err := exec.Command("go", "build", "-race=false", "-o", bin, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "race-free shim: go build: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(2)
	}
	selfOnce.Do(func() { selfExe = bin })
}

// inPackageDir: the working directory holds the package this test binary was built from.
func inPackageDir() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	out, err := exec.Command("go", "list", "-f", "{{.ImportPath}}", ".").Output()
	return err == nil && strings.TrimSpace(string(out)) == strings.TrimSuffix(bi.Path, ".test")
}

func cleanupShim() {
	if shimDir != "" {
		os.RemoveAll(shimDir)
	}
}
