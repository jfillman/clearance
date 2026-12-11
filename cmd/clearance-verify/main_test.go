package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The binary itself: main must hand verify.Main's exit code to the shell and wire stdout and stderr, since a CI gate
// reads the exit code and nothing else. The binary is built once into a temp dir and run with a clean environment.

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "clearance-verify")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func run(t *testing.T, bin string, args ...string) (int, string, string) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(bin, args...)
	cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "AppData=" + home}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, out.String(), errb.String()
	case errors.As(err, &ee):
		return ee.ExitCode(), out.String(), errb.String()
	}
	t.Fatal(err)
	return -1, "", ""
}

func TestBinaryExitCodes(t *testing.T) {
	bin := build(t)
	empty := t.TempDir()
	file := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		args        []string
		code        int
		stdout      string // substring of stdout
		stderr      string // substring of stderr
		notInStdout string
	}{
		{"no arguments is usage", nil, 2, "", "usage: clearance verify", "VERIFIED"},
		{"unknown flag", []string{"--bogus"}, 2, "", "flag provided but not defined", "VERIFIED"},
		{"missing packet directory", []string{filepath.Join(empty, "nope")}, 2, "", "is not a packet directory", "VERIFIED"},
		{"identity needs issuer", []string{empty, "--identity", "x"}, 2, "", "--identity and --issuer go together", "VERIFIED"},
		{"unreadable log keys", []string{empty, "--log-keys", filepath.Join(empty, "nope")}, 2, "", "--log-keys", "VERIFIED"},
		{"statement flag without statement", []string{"--status", file}, 2, "", "go with --statement", "VERIFIED"},
		{"bare independent witness", []string{"--statement", file, "--independent-witness", "w"}, 2, "", "a name alone is a label", "VERIFIED"},
		{"empty directory fails", []string{empty}, 1, "FAILED: the packet does not verify", "", "VERIFIED"},
		{"missing statement file fails", []string{"--statement", filepath.Join(empty, "nope.json")}, 1, "FAILED", "", "VERIFIED: every"},
		{"missing sample file fails", []string{"--sample", filepath.Join(empty, "nope.json")}, 1, "FAILED", "", "VERIFIED: every"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errb := run(t, bin, tc.args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tc.code, out, errb)
			}
			if !strings.Contains(out, tc.stdout) || !strings.Contains(errb, tc.stderr) {
				t.Fatalf("output lacks %q / %q\nstdout: %s\nstderr: %s", tc.stdout, tc.stderr, out, errb)
			}
			if tc.notInStdout != "" && strings.Contains(out, tc.notInStdout) {
				t.Fatalf("stdout holds %q:\n%s", tc.notInStdout, out)
			}
		})
	}
}
