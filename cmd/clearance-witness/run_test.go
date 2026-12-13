package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/ledger"
)

// runFiles writes a witness key and a logs file and returns their paths.
func runFiles(t *testing.T) (keyFile, logsFile, stateFile string) {
	t.Helper()
	dir := t.TempDir()
	wkey, _, _, err := ledger.GenerateKey("w")
	if err != nil {
		t.Fatal(err)
	}
	_, lvkey, _, err := ledger.GenerateKey("some-log")
	if err != nil {
		t.Fatal(err)
	}
	keyFile = filepath.Join(dir, "w.key")
	if err := ledger.WriteKeyFile(keyFile, wkey); err != nil {
		t.Fatal(err)
	}
	logsFile = filepath.Join(dir, "logs")
	if err := os.WriteFile(logsFile, []byte(lvkey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyFile, logsFile, filepath.Join(dir, "state.json")
}

func TestRunRefusesBadArguments(t *testing.T) {
	for _, v := range []string{"KEY_FILE", "LOGS_FILE", "STATE_FILE", "LISTEN"} {
		t.Setenv("CLEARANCE_WITNESS_"+v, "")
	}
	key, logs, state := runFiles(t)
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage")
	if err := os.WriteFile(garbage, []byte("this is not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badState := filepath.Join(dir, "bad-state.json")
	if err := os.WriteFile(badState, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		rc   int
		want string
	}{
		{"unknown flag", []string{"--nope"}, 2, "flag provided but not defined"},
		{"positional argument", []string{"--key-file", key, "--logs-file", logs, "--state-file", state, "extra"}, 2, ""},
		{"missing state file flag", []string{"--key-file", key, "--logs-file", logs}, 2, "required"},
		{"missing key file", []string{"--key-file", filepath.Join(dir, "none"), "--logs-file", logs, "--state-file", state}, 2, "clearance-witness:"},
		{"garbage key file", []string{"--key-file", garbage, "--logs-file", logs, "--state-file", state}, 2, "clearance-witness:"},
		{"missing logs file", []string{"--key-file", key, "--logs-file", filepath.Join(dir, "none"), "--state-file", state}, 2, "clearance-witness:"},
		{"garbage logs file", []string{"--key-file", key, "--logs-file", garbage, "--state-file", state}, 2, "clearance-witness:"},
		{"corrupt state file", []string{"--key-file", key, "--logs-file", logs, "--state-file", badState}, 1, "is not valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			rc := run(context.Background(), tc.args, &stderr)
			if rc != tc.rc || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("rc %d (want %d), stderr %q (want %q)", rc, tc.rc, stderr.String(), tc.want)
			}
			if strings.Contains(stderr.String(), "PRIVATE+KEY") {
				t.Fatal("secret key text reached stderr")
			}
		})
	}
}

// With no flags the configuration comes from the environment, and a flag overrides it.
func TestRunReadsItsConfigurationFromTheEnvironment(t *testing.T) {
	key, logs, state := runFiles(t)
	t.Setenv("CLEARANCE_WITNESS_KEY_FILE", key)
	t.Setenv("CLEARANCE_WITNESS_LOGS_FILE", logs)
	badState := filepath.Join(t.TempDir(), "bad-state.json")
	if err := os.WriteFile(badState, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLEARANCE_WITNESS_STATE_FILE", badState)
	t.Setenv("CLEARANCE_WITNESS_LISTEN", "127.0.0.1:0")
	var stderr bytes.Buffer
	// The environment is complete, so the missing-setting refusal is not reached: the corrupt state file is.
	if rc := run(context.Background(), nil, &stderr); rc != 1 || strings.Contains(stderr.String(), "required") {
		t.Fatalf("rc %d: %s", rc, stderr.String())
	}
	// A flag wins over the environment: with a good state file it serves until stopped.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var out syncBuffer
	go func() { done <- run(ctx, []string{"--state-file", state}, &out) }()
	deadline := time.Now().Add(30 * time.Second) // generous: a slow runner must not flake the start-up wait
	for !strings.Contains(out.String(), "clearance-witness serving") {
		if time.Now().After(deadline) {
			t.Fatalf("never started: %s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "some-log") {
		t.Fatalf("the log it cosigns for is not named: %s", out.String())
	}
	cancel()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("exit %d", rc)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("did not stop")
	}
}

// A listen address that is already taken is a failure (exit 1, the reason on stderr), not a silent exit.
func TestRunFailsWhenItCannotListen(t *testing.T) {
	key, logs, state := runFiles(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(context.Background(), []string{"--listen", l.Addr().String(), "--key-file", key, "--logs-file", logs, "--state-file", state}, &stderr)
	}()
	select {
	case rc := <-done:
		if rc != 1 || !strings.Contains(stderr.String(), "address already in use") {
			t.Fatalf("rc %d: %s", rc, stderr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("run kept going with its port taken")
	}
}
