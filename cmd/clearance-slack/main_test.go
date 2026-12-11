package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The binary itself: exit codes and what it refuses to start with. main is `os.Exit(run(ctx))`, so the binary is built
// into a temp dir and run with an explicit, clean environment against nothing but files and a closed local port.
// (The request signature check, the replay window and the dedupe are internal/slack's, covered in its tests.)

const secretValue = "xoxb-test-secret-value-never-printed"

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "clearance-slack")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func runBin(t *testing.T, bin string, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	// An empty, non-nil list: a nil Env would inherit the runner's environment, including any real CLEARANCE_* variables.
	cmd.Env = []string{}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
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

// goodEnv is a configuration that passes validation (secrets are files); the database is a closed local port.
func goodEnv(t *testing.T) map[string]string {
	t.Helper()
	d := t.TempDir()
	w := func(name, v string) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return map[string]string{
		"CLEARANCE_SLACK_TRANSPORT":           "events",
		"CLEARANCE_SLACK_BOT_TOKEN_FILE":      w("bot", secretValue),
		"CLEARANCE_SLACK_SIGNING_SECRET_FILE": w("sign", secretValue+"-signing"),
		"CLEARANCE_SLACK_DSN_FILE":            w("dsn", "postgres://u:"+secretValue+"-dsn@127.0.0.1:1/db?connect_timeout=2&sslmode=disable"),
		"CLEARANCE_SLACK_CLIENT_ID":           "cid",
		"CLEARANCE_SLACK_CLIENT_SECRET_FILE":  w("cs", secretValue+"-client"),
		"CLEARANCE_SLACK_IDP_CLIENT_ID":       "idp",
		"CLEARANCE_OIDC_ISSUER":               "https://idp.example",
		"CLEARANCE_OIDC_ALLOWED_USERS":        "a@example.com",
		"CLEARANCE_API_URL":                   "https://api.example",
		"CLEARANCE_URL":                       "https://core.example",
		"CLEARANCE_SLACK_PUBLIC_URL":          "https://slack.example",
		"CLEARANCE_SLACK_LISTEN":              "127.0.0.1:0",
	}
}

func TestVersion(t *testing.T) {
	bin := build(t)
	for _, a := range []string{"version", "--version"} {
		code, out, errb := runBin(t, bin, nil, a)
		if code != 0 || strings.TrimSpace(out) != "clearance-slack dev" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", a, code, out, errb)
		}
	}
}

func TestRefusesToStartOnBadConfigurationWithExit2(t *testing.T) {
	bin := build(t)
	missingFile := filepath.Join(t.TempDir(), "nope")
	for _, tc := range []struct {
		name string
		set  map[string]string
		del  []string
		want string
	}{
		{"no environment", nil, nil, "missing configuration"},
		{"unknown transport", map[string]string{"CLEARANCE_SLACK_TRANSPORT": "carrier-pigeon"}, nil, "CLEARANCE_SLACK_TRANSPORT"},
		{"events without signing secret", nil, []string{"CLEARANCE_SLACK_SIGNING_SECRET_FILE"}, "CLEARANCE_SLACK_SIGNING_SECRET_FILE"},
		{"socket without app token", map[string]string{"CLEARANCE_SLACK_TRANSPORT": "socket"}, nil, "CLEARANCE_SLACK_APP_TOKEN_FILE"},
		{"no bot token", nil, []string{"CLEARANCE_SLACK_BOT_TOKEN_FILE"}, "CLEARANCE_SLACK_BOT_TOKEN_FILE"},
		{"bot token file unreadable", map[string]string{"CLEARANCE_SLACK_BOT_TOKEN_FILE": missingFile}, nil, "CLEARANCE_SLACK_BOT_TOKEN_FILE"},
		{"no core url", nil, []string{"CLEARANCE_URL"}, "CLEARANCE_URL"},
		{"no allowed users", nil, []string{"CLEARANCE_OIDC_ALLOWED_USERS"}, "CLEARANCE_OIDC_ALLOWED_USERS"},
		{"public url is http", map[string]string{"CLEARANCE_SLACK_PUBLIC_URL": "http://slack.example"}, nil, "https URL"},
		{"public url is not a url", map[string]string{"CLEARANCE_SLACK_PUBLIC_URL": "slack.example"}, nil, "https URL"},
		{"clear tier above 2", map[string]string{"CLEARANCE_SLACK_CLEAR_MAX_TIER": "3"}, nil, "CLEARANCE_SLACK_CLEAR_MAX_TIER"},
		{"clear tier not a number", map[string]string{"CLEARANCE_SLACK_CLEAR_MAX_TIER": "high"}, nil, "CLEARANCE_SLACK_CLEAR_MAX_TIER"},
		{"bad duration", map[string]string{"CLEARANCE_SLACK_ALERT_INTERVAL": "soon"}, nil, "CLEARANCE_SLACK_ALERT_INTERVAL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := goodEnv(t)
			for k, v := range tc.set {
				env[k] = v
			}
			for _, k := range tc.del {
				delete(env, k)
			}
			if tc.name == "no environment" {
				env = nil
			}
			code, out, errb := runBin(t, bin, env)
			if code != 2 || !strings.Contains(errb, tc.want) {
				t.Fatalf("exit %d, want 2 naming %q\nstdout: %s\nstderr: %s", code, tc.want, out, errb)
			}
			if strings.Contains(out+errb, secretValue) {
				t.Fatalf("a secret was printed:\n%s%s", out, errb)
			}
		})
	}
}

// A valid configuration whose database is unreachable stops with exit 1 and does not print the DSN's password.
func TestUnreachableDatabaseExits1WithoutLeakingTheDSN(t *testing.T) {
	bin := build(t)
	code, out, errb := runBin(t, bin, goodEnv(t))
	if code != 1 || !strings.Contains(errb, "the database") {
		t.Fatalf("exit %d, want 1 naming the database\nstdout: %s\nstderr: %s", code, out, errb)
	}
	if strings.Contains(out+errb, secretValue) {
		t.Fatalf("a secret was printed:\n%s%s", out, errb)
	}
}
