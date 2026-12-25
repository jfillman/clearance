package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// binPath is the clearance binary these tests re-exec, built once by TestMain.
var binPath string

func TestMain(m *testing.M) {
	if file := os.Getenv(packetPeakEnv); file != "" {
		os.Exit(packetPeak(file))
	}
	dir, err := os.MkdirTemp("", "clearance-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	name := "clearance"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(dir, name)
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building the binary: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	binPath = bin
	// The services stop when no product domain is named (SEP-5). The tests that run them in process name the legacy
	// one, which means what no domain meant before; productdomain_test.go unsets it.
	os.Setenv("CLEARANCE_PRODUCT_DOMAIN", "clearance.hangar.io")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// runBin runs the built binary with exactly the environment given (never the test's own), after the legacy product
// domain by name (an entry CLEARANCE_PRODUCT_DOMAIN= in env unsets it), and returns its exit code, stdout and stderr.
// It is killed after 30 seconds.
func runBin(t *testing.T, env []string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	home := t.TempDir()
	cmd.Env = append([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, "cfg"), "PATH=" + os.Getenv("PATH"),
		"CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io"}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("clearance %v timed out\nstdout: %s\nstderr: %s", args, out.String(), errb.String())
	}
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("running the binary: %v", err)
		}
		code = ee.ExitCode()
	}
	return code, out.String(), errb.String()
}

func TestBinaryNoCommandAndUnknownCommandAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"no-such-command"}, {"changes", "frobnicate"}} {
		code, out, errs := runBin(t, nil, args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		if out != "" {
			t.Errorf("%v: usage went to stdout: %q", args, out)
		}
		if !strings.HasPrefix(errs, "usage: clearance <command>") {
			t.Errorf("%v: stderr %q", args, errs)
		}
		for _, want := range []string{"whoami", "chain verify", "core", "ledger keygen", "receipt pull"} {
			if !strings.Contains(errs, want) {
				t.Errorf("%v: the usage does not list %q", args, want)
			}
		}
	}
}

func TestBinaryVersionPrintsOneLineAndExitsZero(t *testing.T) {
	code, out, errs := runBin(t, nil, "version")
	if code != 0 || errs != "" || strings.Count(out, "\n") != 1 {
		t.Fatalf("version: %d %q %q", code, out, errs)
	}
}

// The service commands refuse a bad invocation with 2 before they start anything.
func TestBinaryServiceCommandsRefuseBadInvocation(t *testing.T) {
	const secret = "s3cr3t-db-pw-8841"
	dsn := "postgres://clr:" + secret + "@127.0.0.1:1/clr"
	cases := []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{"core unknown flag", []string{"core", "--bogus"}, nil, "flag provided but not defined"},
		{"core stray argument", []string{"core", "extra"}, nil, ""},
		{"core dev auth without memory", []string{"core", "--insecure-dev-auth"}, nil, "--insecure-dev-auth needs --memory"},
		{"core bad skew", []string{"core", "--memory", "--max-clock-skew", "soon"}, nil, "--max-clock-skew"},
		{"core skew off without memory", []string{"core", "--max-clock-skew", "0"}, []string{"CLEARANCE_DSN=" + dsn}, "core:"},
		{"api unknown flag", []string{"api", "--bogus"}, nil, "flag provided but not defined"},
		{"api without its settings", []string{"api"}, nil, "api:"},
		{"web unknown flag", []string{"web", "--bogus"}, nil, ""},
		{"web without its settings", []string{"web"}, nil, "web:"},
	}
	for _, c := range cases {
		code, out, errs := runBin(t, c.env, c.args...)
		if code != 2 {
			t.Errorf("%s: exit %d, want 2\nstderr: %s", c.name, code, errs)
		}
		if !strings.Contains(errs, c.want) {
			t.Errorf("%s: stderr %q lacks %q", c.name, errs, c.want)
		}
		if strings.Contains(out+errs, secret) {
			t.Errorf("%s: the DSN password was printed", c.name)
		}
	}
}

// A core that cannot reach its database exits non-zero, says so, and never prints the DSN's password.
func TestBinaryCoreNeverPrintsTheDSNPassword(t *testing.T) {
	const secret = "s3cr3t-db-pw-8841"
	dsn := "postgres://clr:" + secret + "@127.0.0.1:1/clr?sslmode=disable"
	code, out, errs := runBin(t, []string{"CLEARANCE_DSN=" + dsn, "CLEARANCE_LISTEN=127.0.0.1:0"}, "core")
	if code == 0 {
		t.Fatalf("a core with an unreachable database exited 0\nstderr: %s", errs)
	}
	if strings.Contains(out+errs, secret) {
		t.Errorf("the DSN password was printed:\n%s%s", out, errs)
	}
	if errs == "" {
		t.Error("a failed core said nothing")
	}
}

// The person commands, through the real binary: each answer of the api maps to its documented exit code, and the
// token is in no output.
func TestBinaryWhoamiMapsEveryAnswerToItsExitCode(t *testing.T) {
	tok := idToken()
	status := 200
	body := `{"principal":"user:erin","person":"user:erin","roles":["person"],"admin":false,"groups":["g1"],"apps":[]}`
	var mu sync.Mutex
	var gotBearer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotBearer = r.Header.Get("Authorization")
		st, b := status, body
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()
	env := []string{"CLEARANCE_API_URL=" + srv.URL, "CLEARANCE_TOKEN=" + tok}

	// json: the api's document, indented; text: a table-free human form must still carry the principal
	code, out, errs := runBin(t, env, "whoami", "-o", "json")
	mu.Lock()
	bearer := gotBearer
	mu.Unlock()
	if code != 0 || errs != "" || !strings.Contains(out, "\"principal\": \"user:erin\"") || bearer != "Bearer "+tok {
		t.Fatalf("whoami json: %d %q %q (bearer %q)", code, out, errs, bearer)
	}
	if code, out, errs = runBin(t, env, "whoami", "-o", "table"); code != 0 || !strings.Contains(out, "user:erin") || strings.Contains(out, "{") {
		t.Fatalf("whoami table: %d %q %q", code, out, errs)
	}
	if code, _, errs = runBin(t, env, "whoami", "-o", "yaml-ish"); code != 2 || errs == "" {
		t.Errorf("an unknown output format: %d %q, want 2", code, errs)
	}
	if code, _, _ = runBin(t, env, "whoami", "stray"); code != 2 {
		t.Errorf("a stray argument: %d, want 2", code)
	}

	for _, c := range []struct {
		status int
		body   string
		code   int
		msg    string
	}{
		{401, `{"error":"bad token"}`, 4, "run `clearance login`"},
		{403, `{"error":"not an admin"}`, 5, "forbidden: not an admin"},
		{404, `{"error":"no such thing"}`, 6, "not found: no such thing"},
		{500, `{"error":"boom"}`, 7, "unavailable (HTTP 500: boom)"},
		{502, `<html>bad gateway</html>`, 7, "unavailable (HTTP 502"},
		{400, `{"error":"nope"}`, 1, "request refused (HTTP 400): nope"},
	} {
		mu.Lock()
		status, body = c.status, c.body
		mu.Unlock()
		code, out, errs := runBin(t, env, "whoami")
		if code != c.code || !strings.Contains(errs, c.msg) {
			t.Errorf("HTTP %d: exit %d stderr %q, want %d %q", c.status, code, errs, c.code, c.msg)
		}
		if out != "" {
			t.Errorf("HTTP %d: stdout %q on a failure", c.status, out)
		}
		if strings.Contains(out+errs, tok) {
			t.Errorf("HTTP %d: the token was printed", c.status)
		}
	}

	// a 200 that is not JSON must not exit 0
	mu.Lock()
	status, body = 200, `not json at all`
	mu.Unlock()
	if code, out, errs := runBin(t, env, "whoami", "-o", "json"); code == 0 {
		t.Errorf("a malformed 200 exited 0: %q %q", out, errs)
	} else if strings.Contains(out+errs, tok) {
		t.Error("the token was printed")
	}
}

func TestBinaryUnreachableAPIExitsSevenAndHidesTheToken(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	tok := idToken()
	code, out, errs := runBin(t, []string{"CLEARANCE_API_URL=" + url, "CLEARANCE_TOKEN=" + tok}, "whoami")
	if code != 7 || !strings.Contains(errs, "cannot reach") || out != "" {
		t.Fatalf("unreachable: %d %q %q", code, out, errs)
	}
	if strings.Contains(errs, tok) {
		t.Error("the token was printed")
	}
}

func TestBinaryPersonCommandsNeedAnAPIURLAndAToken(t *testing.T) {
	tok := idToken()
	code, _, errs := runBin(t, []string{"CLEARANCE_TOKEN=" + tok}, "whoami")
	if code != 2 || !strings.Contains(errs, "no clearance-api URL") {
		t.Errorf("no api url: %d %q", code, errs)
	}
	code, _, errs = runBin(t, []string{"CLEARANCE_API_URL=http://127.0.0.1:1", "CLEARANCE_TOKEN=not-a-jwt"}, "whoami")
	if code != 4 || !strings.Contains(errs, "not an ID token") || strings.Contains(errs, "not-a-jwt") {
		t.Errorf("a malformed token: %d %q", code, errs)
	}
}
