package main

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

// waitBinary builds the real main once; the tests run it with an explicit environment.
func waitBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "clearance-wait-bin")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "clearance-wait")
		out, err := exec.Command("go", "build", "-o", binPath, ".").CombinedOutput()
		if err != nil {
			buildErr = &buildFailure{string(out) + err.Error()}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binPath
}

type buildFailure struct{ s string }

func (b *buildFailure) Error() string { return b.s }

// runBinary runs the wait with args and exactly the given environment (nothing inherited).
func runBinary(t *testing.T, env []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(waitBinary(t), args...)
	cmd.Env = env
	var o, e strings.Builder
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, o.String(), e.String()
}

func tokenFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBinaryRefusesBadConfigurationWithExitUsage(t *testing.T) {
	good := []string{"--change", "ch-1", "--url", "http://127.0.0.1:1"}
	cases := map[string][]string{
		"no change":           {"--url", "http://127.0.0.1:1"},
		"no url":              {"--change", "ch-1"},
		"zero timeout":        append([]string{"--timeout", "0s"}, good...),
		"negative timeout":    append([]string{"--timeout", "-1s"}, good...),
		"poll under 1s":       append([]string{"--poll", "500ms"}, good...),
		"poll over 60s":       append([]string{"--poll", "61s"}, good...),
		"unknown flag":        append([]string{"--bogus"}, good...),
		"bad status url":      append([]string{"--status-url", "ftp://x.test"}, good...),
		"status url with pwd": append([]string{"--status-url", "http://u:p@x.test"}, good...),
		"bad core url":        {"--change", "ch-1", "--url", "not a url"},
		"missing CA file":     append([]string{"--ca-file", "/nonexistent/ca.pem"}, good...),
	}
	for name, args := range cases {
		code, out, errOut := runBinary(t, []string{"PATH=" + os.Getenv("PATH")}, args...)
		if code != ExitUsage {
			t.Errorf("%s: exit %d (want %d), stdout %q stderr %q", name, code, ExitUsage, out, errOut)
		}
		if out != "" {
			t.Errorf("%s: printed a decision line on a usage error: %q", name, out)
		}
	}
}

func TestBinaryReadsItsConfigurationFromTheEnvironmentAndClears(t *testing.T) {
	f := newFake("cleared")
	f.by = "alice"
	srv := httptest.NewServer(f)
	defer srv.Close()
	termLog := filepath.Join(t.TempDir(), "term")
	code, out, errOut := runBinary(t, []string{"CLEARANCE_CHANGE_ID=ch-9", "CLEARANCE_URL=" + srv.URL, "CLEARANCE_TOKEN_FILE=" + tokenFile(t)},
		"--termination-log", termLog)
	if code != ExitCleared || !strings.Contains(out, "clearance cleared: change ch-1 by alice") {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
	if _, err := os.Stat(termLog); err == nil {
		t.Fatal("a cleared change writes no termination message")
	}
	if f.auth != "Bearer tok" {
		t.Fatalf("the token file was not sent as a bearer token: %q", f.auth)
	}
	if !strings.Contains(strings.Join(f.calls, " "), "/v1/clearances/ch-9") {
		t.Fatalf("the change id came from the environment: %v", f.calls)
	}
}

// The variable that only the second Job has (cmp/syncjob.go) is how the wait knows that it is that Job.
func TestBinaryKnowsTheSecondJobByItsVariable(t *testing.T) {
	f := newFake("cleared")
	f.setGranted(ptr(false))
	srv := httptest.NewServer(f)
	defer srv.Close()
	env := []string{"CLEARANCE_URL=" + srv.URL, "CLEARANCE_TOKEN_FILE=" + tokenFile(t), waitname.ChangeEnv + "=ch-1"}
	for i, want := range []string{"at most 15s", "at most 2m0s"} {
		cmd := exec.Command(waitBinary(t), "--change", "ch-1", "--termination-log", filepath.Join(t.TempDir(), "term"))
		cmd.Env = env[:len(env)-i]
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
		lines, found := bufio.NewScanner(out), ""
		for found == "" && lines.Scan() {
			if strings.Contains(lines.Text(), "waiting for the agent's grant") {
				found = lines.Text()
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if !strings.Contains(found, want) {
			t.Errorf("with %v: %q, want %q", cmd.Env[2:], found, want)
		}
	}
}

func TestBinaryDeniedExitsOneAndWritesTheTerminationMessage(t *testing.T) {
	f := newFake("denied")
	srv := httptest.NewServer(f)
	defer srv.Close()
	termLog := filepath.Join(t.TempDir(), "term")
	code, out, _ := runBinary(t, []string{"PATH=" + os.Getenv("PATH")},
		"--change", "ch-1", "--url", srv.URL, "--token-file", tokenFile(t), "--termination-log", termLog)
	if code != ExitFailed || !strings.Contains(out, "clearance denied: change ch-1 will not clear") {
		t.Fatalf("exit %d out %q", code, out)
	}
	b, err := os.ReadFile(termLog)
	if err != nil || !strings.Contains(string(b), "clearance denied") || !strings.HasSuffix(strings.TrimSpace(out), string(b)) {
		t.Fatalf("termination message %q (%v) does not match the last line %q", b, err, out)
	}
}

func TestBinaryTimesOutHoldingWithExitTwo(t *testing.T) {
	f := newFake("holding")
	srv := httptest.NewServer(f)
	defer srv.Close()
	termLog := filepath.Join(t.TempDir(), "term")
	waitBinary(t) // build first: the bound below is on the run, not on a cold compile
	start := time.Now()
	code, out, _ := runBinary(t, []string{"PATH=" + os.Getenv("PATH")},
		"--change", "ch-1", "--url", srv.URL, "--token-file", tokenFile(t), "--termination-log", termLog, "--timeout", "1s", "--poll", "1s")
	if code != ExitTimeout || !strings.Contains(out, "clearance awaiting approval: change ch-1 is still \"holding\"") || time.Since(start) > 20*time.Second {
		t.Fatalf("exit %d out %q after %s", code, out, time.Since(start))
	}
	if b, _ := os.ReadFile(termLog); !strings.Contains(string(b), "awaiting approval") {
		t.Fatalf("termination message %q", b)
	}
}

func TestBinaryWithoutAnyTokenFileFailsRatherThanClearing(t *testing.T) {
	srv := httptest.NewServer(newFake("cleared"))
	defer srv.Close()
	code, out, _ := runBinary(t, []string{"PATH=" + os.Getenv("PATH")}, "--change", "ch-1", "--url", srv.URL,
		"--token-file", filepath.Join(t.TempDir(), "absent"), "--termination-log", filepath.Join(t.TempDir(), "t"))
	if code != ExitFailed || !strings.Contains(out, "no token") {
		t.Fatalf("exit %d out %q", code, out)
	}
}

func TestOrDefaultAndDefaultCA(t *testing.T) {
	if orDefault("", "d") != "d" || orDefault("v", "d") != "v" {
		t.Fatal("orDefault")
	}
	got := defaultCA()
	if _, err := os.Stat("/etc/clearance-ca/ca.crt"); err != nil && got != "" {
		t.Fatalf("no CA mounted but %q", got)
	} else if err == nil && got != "/etc/clearance-ca/ca.crt" {
		t.Fatalf("CA mounted but %q", got)
	}
}

func TestReadyzReaderWithAnUnreadableCAIsNil(t *testing.T) {
	if readyzReader("http://x.test", "/nonexistent/ca.pem") != nil {
		t.Fatal("a bad CA must disable the /readyz read, not read it without roots")
	}
}

func TestReadyzReaderDoesNotFollowRedirects(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/readyz" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	status, _, err := readyzReader(srv.URL+"/", "")(context.Background())
	if err != nil || status != http.StatusFound || hits != 1 {
		t.Fatal(status, err, hits)
	}
}

func TestChainSuspectCleansAndBoundsTheReason(t *testing.T) {
	long := strings.Repeat("a", 400)
	body := `{"state":"chain-suspect","seq":3,"reason":"bad\u0007\nline\u007f` + long + `"}`
	o := Options{Readyz: func(context.Context) (int, []byte, error) { return 503, []byte(body), nil }}
	seq, reason, ok := chainSuspect(context.Background(), o)
	if !ok || seq != 3 || len(reason) != 300 || strings.ContainsAny(reason, "\a\n\x7f") || !strings.HasPrefix(reason, "bad  line ") {
		t.Fatalf("%v %d %q", ok, seq, reason)
	}
	for name, r := range map[string]func(context.Context) (int, []byte, error){
		"200":         func(context.Context) (int, []byte, error) { return 200, []byte(body), nil },
		"bad json":    func(context.Context) (int, []byte, error) { return 503, []byte("{"), nil },
		"other state": func(context.Context) (int, []byte, error) { return 503, []byte(`{"state":"starting"}`), nil },
	} {
		if _, _, ok := chainSuspect(context.Background(), Options{Readyz: r}); ok {
			t.Errorf("%s read as chain-suspect", name)
		}
	}
}

func TestSuspectMessageNamesTheStateAlreadySeen(t *testing.T) {
	f := newFake("holding")
	calls := 0
	o := Options{Timeout: time.Hour, Poll: time.Second, Backoff: time.Millisecond, Now: stepClock(time.Minute),
		Readyz: func(context.Context) (int, []byte, error) {
			calls++
			if calls == 1 {
				return 200, nil, nil
			}
			return 503, []byte(suspectBody), nil
		}}
	code, msg, _ := run(t, f, o)
	if code != ExitTimeout || !strings.Contains(msg, `is still "holding" and the core is in chain-suspect`) {
		t.Fatal(code, msg)
	}
}

type errCore struct{ err error }

func (e errCore) Clearance(context.Context, string) (*client.ClearanceAnswer, error) {
	return nil, e.err
}
func (e errCore) Wait(context.Context, string, string, time.Duration) (*client.WaitAnswer, error) {
	return nil, e.err
}

func TestACancelledContextDuringBackoffIsInterruptedNotADecision(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	o := Options{ChangeID: "ch-1", Timeout: time.Hour, Poll: time.Second, Backoff: time.Hour,
		Sleep: func(context.Context, time.Duration) { cancel() }}
	code, msg := Wait(ctx, errCore{client.ErrCoreUnavailable}, o)
	if code != ExitFailed || !strings.Contains(msg, "interrupted") {
		t.Fatal(code, msg)
	}
	// the default sleep returns as soon as the context is done
	start := time.Now()
	sleep(ctx, time.Hour)
	if time.Since(start) > 5*time.Second {
		t.Fatal("sleep ignored a cancelled context")
	}
	sleep(context.Background(), time.Millisecond)
}

func TestAnUnclassifiedCoreErrorFailsWithItsText(t *testing.T) {
	code, msg := Wait(context.Background(), errCore{os.ErrPermission}, Options{ChangeID: "ch-1", Timeout: time.Hour, Poll: time.Second})
	if code != ExitFailed || !strings.Contains(msg, "the wait for ch-1 failed") {
		t.Fatal(code, msg)
	}
}

func TestADeadlineExceededIsRetriedLikeAnUnreachableCore(t *testing.T) {
	n := 0
	core := &seqCore{fn: func() (*client.ClearanceAnswer, error) {
		n++
		if n < 3 {
			return nil, context.DeadlineExceeded
		}
		return &client.ClearanceAnswer{ID: "ch-1", State: "cleared"}, nil
	}}
	var sleeps int
	code, msg := Wait(context.Background(), core, Options{ChangeID: "ch-1", Timeout: time.Hour, Poll: time.Second, Backoff: time.Second,
		Sleep: func(context.Context, time.Duration) { sleeps++ }})
	if code != ExitCleared || sleeps != 2 || msg != "clearance cleared: change ch-1" {
		t.Fatal(code, msg, sleeps)
	}
}

type seqCore struct {
	fn func() (*client.ClearanceAnswer, error)
}

func (s *seqCore) Clearance(context.Context, string) (*client.ClearanceAnswer, error) { return s.fn() }
func (s *seqCore) Wait(context.Context, string, string, time.Duration) (*client.WaitAnswer, error) {
	return nil, nil
}
