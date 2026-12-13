package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests pin the sandbox's refusal paths: what a render step does when the kernel refuses the network namespace
// or Landlock after a good probe (require fails closed, try falls back once and says so), and the classification of a
// step that a bound stopped.

func TestStartFailedForNetnsClassifiesKernelRefusals(t *testing.T) {
	for _, e := range []error{syscall.EPERM, syscall.EINVAL, syscall.ENOSPC, syscall.EACCES,
		fmt.Errorf("fork/exec: %w", syscall.EPERM), &os.PathError{Op: "fork/exec", Path: "x", Err: syscall.EACCES}} {
		if !startFailedForNetns(e) {
			t.Errorf("%v: want a namespace refusal", e)
		}
	}
	// A missing binary or a nil error is not the kernel refusing the namespace.
	for _, e := range []error{nil, syscall.ENOENT, errors.New("boom"), exec.ErrNotFound} {
		if startFailedForNetns(e) {
			t.Errorf("%v: not a namespace refusal", e)
		}
	}
}

func TestNetnsRequiredFollowsTheMode(t *testing.T) {
	for mode, want := range map[string]bool{NetnsRequire: true, NetnsTry: false, NetnsOff: false, "": false} {
		withNetns(t, mode)
		if got := netnsRequired(); got != want {
			t.Errorf("mode %q: netnsRequired = %v, want %v", mode, got, want)
		}
	}
}

func TestNoteStartRefusedRequireFailsClosed(t *testing.T) {
	w := withNetns(t, NetnsRequire)
	cause := fmt.Errorf("start: %w", syscall.EPERM)
	err := noteStartRefused("helm", cause)
	var ne *netnsError
	if !errors.As(err, &ne) {
		t.Fatalf("require: want the netns refusal, got %v", err)
	}
	if errors.Is(err, errRetryBare) {
		t.Fatal("require must never retry bare")
	}
	if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("the cause must stay reachable: %v", err)
	}
	for _, want := range []string{"refusing to run helm", NetnsEnv + "=" + NetnsRequire} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
	if w.Len() != 0 {
		t.Errorf("require warns nothing, it refuses: %q", w.String())
	}
}

func TestNoteStartRefusedTryRemembersWarnsOnceAndRetriesBare(t *testing.T) {
	w := withNetns(t, NetnsTry)
	if err := noteStartRefused("kustomize", syscall.EPERM); !errors.Is(err, errRetryBare) {
		t.Fatalf("try: want a bare retry, got %v", err)
	}
	if got := strings.Count(w.String(), "WITHOUT a private network namespace"); got != 1 {
		t.Fatalf("want one warning, got %d: %q", got, w.String())
	}
	// It is remembered: the namespace is now unavailable, and a second refusal does not warn again.
	if s := NetnsState(); s != "unavailable" {
		t.Fatalf("state = %q, want unavailable", s)
	}
	if err := noteStartRefused("helm", syscall.EPERM); !errors.Is(err, errRetryBare) {
		t.Fatal(err)
	}
	if got := strings.Count(w.String(), "WITHOUT a private network namespace"); got != 1 {
		t.Fatalf("the warning is once per process, got %d", got)
	}
}

func TestMarkUnavailableOverridesAGoodProbe(t *testing.T) {
	withNetns(t, NetnsTry)
	isolate = func(*exec.Cmd) (bool, error) { return true, nil }
	if s := NetnsState(); s != "on" {
		t.Skipf("the probe command is not available here (%s)", s)
	}
	markUnavailable(syscall.EPERM)
	if s := NetnsState(); s != "unavailable" {
		t.Fatalf("state = %q, want unavailable", s)
	}
}

func TestFSShimRefusedRequireFailsClosedTryRetriesOnce(t *testing.T) {
	t.Cleanup(func() { SetFSSandbox("", "") })
	cause := errors.New("landlock_restrict_self: operation not permitted")

	SetFSSandbox(NetnsRequire, "")
	err := fsShimRefused("helm", cause)
	var ne *netnsError
	if !errors.As(err, &ne) || errors.Is(err, errRetryBare) {
		t.Fatalf("require: want the refusal, got %v", err)
	}
	if !strings.Contains(err.Error(), "filesystem sandbox is unavailable") || !strings.Contains(err.Error(), "operation not permitted") {
		t.Errorf("message: %v", err)
	}

	SetFSSandbox(NetnsTry, "")
	if err := fsShimRefused("helm", cause); !errors.Is(err, errRetryBare) {
		t.Fatalf("try: want a bare retry, got %v", err)
	}
	if s := FSSandboxState(); s != "unavailable" {
		t.Fatalf("after a refusal the state is %q, want unavailable", s)
	}
}

func TestStepLimitNamesTheBoundThatStoppedTheStep(t *testing.T) {
	lim := DefaultLimits()
	// Pure: a step that wrote past the output bound is an output limit, whatever else is true.
	le := stepLimit(lim, "helm template", &capWriter{full: true}, "", nil, true, false)
	if le == nil || le.Limit != LimitOutput || le.Step != "helm template" || le.Setting != EnvMaxOutput {
		t.Fatalf("output: %+v", le)
	}
	// No output overflow, kernel limits not set: nothing to say.
	if le := stepLimit(lim, "s", &capWriter{}, "out of memory", nil, true, false); le != nil {
		t.Fatalf("unlimited step: %+v", le)
	}
	// A nil capWriter and no process state is no limit.
	if le := stepLimit(lim, "s", nil, "", nil, true, true); le != nil {
		t.Fatalf("nil state: %+v", le)
	}

	ps := exitedState(t)
	for _, tc := range []struct {
		name, stderr string
		ctxLive      bool
		want         string
	}{
		{"go runtime oom", "fatal error: runtime: cannot allocate memory", true, LimitMemory},
		{"c oom", "malloc failed", true, LimitMemory},
		{"thread stack", "pthread_create failed", true, LimitMemory},
		{"file size", "write: file too large", true, LimitTemp},
		{"ordinary failure", "chart not found", true, ""},
		{"deadline wins over a memory message", "out of memory", false, ""},
	} {
		le := stepLimit(lim, "kustomize build", &capWriter{}, tc.stderr, ps, tc.ctxLive, true)
		switch {
		case tc.want == "" && le != nil:
			t.Errorf("%s: got %+v, want none", tc.name, le)
		case tc.want != "" && (le == nil || le.Limit != tc.want):
			t.Errorf("%s: got %+v, want %s", tc.name, le, tc.want)
		}
	}
}

// exitedState is the ProcessState of a command that exited 0, for the classifier.
func exitedState(t *testing.T) *os.ProcessState {
	t.Helper()
	bin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true(1)")
	}
	cmd := exec.Command(bin)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.ProcessState
}

func TestFormatSizeUsesTheLargestExactUnit(t *testing.T) {
	for n, want := range map[int64]string{
		0: "0", 1023: "1023", 1024: "1Ki", 1025: "1025", 3 << 20: "3Mi", 1<<20 + 1: "1048577", 2 << 30: "2Gi", 1536 << 20: "1536Mi",
	} {
		if got := FormatSize(n); got != want {
			t.Errorf("FormatSize(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestJitterStaysInHalfToFull(t *testing.T) {
	for _, d := range []time.Duration{-1, 0, 1} {
		if got := jitter(d); got != d {
			t.Errorf("jitter(%v) = %v", d, got)
		}
	}
	d := 10 * time.Second
	for i := 0; i < 200; i++ {
		if got := jitter(d); got < d/2 || got > d {
			t.Fatalf("jitter(%v) = %v out of [d/2, d]", d, got)
		}
	}
}

func TestFirstArgAndShimPath(t *testing.T) {
	if firstArg(nil) != "" || firstArg([]string{"a", "b"}) != "a" {
		t.Fatal("firstArg")
	}
	p, err := shimPath()
	if shimSupported {
		if err != nil || p == "" {
			t.Fatalf("shimPath = %q, %v", p, err)
		}
	} else if err == nil {
		t.Fatal("off Linux there is no shim")
	}
}

func TestChartCacheDiscardRemovesAnEntryAndToleratesAMissingOne(t *testing.T) {
	c := ChartCache{Dir: t.TempDir()}
	dir := c.Dir + "/entry"
	if err := os.MkdirAll(dir+"/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/sub/f", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.discard(dir)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("entry still there: %v", err)
	}
	c.discard(dir) // already gone: no panic, no leftover trash
	left, _ := os.ReadDir(c.Dir)
	if len(left) != 0 {
		t.Fatalf("leftovers: %v", left)
	}
}

func TestSandboxStartIsSkippedForNonRenderStepsAndOffMode(t *testing.T) {
	withNetns(t, NetnsRequire)
	n := refuse(t)
	// git and helm pull are fetches of the plugin's own: no namespace is attempted, and none is required.
	for _, c := range []struct {
		name string
		args []string
	}{{"git", []string{"fetch"}}, {"helm", []string{"pull", "x"}}} {
		if ok, err := sandboxStart(exec.Command("true"), c.name, c.args); ok || err != nil {
			t.Errorf("%s %v: ok=%v err=%v", c.name, c.args, ok, err)
		}
	}
	if *n != 0 {
		t.Fatalf("a non-render step must not attempt the namespace, attempts=%d", *n)
	}
	SetNetns(NetnsOff)
	if ok, err := sandboxStart(exec.Command("true"), "helm", []string{"template", "."}); ok || err != nil {
		t.Fatalf("off: ok=%v err=%v", ok, err)
	}
	if *n != 0 {
		t.Fatalf("off must never attempt it, attempts=%d", *n)
	}
}

func TestSandboxStartRequireRefusesAndTryFallsBackWhenIsolateFails(t *testing.T) {
	w := withNetns(t, NetnsRequire)
	// A good probe, then the real isolate refuses: require fails closed with the refusal error.
	calls := 0
	isolate = func(*exec.Cmd) (bool, error) {
		calls++
		if calls == 1 {
			return true, nil // the probe
		}
		return false, errors.New("injected: unshare refused")
	}
	ok, err := sandboxStart(exec.Command("true"), "kustomize", []string{"build", "."})
	var ne *netnsError
	if ok || !errors.As(err, &ne) || !strings.Contains(err.Error(), "unshare refused") {
		t.Fatalf("require: ok=%v err=%v", ok, err)
	}
	if calls < 2 {
		t.Skip("the probe command is not available here")
	}

	// try: same refusal is a warning and a bare run.
	SetNetns(NetnsTry)
	calls = 0
	ok, err = sandboxStart(exec.Command("true"), "kustomize", []string{"build", "."})
	if ok || err != nil {
		t.Fatalf("try: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(w.String(), "unshare refused") {
		t.Fatalf("the warning must name the cause: %q", w.String())
	}
}

func TestSandboxStartUsesTheNamespaceWhenTheKernelAllows(t *testing.T) {
	withNetns(t, NetnsRequire)
	isolate = func(*exec.Cmd) (bool, error) { return true, nil }
	ok, err := sandboxStart(exec.Command("true"), "helm", []string{"template", "."})
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestEmittedAndShortRes(t *testing.T) {
	if o, err := emitted(Cleared, nil); err != nil || o != Cleared {
		t.Fatalf("%v %v", o, err)
	}
	o, err := emitted(Cleared, errors.New("broken pipe"))
	if err == nil || o != "" || !strings.Contains(err.Error(), "could not be written to Argo CD") {
		t.Fatalf("%q %v", o, err)
	}
	if shortRes("short") != "short" || shortRes(strings.Repeat("a", 25)) != strings.Repeat("a", 19) {
		t.Fatal("shortRes")
	}
}

func goodRender(key string) renderEntry {
	now := time.Now()
	return renderEntry{Key: key, App: "a", Env: "e", Cluster: "c", ID: "chg-1", Tree: "t1", Tier: 1,
		CachedAt: now, ExpiresAt: now.Add(time.Hour), Stream: []byte("kind: ConfigMap\n")}
}

func TestPutRenderStoresOnlyWholeEntries(t *testing.T) {
	c := Cache{Dir: t.TempDir()}
	started := time.Now().Add(-time.Minute)
	bad := map[string]func(*renderEntry){
		"no key":    func(e *renderEntry) { e.Key = "" },
		"no id":     func(e *renderEntry) { e.ID = "" },
		"no stream": func(e *renderEntry) { e.Stream = nil },
		"oversize":  func(e *renderEntry) { e.Stream = make([]byte, renderCacheMaxStream+1) },
	}
	for name, mut := range bad {
		e := goodRender("k-" + strings.ReplaceAll(name, " ", "-"))
		mut(&e)
		c.PutRender(e, started)
		if _, ok := c.GetRender(e.Key, time.Now(), time.Hour); ok {
			t.Errorf("%s: stored", name)
		}
	}
	// No directory configured: nothing is stored, nothing panics.
	Cache{}.PutRender(goodRender("k"), started)

	e := goodRender("good")
	c.PutRender(e, started)
	got, ok := c.GetRender("good", time.Now(), time.Hour)
	if !ok || got.ID != "chg-1" || string(got.Stream) != string(e.Stream) {
		t.Fatalf("%+v %v", got, ok)
	}
}

func TestPutRenderRefusedAfterAHoldOrDenialWasRecorded(t *testing.T) {
	c := Cache{Dir: t.TempDir()}
	started := time.Now().Add(-time.Second)
	// The core said hold/denied for this tree after this run began asking: the cleared answer is older.
	c.DropRenders("a", "e", "c", "t1")
	e := goodRender("late")
	c.PutRender(e, started)
	if _, ok := c.GetRender("late", time.Now(), time.Hour); ok {
		t.Fatal("a cleared render older than a recorded hold was stored")
	}
	// A run that began after the decision may store.
	c.PutRender(e, time.Now().Add(time.Second))
	if _, ok := c.GetRender("late", time.Now(), time.Hour); !ok {
		t.Fatal("a run that began after the decision must be able to store")
	}
}

func TestGetRenderRejectsTamperedExpiredAndStaleEntries(t *testing.T) {
	c := Cache{Dir: t.TempDir()}
	started := time.Now().Add(-time.Minute)
	c.PutRender(goodRender("k"), started)
	now := time.Now()
	if _, ok := c.GetRender("k", now, time.Hour); !ok {
		t.Fatal("a fresh entry must be served")
	}
	if _, ok := c.GetRender("k", now.Add(2*time.Hour), 24*time.Hour); ok {
		t.Error("an entry past its clearance's own expiry was served")
	}
	if _, ok := c.GetRender("k", now, time.Nanosecond); ok {
		t.Error("an entry past the cache lifetime was served")
	}
	if _, ok := c.GetRender("", now, time.Hour); ok {
		t.Error("empty key")
	}
	if _, ok := (Cache{}).GetRender("k", now, time.Hour); ok {
		t.Error("no directory")
	}
	// Tamper with the stream on disk: the recorded SHA-256 no longer matches, so it is a miss.
	p := c.entryPath(rendersDir, "k")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var raw renderEntry
	if err := json.Unmarshal(b, &raw); err != nil || raw.StreamSum == "" {
		t.Fatal(err, raw.StreamSum)
	}
	raw.Stream = []byte("kind: Secret\n") // the recorded SHA-256 is of the original stream
	b, _ = json.Marshal(raw)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.GetRender("k", now, time.Hour); ok {
		t.Error("a tampered stream was served")
	}
	// Garbage and a mismatched key are misses too.
	os.WriteFile(p, []byte("{not json"), 0o600)
	if _, ok := c.GetRender("k", now, time.Hour); ok {
		t.Error("garbage was served")
	}
	other := goodRender("other")
	other.StreamSum = sumHex(other.Stream)
	ob, _ := json.Marshal(other)
	os.WriteFile(p, ob, 0o600)
	if _, ok := c.GetRender("k", now, time.Hour); ok {
		t.Error("an entry naming a different key was served")
	}
}

func TestCachePutIsBestEffortWhenTheDirectoryCannotBeMade(t *testing.T) {
	f := t.TempDir() + "/file"
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Cache{Dir: f + "/sub"} // a directory under a regular file cannot be made
	c.Put("a", "e", "c", CacheEntry{ID: "x", Tree: "t", ExpiresAt: time.Now().Add(time.Hour)})
	c.PutRender(goodRender("k"), time.Now())
	if _, ok := c.Get("a", "e", "c", "t", time.Now()); ok {
		t.Fatal("stored under a path that cannot exist")
	}
}
