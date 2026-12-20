// Package coretest runs `clearance core --memory --insecure-dev-auth`, the binary built from this checkout, for the
// gate SDK's tests, behind a proxy the test can take down, slow down or point at another core. Test support only.
//
// Stability: Internal.
package coretest

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The gate the tests run as: a registered provider that may also register changes (a verifier). Under
// --insecure-dev-auth the bearer token is the principal.
const (
	Provider  = "example-gate"
	Principal = "example-gate"
	Admin     = "user:admin"
)

// Core is one running core: the clearance binary, `clearance core --memory --insecure-dev-auth`.
type Core struct {
	URL     string // direct, not through any proxy
	KeyFile string // its token signing key
	stop    func()
}

// Stop stops the core (its memory store goes with it).
func (c *Core) Stop() { c.stop() }

// The clearance binary, built once by the first Start into the directory Main made.
var (
	binDir   string
	bin      string
	buildErr error
	build    sync.Once
)

// Main runs a package's tests and then removes the clearance binary, if a test built it: a test package's TestMain is
// `func TestMain(m *testing.M) { os.Exit(coretest.Main(m)) }`. A test that starts no core builds nothing.
func Main(m *testing.M) int {
	dir, err := os.MkdirTemp("", "clearance-sdk-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	binDir = dir
	return m.Run()
}

// binary builds the clearance binary from this checkout, once.
func binary(t *testing.T) string {
	t.Helper()
	build.Do(func() {
		if binDir == "" {
			buildErr = fmt.Errorf("coretest: call coretest.Main from TestMain")
			return
		}
		name := "clearance"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		p := filepath.Join(binDir, name)
		if out, err := exec.Command("go", "build", "-o", p, "github.com/jfillman/clearance/cmd/clearance").CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("building the clearance binary: %v\n%s", err, out)
			return
		}
		bin = p
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return bin
}

// Start runs a core signing tokens with keyFile ("" makes a new key), with extra env beside the defaults. It is
// stopped when the test ends.
func Start(t *testing.T, keyFile string, extra map[string]string) *Core {
	t.Helper()
	bin := binary(t)
	if keyFile == "" {
		keyFile = NewKey(t)
	}
	env := map[string]string{
		"CLEARANCE_PRODUCT_DOMAIN":   "clearancehq.dev",
		"CLEARANCE_VERIFIERS":        Principal,
		"CLEARANCE_PROVIDERS":        `[{"name":"` + Provider + `","version":"1.0.0","principals":["` + Principal + `"]}]`,
		"CLEARANCE_SIGNING_KEY_FILE": keyFile,
		"CLEARANCE_ADMINS":           Admin,
	}
	for k, v := range extra {
		env[k] = v
	}
	home := t.TempDir()
	cmd := exec.Command(bin, "core", "--memory", "--insecure-dev-auth", "--listen", "127.0.0.1:0")
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	addr := make(chan string, 1)
	exited := make(chan struct{})
	var logMu sync.Mutex
	var log []string
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			logMu.Lock()
			log = append(log, sc.Text())
			logMu.Unlock()
			var l map[string]any
			if json.Unmarshal(sc.Bytes(), &l) == nil && l["msg"] == "clearance core serving" {
				if a, ok := l["addr"].(string); ok {
					addr <- a
				}
			}
		}
		_ = cmd.Wait()
		close(exited)
	}()
	var once sync.Once
	c := &Core{KeyFile: keyFile}
	c.stop = func() {
		once.Do(func() {
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-exited:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-exited
			}
		})
	}
	select {
	case a := <-addr:
		c.URL = "http://" + a
		t.Cleanup(c.Stop)
		return c
	case <-exited:
		logMu.Lock()
		defer logMu.Unlock()
		t.Fatalf("the core exited before serving:\n%s", strings.Join(log, "\n"))
	case <-time.After(20 * time.Second):
		c.Stop()
		t.Fatal("the core did not start")
	}
	return nil
}

// NewKey writes a new P-256 signing key (PKCS #8 PEM) and returns its path.
func NewKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(t.TempDir(), "key-*.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(f.Name())
}

// Modes of the proxy.
const (
	Up   int32 = iota // forward
	Down              // drop every connection unanswered: the core is unreachable
	Slow              // hold every request for SlowFor, then drop it: a core that answers too late
)

// Proxy stands between the gate and a core.
type Proxy struct {
	URL     string
	SlowFor time.Duration

	mode   atomic.Int32
	target atomic.Pointer[url.URL]
	seen   atomic.Int64
	drop   atomic.Pointer[func(*http.Request) bool]

	mu       sync.Mutex
	inflight map[*context.CancelFunc]context.CancelFunc
}

// NewProxy forwards to target until told otherwise.
func NewProxy(t *testing.T, target string) *Proxy {
	t.Helper()
	p := &Proxy{SlowFor: time.Second, inflight: map[*context.CancelFunc]context.CancelFunc{}}
	p.Point(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.seen.Add(1)
		if drop := p.drop.Load(); drop != nil && (*drop)(r) {
			panic(http.ErrAbortHandler)
		}
		switch p.mode.Load() {
		case Down:
			panic(http.ErrAbortHandler)
		case Slow:
			select {
			case <-time.After(p.SlowFor):
			case <-r.Context().Done():
			}
			panic(http.ErrAbortHandler)
		}
		// A request in progress when the core goes down or slows is cut too, as a real outage cuts it.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		p.mu.Lock()
		p.inflight[&cancel] = cancel
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			delete(p.inflight, &cancel)
			p.mu.Unlock()
		}()
		rp := httputil.NewSingleHostReverseProxy(p.target.Load())
		rp.ErrorHandler = func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) }
		rp.ServeHTTP(w, r.WithContext(ctx))
	}))
	srv.Config.ErrorLog = nil
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// Point sends what follows to another core.
func (p *Proxy) Point(target string) {
	u, err := url.Parse(target)
	if err != nil {
		panic(err)
	}
	p.target.Store(u)
	p.mu.Lock()
	for _, cancel := range p.inflight {
		cancel()
	}
	p.mu.Unlock()
}

// Set changes the mode.
func (p *Proxy) Set(mode int32) {
	p.mode.Store(mode)
	if mode != Up {
		p.mu.Lock()
		for _, cancel := range p.inflight {
			cancel()
		}
		p.mu.Unlock()
	}
}

// Drop drops the requests f matches, whatever the mode (nil: none): the core unreachable for some calls only.
func (p *Proxy) Drop(f func(*http.Request) bool) {
	if f == nil {
		p.drop.Store(nil)
		return
	}
	p.drop.Store(&f)
}

// Seen is how many requests reached the proxy.
func (p *Proxy) Seen() int64 { return p.seen.Load() }

// Records is the core's chain records whose tool is tool (GET /v1/dev/records), in chain order.
func Records(t *testing.T, base, tool string) []map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/dev/records?limit=10000", nil)
	req.Header.Set("Authorization", "Bearer "+Admin)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var all []map[string]any
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&all) != nil {
		t.Fatalf("dev records: %d", res.StatusCode)
	}
	var out []map[string]any
	for _, r := range all {
		if r["tool"] == tool {
			out = append(out, r)
		}
	}
	return out
}
