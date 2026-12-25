package main

// `clearance gate release` compares the target too: the app, environment, cluster and repository the core answers for
// the change are the ones described now.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/core"
)

// The helm example's target, as newGateCLI describes it.
const helmTarget = "infra on cluster-a/prod from example/app"

func (gt *gateTrust) held(t *testing.T, args ...string) string {
	t.Helper()
	code, out, stderr := gt.hold(t, args...)
	if code != exitCleared {
		t.Fatalf("hold %v: exit %d\n%s\n%s", args, code, out, stderr)
	}
	return strings.Fields(out)[0]
}

// refusedTarget is a release refused for its target: exit 1 and one line with both targets.
func refusedTarget(t *testing.T, code int, out, stderr, id, cleared, now string) {
	t.Helper()
	if code != exitDenied || strings.Contains(out, " released") ||
		!strings.Contains(stderr, "clearance gate release: "+id+" is for "+cleared+", not "+now+": do not apply\n") {
		t.Fatalf("exit %d, want a refusal of %s as %s\n%s\n%s", code, cleared, now, out, stderr)
	}
}

// answering is a proxy in front of the core that sets members of the answers to GET /v1/clearances/{id}; nil removes one.
func answering(t *testing.T, core string, set map[string]any) string {
	t.Helper()
	u, err := url.Parse(core)
	if err != nil {
		t.Fatal(err)
	}
	p := httputil.NewSingleHostReverseProxy(u)
	p.ModifyResponse = func(r *http.Response) error {
		if r.Request.Method != http.MethodGet || !strings.HasPrefix(r.Request.URL.Path, "/v1/clearances/") || r.StatusCode != http.StatusOK {
			return nil
		}
		var m map[string]any
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return err
		}
		for k, v := range set {
			if m[k] = v; v == nil {
				delete(m, k)
			}
		}
		b, err := json.Marshal(m)
		if err != nil {
			return err
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		r.Header.Set("Content-Length", strconv.Itoa(len(b)))
		return nil
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv.URL
}

// A change held for one target is not released for another, on a core with no signing key, one that signs, and with a
// pinned key. Nothing is written in --dir.
func TestGateReleaseComparesTheTarget(t *testing.T) {
	priv, pub, _ := keyPair(t)
	for _, core := range []struct {
		name, key string
		trust     []string
	}{{"no signing key", "", nil}, {"token", priv, nil}, {"pinned", priv, []string{"--trusted-key-file", pub}}} {
		t.Run(core.name, func(t *testing.T) {
			gt := newGateTrust(t, core.key)
			id := gt.held(t, core.trust...)
			kept := filepath.Join(gt.g.dir, ".clearance-gate", "changes", id+".json")
			before, err := os.ReadFile(kept)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct{ flag, value, now string }{
				{"--env", "staging", "infra on cluster-a/staging from example/app"},
				{"--scope", "cluster-b", "infra on cluster-b/prod from example/app"},
				{"--app", "billing", "billing on cluster-a/prod from example/app"},
				{"--repo", "example/other", "infra on cluster-a/prod from example/other"},
				// Letter case: the cluster is compared exactly.
				{"--scope", "Cluster-A", "infra on Cluster-A/prod from example/app"},
			} {
				code, out, stderr := gt.release(t, id, append([]string{c.flag, c.value}, core.trust...)...)
				refusedTarget(t, code, out, stderr, id, helmTarget, c.now)
				if after, err := os.ReadFile(kept); err != nil || !bytes.Equal(before, after) {
					t.Fatalf("%s %s: release rewrote %s (%v)", c.flag, c.value, kept, err)
				}
			}
			// The same target is released: the gate lowers the environment, and the repository is compared without case.
			for _, args := range [][]string{nil, {"--env", "PROD"}, {"--repo", "Example/App"}} {
				if code, out, stderr := gt.release(t, id, append(args, core.trust...)...); code != exitCleared || !strings.Contains(out, " released") {
					t.Fatalf("release %v: exit %d\n%s\n%s", args, code, out, stderr)
				}
			}
		})
	}
}

// What the core answers decides: another value, another case, an empty member and a missing one refuse; only the
// repository is compared without case.
func TestGateReleaseReadsTheTargetFromTheAnswer(t *testing.T) {
	base := startGateCoreWithKey(t, "")
	gt := &gateTrust{g: newGateCLI(t, base, "helm"), deps: gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1))}}
	id := gt.held(t)
	for _, c := range []struct {
		field   string
		value   any
		cleared string // "" is released
	}{
		{"env", "Prod", "infra on cluster-a/Prod from example/app"},
		{"cluster", "Cluster-A", "infra on Cluster-A/prod from example/app"},
		{"app", "Infra", "Infra on cluster-a/prod from example/app"},
		{"env", "", "infra on cluster-a/(none) from example/app"},
		{"env", nil, "infra on cluster-a/(none) from example/app"},
		{"cluster", "cluster-b", "infra on cluster-b/prod from example/app"},
		{"cluster", "", "infra on (none)/prod from example/app"},
		{"cluster", nil, "infra on (none)/prod from example/app"},
		{"app", "", "(none) on cluster-a/prod from example/app"},
		{"app", nil, "(none) on cluster-a/prod from example/app"},
		{"repo", "", "infra on cluster-a/prod from (none)"},
		{"repo", nil, "infra on cluster-a/prod from (none)"},
		{"repo", "Example/APP", ""},
	} {
		code, out, stderr := gt.release(t, id, "--url", answering(t, base, map[string]any{c.field: c.value}))
		if c.cleared != "" {
			refusedTarget(t, code, out, stderr, id, c.cleared, helmTarget)
		} else if code != exitCleared {
			t.Fatalf("%s %v: exit %d\n%s\n%s", c.field, c.value, code, out, stderr)
		}
	}
}

// A core with a signing key answers no token for a change past its horizon (7 days after it was cleared), and the change
// is still cleared: another target is refused there too, and the cleared one is released.
func TestGateReleaseComparesTheTargetPastTheHorizon(t *testing.T) {
	priv, _, _ := keyPair(t)
	gateCoreEnv(t, priv, nil)
	t.Setenv("CLEARANCE_VERIFIERS", tfRunner)
	cfg, err := core.FromEnv(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Memory, cfg.Auth = true, core.DevAuthenticator()
	var later atomic.Int64
	c, err := core.Build(context.Background(), cfg, func() time.Time { return time.Now().Add(time.Duration(later.Load())) },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	srv := httptest.NewServer(c.Server.Handler())
	t.Cleanup(srv.Close)

	gt := &gateTrust{g: newGateCLI(t, srv.URL, "helm"), deps: gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1))}}
	id := gt.held(t)
	if a := clearanceOf(t, srv.URL, id); a.Token == nil {
		t.Fatal("the core signs no token: the horizon is not what this test reads")
	}
	later.Store(int64(8 * 24 * time.Hour))
	if a := clearanceOf(t, srv.URL, id); a.State != "cleared" || a.Token != nil {
		t.Fatalf("past the horizon: state %s, token %v", a.State, a.Token != nil)
	}
	code, out, stderr := gt.release(t, id, "--env", "staging")
	refusedTarget(t, code, out, stderr, id, helmTarget, "infra on cluster-a/staging from example/app")
	if code, out, stderr := gt.release(t, id); code != exitCleared || !strings.Contains(stderr, "the core issued no live clearance token for "+id+":") {
		t.Fatalf("release past the horizon: exit %d\n%s\n%s", code, out, stderr)
	}
}

// release in a job without the description hold kept: the target is still compared, and the same one is released.
func TestGateReleaseComparesTheTargetWithoutTheKeptDescription(t *testing.T) {
	gt := newGateTrust(t, "")
	id := gt.held(t)
	dir := t.TempDir()
	kept := filepath.Join(dir, "changes", id+".json")
	code, out, stderr := gt.release(t, id, "--dir", dir, "--env", "staging")
	refusedTarget(t, code, out, stderr, id, helmTarget, "infra on cluster-a/staging from example/app")
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Fatalf("a refused release kept a description: %v", err)
	}
	if code, out, stderr := gt.release(t, id, "--dir", dir); code != exitCleared {
		t.Fatalf("release in an empty directory: exit %d\n%s\n%s", code, out, stderr)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("release did not keep the description: %v", err)
	}
}

// run starts the apply only when the core's answer is for the target described.
func TestGateRunComparesTheTarget(t *testing.T) {
	base := startGateCoreWithKey(t, "")
	gt := newGateTrust(t, "")
	gt.g = newGateCLI(t, base, "helm")
	code, out, stderr := gt.apply(t, "--url", answering(t, base, map[string]any{"env": "staging"}))
	refusedTarget(t, code, out, stderr, strings.Fields(out)[0], "infra on cluster-a/staging from example/app", helmTarget)
	if gt.ran != 0 {
		t.Fatalf("run started the apply %d times", gt.ran)
	}
	if code, out, stderr := gt.apply(t, "--env", "staging"); code != exitCleared || gt.ran != 1 {
		t.Fatalf("run: exit %d, %d applies\n%s\n%s", code, gt.ran, out, stderr)
	}
}

// A manifest tree described without a pull request is answered with the change that cleared the same tree on its pull
// request: another commit, the same target, so it is released.
func TestGateReleaseOfATreeClearedOnItsPullRequest(t *testing.T) {
	gt := newGateTrust(t, "")
	cfg := filepath.Join(gt.g.dir, "gate.yaml")
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("name: com.example.helm-release"), []byte("name: manifest-tree"), 1)
	raw = bytes.Replace(raw, []byte("type: entry.kind"), []byte("type: entry.apiVersion + '/' + entry.kind\n    fields: \"['/metadata/labels/team']\""), 1)
	if err := os.WriteFile(cfg, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	checks := []string{"--check", "render=ok", "--check", "admission=pass", "--no-wait"}
	id := gt.held(t, append(checks, "--pr", "7")...)
	merged := []string{"--pr", "0", "--head", strings.Repeat("d", 40)}
	if got := gt.held(t, append(checks, merged...)...); got != id {
		t.Fatalf("the merge commit is %s, not the cleared %s", got, id)
	}
	if code, out, stderr := gt.release(t, id, merged...); code != exitCleared {
		t.Fatalf("release of the merge commit: exit %d\n%s\n%s", code, out, stderr)
	}
}
