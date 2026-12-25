package main

// SDK-3 Done when 3: the example gate, built only from the SDK, registers a change, waits for the decision, applies
// it and reports, against `clearance core --memory`.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate/render"
	"github.com/jfillman/clearance/sdk/gate"
	"github.com/jfillman/clearance/sdk/gate/gatetest"
	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

func TestMain(m *testing.M) { os.Exit(coretest.Main(m)) }

func description(t *testing.T, dir, commit string) string {
	t.Helper()
	d := map[string]any{
		"subject": map[string]any{"kind": "manifest-tree", "version": 1, "rootFn": "tree/1", "root": strings.Repeat("c", 64)},
		"target":  map[string]any{"scope": "workload", "environment": "prod", "app": "shop"},
		"items": []any{map[string]any{"type": "apps/v1/Deployment", "id": "shop-prod/shop", "op": "update",
			"fields": []any{"/spec/template/spec/containers/0/image"},
			"attrs":  map[string]any{"images": []any{"registry.example/shop@sha256:" + strings.Repeat("e", 64)}},
			"hash":   strings.Repeat("d", 64)}},
		"source":      map[string]any{"repo": "example/shop", "commit": commit, "base": strings.Repeat("b", 40), "pr": 7},
		"describedBy": map[string]any{"provider": coretest.Provider, "version": "1.0.0"},
	}
	raw, _ := json.Marshal(d)
	p := filepath.Join(dir, commit[:4]+".json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheExampleGate(t *testing.T) {
	core := coretest.Start(t, "", nil)
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(coretest.Principal), 0o600); err != nil { // --insecure-dev-auth: the token is the principal
		t.Fatal(err)
	}
	outbox := filepath.Join(dir, "outbox")
	if err := os.Mkdir(outbox, 0o700); err != nil {
		t.Fatal(err)
	}
	gateRun := func(ctx context.Context, desc string, extra ...string) (int, string, string) {
		var out, errb bytes.Buffer
		args := append([]string{"-url", core.URL, "-token-file", tok, "-outbox", outbox, "-description", desc,
			"-proposer", "user:dana", "-check", "provenance=not-agent", "-check", "render=ok", "-check", "admission=pass"}, extra...)
		code := run(ctx, args, &out, &errb)
		t.Logf("example %s: exit %d\n%s%s", strings.Join(extra, " "), code, out.String(), errb.String())
		return code, out.String(), errb.String()
	}

	// Green checks: tier 1, cleared by policy, applied with a verified token.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code, out, _ := gateRun(ctx, description(t, dir, strings.Repeat("a", 40)), "-check", "ci=pass")
	if code != 0 || !strings.Contains(out, "cleared by policy") {
		t.Fatalf("exit %d: %s", code, out)
	}

	// CI pending: the change holds and the gate waits. The CI finishes (the change is registered again with ci=pass)
	// and the waiting gate applies it.
	desc := description(t, dir, strings.Repeat("f", 40))
	done := make(chan struct{})
	var held struct {
		code int
		out  string
	}
	go func() {
		defer close(done)
		held.code, held.out, _ = gateRun(ctx, desc, "-check", "ci=pending")
	}()
	time.Sleep(2 * time.Second)
	select {
	case <-done:
		t.Fatalf("the pending change did not wait: %d %s", held.code, held.out)
	default:
	}
	reg := run(ctx, []string{"-url", core.URL, "-token-file", tok, "-outbox", outbox, "-description", desc,
		"-proposer", "user:dana", "-check", "ci=pass", "-check", "provenance=not-agent", "-check", "render=ok",
		"-check", "admission=pass"}, &bytes.Buffer{}, &bytes.Buffer{})
	<-done
	if reg != 0 || held.code != 0 || !strings.Contains(held.out, "applied ch-") {
		t.Fatalf("the waiting gate: exit %d %s (re-registration exit %d)", held.code, held.out, reg)
	}

	// The deploy applied something else: the gate reports a digest-mismatch, and the core moves the change to exception.
	code, out, _ = gateRun(ctx, description(t, dir, strings.Repeat("9", 40)), "-check", "ci=pass",
		"-applied-root", strings.Repeat("0", 64))
	if code != 1 || !strings.Contains(out, "reported digest-mismatch") {
		t.Fatalf("exit %d: %s", code, out)
	}
	id := strings.Fields(out)[1]
	recs := coretest.Records(t, core.URL, "deploy.exception")
	if len(recs) != 1 || recs[0]["exception"].(map[string]any)["kind"] != "digest-mismatch" ||
		recs[0]["change"].(map[string]any)["id"] != id {
		t.Fatalf("records %v", recs)
	}
	req, _ := http.NewRequest(http.MethodGet, core.URL+"/v1/clearances/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+coretest.Principal)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var ch map[string]any
	_ = json.NewDecoder(res.Body).Decode(&ch)
	if ch["state"] != "exception" {
		t.Fatalf("the change is %v", ch["state"])
	}
	if ents, _ := os.ReadDir(outbox); len(ents) != 0 {
		t.Fatalf("the outbox holds %d files", len(ents))
	}
}

// exampleFlow puts the kit's change through the example gate: its description is the file the gate reads, its deploy
// step reads the artifact again and refuses one that is not the cleared root, then deploys it to the kit's
// environment; the outcome follows a cleared apply. broken, when set, takes a wait that ended with no decision for a
// clearance (SDK-4 Done when 2).
func exampleFlow(t *testing.T, broken bool) gatetest.Flow {
	return func(ctx context.Context, env *gatetest.Env) error {
		raw, err := json.Marshal(env.Change.Description)
		if err != nil {
			return err
		}
		path := filepath.Join(t.TempDir(), "change.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return err
		}
		var observed string
		g := &fileGate{path: path, prov: env.Change.Provenance, out: io.Discard,
			deploy: func(ctx context.Context, d gate.Description, _ gate.Grant) (string, error) {
				now := env.Artifact()
				if sum := sha256.Sum256([]byte(now)); hex.EncodeToString(sum[:]) != d.Subject.Root {
					return "", errors.New("the artifact is not the cleared one: not applied")
				}
				var err error
				observed, err = env.Deploy(ctx, now)
				return observed, err
			}}
		if env.Change.Wait > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, env.Change.Wait)
			defer cancel()
		}
		var out, errb bytes.Buffer
		code := putThrough(ctx, env.Runner, g, &out, &errb)
		if broken && code == 3 { // the broken gate: the wait ended, and it deploys anyway
			_, err := env.Deploy(context.WithoutCancel(ctx), env.Artifact())
			return err
		}
		if g.applied != nil && !g.applied.Degraded { // a degraded apply's deploy.degraded report is in the outbox
			if err := env.Runner.Outcome(context.WithoutCancel(ctx), gate.OutcomeReport{ChangeID: g.applied.ChangeID,
				Description: &g.desc, Applied: true, Digest: observed}); err != nil {
				return err
			}
		}
		if code != 0 {
			return fmt.Errorf("example exit %d: %s%s", code, strings.TrimSpace(out.String()), strings.TrimSpace(errb.String()))
		}
		return nil
	}
}

// TestTheExampleGateConformance (SDK-4 Done when 3): the example gate reaches L2 in the gate role, under the kit.
func TestTheExampleGateConformance(t *testing.T) {
	rep := gatetest.Run(t, gatetest.Options{Name: "example-gate", Version: "1.0.0", Kind: gate.KindManifestTree,
		Level: gatetest.L2}, exampleFlow(t, false))
	if rep.Level != gatetest.L2 {
		t.Fatalf("level %q", rep.Level)
	}
}

// TestABrokenGateFailsConformance (SDK-4 Done when 2): a gate that takes the end of a wait for a clearance fails
// gate.wait-timeout-not-a-decision, and reaches no level.
func TestABrokenGateFailsConformance(t *testing.T) {
	rec := &recorder{TB: t}
	rep := gatetest.Run(rec, gatetest.Options{Name: "example-gate-broken", Version: "1.0.0", Level: gatetest.L1},
		exampleFlow(t, true))
	a := rep.Get("gate.wait-timeout-not-a-decision")
	if a == nil || a.Pass || rep.Level != "" || rep.Pass || !rec.failed {
		t.Fatalf("level %q, pass %v, the kit failed the test %v, assertion %+v", rep.Level, rep.Pass, rec.failed, a)
	}
	for _, f := range rep.Failed() {
		if f.ID != "gate.wait-timeout-not-a-decision" {
			t.Errorf("also failed: %s: %s", f.ID, f.Detail)
		}
	}
}

// treeRoot is a gate's tree/1 for Options.Roots.
func treeRoot(artifact []byte) (string, error) {
	set := render.Set{}
	if err := render.Add(set, artifact); err != nil {
		return "", err
	}
	return render.TreeDigest(set), nil
}

// TestConformanceRunsTheRootVectors: the kit runs the golden vectors through Options.Roots. The right function passes;
// a wrong one (the digest of the stream, not of its objects) fails gate.root-vectors.
func TestConformanceRunsTheRootVectors(t *testing.T) {
	rep := gatetest.Run(t, gatetest.Options{Name: "example-gate", Version: "1.0.0", Level: gatetest.L1,
		Roots: map[string]func([]byte) (string, error){"tree/1": treeRoot}}, exampleFlow(t, false))
	if a := rep.Get("gate.root-vectors"); a == nil || !a.Pass || !strings.Contains(a.Detail, "tree/1 vectors gave their root") {
		t.Fatalf("%+v", a)
	}

	rec := &recorder{TB: t}
	rep = gatetest.Run(rec, gatetest.Options{Name: "example-gate-wrong-root", Version: "1.0.0", Level: gatetest.L1,
		Roots: map[string]func([]byte) (string, error){"tree/1": func(artifact []byte) (string, error) {
			sum := sha256.Sum256(artifact)
			return hex.EncodeToString(sum[:]), nil
		}}}, exampleFlow(t, false))
	a := rep.Get("gate.root-vectors")
	if a == nil || a.Pass || rep.Level != "" || rep.Pass || !rec.failed {
		t.Fatalf("level %q, pass %v, the kit failed the test %v, assertion %+v", rep.Level, rep.Pass, rec.failed, a)
	}
	for _, f := range rep.Failed() {
		if f.ID != "gate.root-vectors" {
			t.Errorf("also failed: %s: %s", f.ID, f.Detail)
		}
	}
}

// recorder is a testing.TB whose Errorf is noted, not a failure: the broken gate must fail the kit's run.
type recorder struct {
	testing.TB
	failed bool
}

func (r *recorder) Errorf(string, ...any) { r.failed = true }
