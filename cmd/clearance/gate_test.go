package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/schemas"
)

// startGateCore runs `clearance core --memory` with both example packs loaded (signed with a throwaway key), the
// two example gates registered as providers of the test's runner principal, and a token signing key, so the gate
// verifies every clearance token.
func startGateCore(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	keyFile := filepath.Join(t.TempDir(), "signing.pem")
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	t.Setenv("CLEARANCE_SIGNING_KEY_FILE", keyFile)
	var entries []string
	var signers []map[string]string
	for _, ex := range gateExamples {
		cfg := examplePack(t, ex.name)
		entries = append(entries, cfg.Entries...)
		signers = append(signers, map[string]string{"publicKeyFile": filepath.Join(filepath.Dir(cfg.Entries[0]), "signer.pem")})
	}
	sj, _ := json.Marshal(signers)
	t.Setenv("CLEARANCE_KIND_PACKS", strings.Join(entries, ","))
	t.Setenv("CLEARANCE_KIND_SIGNERS", string(sj))
	t.Setenv("CLEARANCE_PROVIDERS", `[{"name": "flyway-ci", "version": "1.0.0", "principals": ["`+tfRunner+`"]},
		{"name": "helm-ci", "version": "1.0.0", "principals": ["`+tfRunner+`"]}]`)
	return startCore(t)
}

// gateCLI is one example gate's directory and the flags every command takes.
type gateCLI struct {
	dir    string
	common []string
}

func newGateCLI(t *testing.T, base, example string) gateCLI {
	t.Helper()
	dir := copyDir(t, example)
	tok := filepath.Join(dir, ".token")
	os.WriteFile(tok, []byte(tfRunner), 0o600) // --insecure-dev-auth: the token is the principal
	return gateCLI{dir: dir, common: []string{"--config", filepath.Join(dir, "gate.yaml"), "--url", base, "--token-file", tok,
		"--dir", filepath.Join(dir, ".clearance-gate"), "--repo", "example/app", "--head", strings.Repeat("b", 40),
		"--proposer", "user:dana", "--app", "infra"}}
}

func (g gateCLI) run(t *testing.T, cmd func(context.Context, []string, gateDeps, io.Writer, io.Writer) int, deps gateDeps, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	code := cmd(context.Background(), append(append([]string{}, g.common...), args...), deps, &o, &e)
	return code, o.String(), e.String()
}

var greenChecks = []string{"--check", "ci=pass", "--check", "provenance=not-agent"}

// SDK-8 Done when 2: a bound file edited between hold and release is refused, exit 1; the outcome of an apply of the
// edited files is a mismatch, recorded as a digest-mismatch exception, exit 1.
func TestGateReleaseRefusesABoundFileEditedAfterTheHold(t *testing.T) {
	base := startGateCore(t)
	g := newGateCLI(t, base, "helm")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1))}
	code, out, stderr := g.run(t, gateHold, deps, greenChecks...)
	if code != exitCleared || !strings.Contains(out, " cleared tier 1") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := g.run(t, gateRelease, deps, "--clearance", id); code != exitCleared || strings.Contains(stderr, "no clearance token") {
		t.Fatalf("release of the cleared change (its token verified): exit %d\n%s\n%s", code, out, stderr)
	}

	values := filepath.Join(g.dir, "values-prod.yaml")
	orig, _ := os.ReadFile(values)
	os.WriteFile(values, []byte("replicas: 30\n"), 0o644)
	code, _, stderr = g.run(t, gateRelease, deps, "--clearance", id)
	if code != exitDenied || !strings.Contains(stderr, "the bound files changed since the hold") || !strings.Contains(stderr, "do not apply") {
		t.Fatalf("release after an edit: exit %d\n%s", code, stderr)
	}
	code, out, stderr = g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "0")
	if code != exitDenied || !strings.Contains(out, "matched=false") || !strings.Contains(stderr, "digest-mismatch") {
		t.Fatalf("report of the edited files: exit %d\n%s\n%s", code, out, stderr)
	}
	ans := clearanceOf(t, base, id)
	if ans.Outcome == nil || ans.Outcome.Matched || ans.State == "cleared" {
		t.Fatalf("the core's view after the mismatch: state %s outcome %+v", ans.State, ans.Outcome)
	}
	os.WriteFile(values, orig, 0o644)
	if code, _, _ := g.run(t, gateRelease, deps, "--clearance", id); code != exitDenied {
		t.Fatalf("release after a digest mismatch: exit %d", code)
	}
}

// A bound file deleted after the hold (by the apply or by tampering) is a mismatch, never nothing: report still
// posts the outcome and records a digest-mismatch exception, then exits 1 as the mismatch path does.
func TestGateReportRecordsADeletedBoundFileAsAMismatch(t *testing.T) {
	base := startGateCore(t)
	g := newGateCLI(t, base, "helm")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1))}
	code, out, stderr := g.run(t, gateHold, deps, greenChecks...)
	if code != exitCleared {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := g.run(t, gateRelease, deps, "--clearance", id); code != exitCleared {
		t.Fatalf("release: exit %d\n%s\n%s", code, out, stderr)
	}
	if err := os.Remove(filepath.Join(g.dir, "values-prod.yaml")); err != nil {
		t.Fatal(err)
	}
	code, out, stderr = g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "0")
	if code != exitDenied || !strings.Contains(out, "outcome recorded") || !strings.Contains(out, "matched=false") ||
		!strings.Contains(stderr, "values-prod.yaml matches no file") || !strings.Contains(stderr, "digest-mismatch") {
		t.Fatalf("report after a bound file was deleted: exit %d\n%s\n%s", code, out, stderr)
	}
	ans := clearanceOf(t, base, id)
	if ans.Outcome == nil || ans.Outcome.Matched || ans.State == "cleared" {
		t.Fatalf("the core's view after the deleted file: state %s outcome %+v", ans.State, ans.Outcome)
	}
}

// The deploy.outcome bodies the CLI gate sends, one from `report` (mode steps) and one from `run`, validate against
// the evidence schema's outcome object, which declares mode and exit_code (revision 13): a mode outside the enum or
// an exit_code that is not an integer is refused, so the declaration is what the records are held to.
func TestGateOutcomeRecordsValidateAgainstTheEvidenceSchema(t *testing.T) {
	base := startGateCore(t)
	var rec recorder
	proxy := rec.start(t, base)
	g := newGateCLI(t, proxy, "helm")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1)),
		apply: func(context.Context, []string, io.Writer) (int, string, error) { return 4, "", nil }}
	code, out, stderr := g.run(t, gateHold, deps, greenChecks...)
	if code != exitCleared {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "0"); code != exitCleared {
		t.Fatalf("report: exit %d\n%s\n%s", code, out, stderr)
	}
	g2 := newGateCLI(t, proxy, "helm")
	os.WriteFile(filepath.Join(g2.dir, "chart", "run.txt"), []byte("its own change"), 0o644)
	if code, out, stderr := g2.run(t, gateRun, deps, append(greenChecks, "--", "helm", "upgrade")...); code != exitDenied {
		t.Fatalf("run: exit %d\n%s\n%s", code, out, stderr)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.EvidenceV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("urn:evidence", doc); err != nil {
		t.Fatal(err)
	}
	outcome, err := c.Compile("urn:evidence#/properties/outcome")
	if err != nil {
		t.Fatal(err)
	}
	validate := func(raw []byte) error {
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return outcome.Validate(v)
	}
	modes := map[string]float64{}
	rec.mu.Lock()
	bodies := slices.Clone(rec.bodies)
	rec.mu.Unlock()
	for _, b := range bodies {
		post, ok := strings.CutPrefix(b, "POST /v1/records ")
		if !ok {
			continue
		}
		var r struct {
			Kind   string `json:"kind"`
			Record struct {
				Outcome json.RawMessage `json:"outcome"`
			} `json:"record"`
		}
		if err := json.Unmarshal([]byte(post), &r); err != nil || r.Kind != "deploy.outcome" {
			continue
		}
		if err := validate(r.Record.Outcome); err != nil {
			t.Errorf("a deploy.outcome's outcome does not validate: %v\n%s", err, r.Record.Outcome)
		}
		var o map[string]any
		json.Unmarshal(r.Record.Outcome, &o)
		mode, _ := o["mode"].(string)
		ec, ok := o["exit_code"].(float64)
		if !ok {
			t.Errorf("a deploy.outcome without a numeric exit_code: %s", r.Record.Outcome)
		}
		modes[mode] = ec
	}
	if len(modes) != 2 || modes["steps"] != 0 || modes["run"] != 4 {
		t.Fatalf("the gate's deploy.outcome bodies by mode (exit_code): %v\n%s", modes, strings.Join(bodies, "\n"))
	}
	for _, bad := range []string{`{"applied": true, "mode": "later"}`, `{"applied": true, "exit_code": "0"}`, `{"applied": true, "exit_code": 1.5}`} {
		if validate([]byte(bad)) == nil {
			t.Errorf("the schema accepts %s: mode and exit_code are not declared", bad)
		}
	}
}

// recorder is a reverse proxy in front of the core that keeps every request body.
type recorder struct {
	mu     sync.Mutex
	bodies []string
}

func (r *recorder) start(t *testing.T, target string) string {
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	p := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.bodies = append(r.bodies, req.Method+" "+req.URL.Path+" "+string(b))
		r.mu.Unlock()
		req.Body = io.NopCloser(bytes.NewReader(b))
		p.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// SDK-8 Done when 3: a secret seeded in the dry run's output never appears in what the gate sends (every request
// body, captured), nor in what it prints or keeps on disk.
func TestGateNeverSendsASecretFromTheDryRun(t *testing.T) {
	const secret = "s3cr3t-seeded-7f1c"
	base := startGateCore(t)
	rec := &recorder{}
	g := newGateCLI(t, rec.start(t, base), "flyway")
	output := strings.Replace(gateExamples[0].output(2), "example-only", secret, 1)
	if !strings.Contains(output, secret) {
		t.Fatal("the fixture carries no secret")
	}
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(output)}
	code, out, stderr := g.run(t, gateHold, deps, "--no-wait")
	if code != exitHolding || !strings.Contains(out, " holding tier 2") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	_, dry, _ := g.run(t, gateHold, deps, "--dry-run")
	_, rout, rerr := g.run(t, gateRelease, deps, "--clearance", id) // refused: holding, not cleared
	_, pout, perr := g.run(t, gateReport, deps, "--clearance", id, "--exit-code", "1")
	rec.mu.Lock()
	bodies := strings.Join(rec.bodies, "\n")
	rec.mu.Unlock()
	if !strings.Contains(bodies, `"description":`) || !strings.Contains(bodies, "deploy.outcome") {
		t.Fatalf("the capture missed the registration or the outcome:\n%s", bodies)
	}
	var disk strings.Builder
	filepath.Walk(filepath.Join(g.dir, ".clearance-gate"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			disk.Write(b)
		}
		return nil
	})
	for what, s := range map[string]string{"a request body": bodies, "hold's output": out + stderr, "the dry run": dry,
		"release's output": rout + rerr, "report's output": pout + perr, "the gate's directory": disk.String()} {
		if strings.Contains(s, secret) || strings.Contains(s, "jdbc:") {
			t.Errorf("%s carries the secret:\n%s", what, s)
		}
	}
}

// SDK-8 Done when 4: `run` with a failing apply reports applied: false (mode run) and exits 1; a passing apply
// reports applied: true and exits 0.
func TestGateRunReportsAFailedApply(t *testing.T) {
	base := startGateCore(t)
	for _, c := range []struct {
		exit    int
		code    int
		applied bool
	}{{4, exitDenied, false}, {0, exitCleared, true}} {
		g := newGateCLI(t, base, "helm")
		os.WriteFile(filepath.Join(g.dir, "chart", "run.txt"), []byte(strings.Repeat("x", c.exit+1)), 0o644) // its own change
		var ran []string
		deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1)),
			apply: func(_ context.Context, argv []string, out io.Writer) (int, string, error) {
				ran = argv
				io.WriteString(out, "applying\n")
				return c.exit, "applying\n", nil
			}}
		code, out, stderr := g.run(t, gateRun, deps, append(greenChecks, "--", "helm", "upgrade", "--install", "web", "./chart")...)
		if code != c.code || !strings.Contains(out, "mode run") || len(ran) != 5 || ran[0] != "helm" {
			t.Fatalf("apply exit %d: run exit %d (ran %v)\n%s\n%s", c.exit, code, ran, out, stderr)
		}
		id := strings.Fields(out)[0]
		ans := clearanceOf(t, base, id)
		if ans.Outcome == nil || ans.Outcome.Applied != c.applied || !ans.Outcome.Matched {
			t.Fatalf("apply exit %d: the change's outcome %+v", c.exit, ans.Outcome)
		}
	}
	// No apply after the --: usage.
	g := newGateCLI(t, base, "helm")
	if code, _, _ := g.run(t, gateRun, gateDeps{env: map[string]string{}}); code != exitUsage {
		t.Fatalf("run with no apply: exit %d", code)
	}
	// A describe step that fails refuses (exit 1), not usage.
	failing := gateDeps{env: map[string]string{}, describe: func(context.Context, string, []string, io.Writer) ([]byte, error) {
		return nil, errors.New("helm template: exit status 1")
	}}
	if code, _, stderr := g.run(t, gateHold, failing, greenChecks...); code != exitDenied || !strings.Contains(stderr, "exit status 1") {
		t.Fatalf("hold with a failing describe: exit %d\n%s", code, stderr)
	}
}

func clearanceOf(t *testing.T, base, id string) *client.ClearanceAnswer {
	t.Helper()
	c, err := client.New(client.Options{BaseURL: base, Token: client.StaticToken(tfRunner)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Clearance(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// SDK-10: the hold sends the gate's applyPath, and the core's finding is printed. Done when 2 (negative): where the
// target requires a verified apply path, a tier 2 hold whose gate declares none is refused, exit 1.
func TestGateHoldSendsTheApplyPath(t *testing.T) {
	base := startGateCore(t)
	rec := &recorder{}
	g := newGateCLI(t, rec.start(t, base), "flyway")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[0].output(2))}
	code, out, stderr := g.run(t, gateHold, deps, "--no-wait")
	if code != exitHolding || !strings.Contains(out, "apply path none: none (") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	rec.mu.Lock()
	bodies := strings.Join(rec.bodies, "\n")
	rec.mu.Unlock()
	if !strings.Contains(bodies, `"applyPath":"none"`) {
		t.Fatalf("the registration does not carry applyPath:\n%s", bodies)
	}
}

func TestGateHoldIsRefusedWhereAVerifiedApplyPathIsRequired(t *testing.T) {
	t.Setenv("CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH", "*/*")
	base := startGateCore(t)
	g := newGateCLI(t, base, "flyway")
	deps := gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[0].output(2))}
	code, out, stderr := g.run(t, gateHold, deps, "--no-wait")
	if code != exitDenied || !strings.Contains(stderr, "DG-APPLY-PATH") || !strings.Contains(stderr, "applyPath: none") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
}
