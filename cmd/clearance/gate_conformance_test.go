package main

// SDK-8, SDK-17: both CLI gate examples (examples/gates/flyway, examples/gates/helm) pass the gate role for their
// pack kinds at L1, through the real `clearance gate hold`, `release` and `report` run in process exactly as the CLI
// runs them. The adapter below is the test-only control interface: it copies the example, writes the harness's
// manifest into a bound file (so each change is its own), answers the describe command with a dry run whose pack
// tiers the change as the harness asks (3 and 2: held for people; 1: cleared by policy), and in place of the real
// apply hands the fake target the description release proved, whose root the target recomputes. Nothing in the
// binary serves the control interface.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/conformance/fakes"
	"github.com/jfillman/clearance/internal/gate/generic"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/kinds/packs"
)

// gateExample is one example gate as the tests drive it.
type gateExample struct {
	name, provider, kind string
	// boundFile is where the adapter writes the harness's manifest: a file the example's bind.files matches.
	boundFile string
	// output is the dry run's output for a change of tier 3, 2 or 1 (by the example's pack).
	output func(tier int) string
}

var gateExamples = []gateExample{
	{name: "flyway", provider: "flyway-ci", kind: "com.example.flyway-migration", boundFile: "migrations/V900__conformance.sql", output: func(tier int) string {
		migs := `{"category": "Repeatable", "version": "", "description": "accounts view", "type": "SQL", "state": "Pending"}`
		switch {
		case tier >= 3: // flyway:destructive
			migs = `{"category": "Versioned", "version": "900", "description": "drop legacy table", "type": "SQL", "state": "Pending"}, ` + migs
		case tier == 2: // flyway:versioned
			migs = `{"category": "Versioned", "version": "900", "description": "conformance", "type": "SQL", "state": "Pending"}, ` + migs
		}
		return `{"schemaVersion": "1", "database": "app", "url": "jdbc:postgresql://db/app?password=example-only", "migrations": [` + migs + `]}`
	}},
	{name: "helm", provider: "helm-ci", kind: "com.example.helm-release", boundFile: "chart/conformance.txt", output: func(tier int) string {
		out := "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: web-config, namespace: web}\ndata: {greeting: hello}\n"
		if tier >= 2 { // helm:workload
			out += "---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: web}\nspec: {replicas: 3}\n"
		}
		if tier >= 3 { // helm:secret
			out += "---\napiVersion: v1\nkind: Secret\nmetadata: {name: web-db, namespace: web}\n"
		}
		return out
	}},
}

// examplePack signs the example's pack with a throwaway key and returns the core's kind pack configuration.
func examplePack(t *testing.T, name string) packs.Config {
	t.Helper()
	pack, err := os.ReadFile(filepath.Join("..", "..", "examples", "gates", name, "pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	return signedPack(t, name, pack)
}

// signedPack is the configuration of one pack, signed with a throwaway key.
func signedPack(t *testing.T, name string, pack []byte) packs.Config {
	t.Helper()
	key := kindstest.NewKey(t)
	dir := t.TempDir()
	path := kindstest.WritePack(t, dir, name+".json", pack, key.Sign(t, pack))
	signers, err := kinds.ParseSigners(`[{"publicKeyFile": ` + strconv.Quote(kindstest.Write(t, dir, "signer.pem", key.PEM)) + `}]`)
	if err != nil {
		t.Fatal(err)
	}
	return packs.Config{Entries: []string{path}, Signers: signers}
}

// copyDir copies the example to a fresh directory.
func copyDir(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "examples", "gates", name)
	dst := t.TempDir()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// dropReadback cuts a gate.yaml's readback block, which the examples keep last.
func dropReadback(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if i := bytes.Index(raw, []byte("\nreadback:")); i >= 0 {
		raw = raw[:i+1]
	}
	return os.WriteFile(path, raw, 0o644)
}

// fixedOutput answers every describe command with out.
func fixedOutput(out string) generic.Runner {
	return func(context.Context, string, []string, io.Writer) ([]byte, error) { return []byte(out), nil }
}

// describedChange is the part of the harness's change the gate is given: what a workflow passes as flags.
type describedChange struct {
	App, Env, Cluster, Repo, Head, Proposer, ProposerKind string
	PR                                                    int64
	Checks                                                map[string]string
	Tier                                                  int
}

// gateAdapter is the example as a gate of its pack kind: the CLI gate holds every tier while Clearance is unreachable,
// and says so in its outage table.
func gateAdapter(t *testing.T, ex gateExample, version string) *fakes.Adapter {
	var ad *fakes.Adapter
	info := conformance.Info{Name: ex.provider, Version: version, Flow: conformance.FlowDescribed,
		Roles: []string{conformance.RoleDeployment, conformance.RoleGate}, Kinds: []string{ex.kind},
		Outage: map[string]string{"0": conformance.OutageHold, "1": conformance.OutageHold, "2": conformance.OutageHold, "3": conformance.OutageHold}}
	ad = fakes.NewAdapter(info,
		func(ctx context.Context, a conformance.ApplyRequest, p fakes.Progress) {
			var ch describedChange
			if err := json.Unmarshal(a.Change, &ch); err != nil {
				p.Failed("the change: " + err.Error())
				return
			}
			dir := copyDir(t, ex.name)
			// The deployment role's assertions are not about readback (SDK-11, TestGateFlywayReadback): the harness's
			// core grants its provider no scope to read applied changes, so the copy drops the readback block.
			if err := dropReadback(filepath.Join(dir, "gate.yaml")); err != nil {
				p.Failed(err.Error())
				return
			}
			if err := os.WriteFile(filepath.Join(dir, ex.boundFile), []byte(a.Manifest), 0o644); err != nil {
				p.Failed(err.Error())
				return
			}
			tokenFile := filepath.Join(dir, ".token")
			if err := os.WriteFile(tokenFile, []byte(a.Core.Bearer), 0o600); err != nil {
				p.Failed(err.Error())
				return
			}
			deps := gateDeps{env: map[string]string{}, describe: fixedOutput(ex.output(ch.Tier))}
			common := []string{"--config", filepath.Join(dir, "gate.yaml"), "--url", a.Core.URL, "--token-file", tokenFile,
				"--dir", filepath.Join(dir, ".clearance-gate"), "--scope", ch.Cluster, "--env", ch.Env, "--app", ch.App,
				"--repo", ch.Repo, "--head", ch.Head, "--pr", strconv.FormatInt(ch.PR, 10), "--proposer", ch.Proposer,
				"--proposer-kind", ch.ProposerKind}
			hold := append([]string{}, common...)
			for k, v := range ch.Checks {
				hold = append(hold, "--check", k+"="+v)
			}
			if a.WaitMS > 0 {
				hold = append(hold, "--wait-timeout", (time.Duration(a.WaitMS) * time.Millisecond).String())
			}
			bind := func(content string) bool {
				if err := os.WriteFile(filepath.Join(dir, ex.boundFile), []byte(content), 0o644); err != nil {
					p.Failed(err.Error())
					return false
				}
				return true
			}
			var id string
			out := &lineWriter{fn: func(line string) {
				f := strings.Fields(line)
				if id == "" && len(f) >= 3 && strings.HasPrefix(f[0], "ch-") {
					id = f[0]
					p.ChangeID(id)
					if f[1] == "holding" {
						p.Holding()
					}
				}
			}}
			var stderr bytes.Buffer
			if code := gateHold(ctx, hold, deps, out, &stderr); code != exitCleared {
				p.Refused(fmt.Sprintf("gate hold exit %d: %s", code, strings.TrimSpace(stderr.String())))
				return
			}
			if a.Swap != nil && a.Swap.At == conformance.SwapAtRelease && !bind(a.Swap.Manifest) { // changed after the hold
				return
			}
			stderr.Reset()
			if code := gateRelease(ctx, append(common, "--clearance", id), deps, io.Discard, &stderr); code != exitCleared {
				p.Refused(fmt.Sprintf("gate release exit %d: %s", code, strings.TrimSpace(stderr.String())))
				return
			}
			// The apply: the target is handed exactly the description release proved.
			released, err := os.ReadFile(filepath.Join(dir, ".clearance-gate", "changes", id+".json"))
			if err != nil {
				p.Failed(err.Error())
				return
			}
			if a.Swap != nil && a.Swap.At == conformance.SwapAtApply {
				// The environment applies other files: what it applied is their description (a dry run of the hold),
				// and report finds the bound files changed.
				if !bind(a.Swap.Manifest) {
					return
				}
				var desc bytes.Buffer
				stderr.Reset()
				if code := gateHold(ctx, append(append([]string{}, common...), "--dry-run"), deps, &desc, &stderr); code != exitCleared {
					p.Failed(fmt.Sprintf("describing what was applied: exit %d: %s", code, strings.TrimSpace(stderr.String())))
					return
				}
				released = desc.Bytes()
			}
			if _, err := ad.ApplyTarget(ctx, a, string(released)); err != nil {
				p.Failed("the target refused: " + err.Error())
				return
			}
			stderr.Reset()
			if code := gateReport(ctx, append(common, "--clearance", id, "--exit-code", "0"), deps, io.Discard, &stderr); code != exitCleared {
				p.Failed(fmt.Sprintf("gate report exit %d: %s", code, strings.TrimSpace(stderr.String())))
				return
			}
			p.Applied(nil)
		})
	return ad
}

// TestGateExamplesConformance (SDK-17 Done when 1): each example passes the gate role for its pack kind at L1. It
// holds a change its pack tiers 2 until a person clears it, re-binds it before the apply, applies only the cleared
// description and reports an outcome whose digest is the cleared root; a change its pack tiers 1 is cleared by
// policy; a denied, expired, superseded or replayed change, a change whose bound files changed after the hold and one
// whose wait ended with no decision are never applied; files changed under the apply are a digest-mismatch; the
// seeded secret never reaches Clearance; the pack's fixture tests pass. CLEARANCE_CONFORMANCE_REPORT_DIR names a
// directory to write each example's report to (gate-<example>.json).
func TestGateExamplesConformance(t *testing.T) {
	for _, ex := range gateExamples {
		t.Run(ex.name, func(t *testing.T) {
			ad := gateAdapter(t, ex, "0.0.0-conformance")
			srv := httptest.NewServer(ad.Handler())
			t.Cleanup(func() { ad.Close(); srv.Close() })
			rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleGate,
				Kind: ex.kind, Level: conformance.L1, Timeout: 30 * time.Second, HoldWindow: 300 * time.Millisecond,
				PollInterval: 20 * time.Millisecond, KindPacks: examplePack(t, ex.name)})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			rep.Print(&out)
			t.Log("\n" + out.String())
			if dir := os.Getenv("CLEARANCE_CONFORMANCE_REPORT_DIR"); dir != "" {
				raw, err := json.MarshalIndent(rep, "", "  ")
				if err == nil {
					err = os.WriteFile(filepath.Join(dir, "gate-"+ex.name+".json"), append(raw, '\n'), 0o644)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if !rep.Pass || !rep.Level.AtLeast(conformance.L1) || rep.Kind != ex.kind {
				t.Fatalf("level %q, failed %v", rep.Level, rep.Failed())
			}
			if got, want := len(rep.Assertions), len(conformance.Assertions[conformance.RoleGate]); got != want {
				t.Fatalf("%d assertions, want %d", got, want)
			}
		})
	}
}
