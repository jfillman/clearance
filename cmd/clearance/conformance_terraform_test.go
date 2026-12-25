package main

// G-TF-7: the Terraform gate passes the provider conformance suite (docs/provider-protocol.md). The adapter below is
// the test-only control interface in front of the real `clearance hold`, `release` and `report` (holdMain, releaseMain
// and reportMain, run in process exactly as the CLI runs them): a fake workspace whose `terraform show -json` is
// conformance.PlanJSON, a saved plan file that is the manifest the harness names, and the harness's fake target in
// place of `terraform apply`. Nothing in the binary serves the control interface.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/conformance/fakes"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/tfplan"
	"github.com/jfillman/clearance/schemas"
)

// lineWriter calls fn for each line written to it.
type lineWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	fn  func(line string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		line, err := w.buf.ReadString('\n')
		if err != nil {
			w.buf.WriteString(line)
			return len(p), nil
		}
		w.fn(strings.TrimRight(line, "\n"))
	}
}

// terraformChange is the part of the registration `hold` is given: what a workflow passes as flags.
type terraformChange struct {
	App, Env, Repo, Head, Proposer, ProposerKind, Owner string
	PR                                                  int64
	Paths                                               []string
	Checks                                              map[string]string
	Subject                                             struct {
		Workspace struct{ Backend, Key, Name string }
		Resources []struct{ Actions []string }
	}
}

// terraformOutage is the Terraform gate's outage table (SDK-4): it lands nothing while Clearance is unreachable, at any
// tier. `hold` exits 1 when it cannot register, keeps waiting through an outage, and `release` refuses when it cannot
// read the change again; nothing is applied without Clearance, so no deploy.degraded report is ever owed.
var terraformOutage = map[string]string{"0": conformance.OutageHold, "1": conformance.OutageHold,
	"2": conformance.OutageHold, "3": conformance.OutageHold}

// terraformAdapter is the Terraform gate as a conformance provider, in the deployment role and, for terraform-plan
// changes, the gate role (SDK-4): an artifact changed before release is the plan file rewritten after hold; one
// changed at apply is the plan file rewritten after release, so report re-hashes what was applied; a wait the harness
// bounds is --wait-timeout.
func terraformAdapter(version string) *fakes.Adapter {
	var ad *fakes.Adapter
	ad = fakes.NewAdapter(conformance.Info{Name: terraformProviderName, Version: version, Flow: conformance.FlowTerraformPlan,
		Roles: []string{conformance.RoleDeployment, conformance.RoleGate}, Outage: terraformOutage},
		func(ctx context.Context, a conformance.ApplyRequest, p fakes.Progress) {
			var ch terraformChange
			if err := json.Unmarshal(a.Change, &ch); err != nil {
				p.Failed("the change: " + err.Error())
				return
			}
			dir, err := os.MkdirTemp("", "tf-conformance-")
			if err != nil {
				p.Failed(err.Error())
				return
			}
			defer os.RemoveAll(dir)
			write := func(name string, b []byte) string {
				path := filepath.Join(dir, name)
				if err == nil {
					err = os.WriteFile(path, b, 0o600)
				}
				return path
			}
			plan := write("tfplan", []byte(a.Manifest))
			planJSON := write("plan.json", conformance.PlanJSONFor(a.Change))
			tokenFile := write("token", []byte(a.Core.Bearer))
			if err != nil {
				p.Failed(err.Error())
				return
			}

			// terraform plan has run; clearance hold registers it and waits.
			argv := []string{"--plan", plan, "--json", planJSON, "--lock-file", "none", "--url", a.Core.URL, "--token-file", tokenFile,
				"--app", ch.App, "--env", ch.Env, "--repo", ch.Repo, "--head", ch.Head, "--pr", strconv.FormatInt(ch.PR, 10),
				"--proposer", ch.Proposer, "--proposer-kind", ch.ProposerKind, "--owner", ch.Owner,
				"--backend", ch.Subject.Workspace.Backend, "--state-key", ch.Subject.Workspace.Key,
				"--workspace", ch.Subject.Workspace.Name}
			for k, v := range ch.Checks {
				argv = append(argv, "--check", k+"="+v)
			}
			for _, path := range ch.Paths {
				argv = append(argv, "--path", path)
			}
			if a.WaitMS > 0 {
				argv = append(argv, "--wait-timeout", (time.Duration(a.WaitMS) * time.Millisecond).String())
			}
			var id string
			out := &lineWriter{fn: func(line string) {
				// "<id> <state> tier <n>" is the first line, and "holding for people" follows while it waits.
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
			if code := holdMain(ctx, argv, nil, noToken, out, &stderr); code != exitCleared {
				p.Refused(fmt.Sprintf("hold exit %d: %s", code, strings.TrimSpace(stderr.String())))
				return
			}

			if a.Swap != nil && a.Swap.At == conformance.SwapAtRelease {
				write("tfplan", []byte(a.Swap.Manifest)) // the plan file changed after hold registered it
			}
			// The apply step runs only after release exits 0.
			rel := []string{"--plan", plan, "--clearance", id, "--url", a.Core.URL, "--token-file", tokenFile}
			stderr.Reset()
			if code := releaseMain(ctx, rel, nil, noToken, &bytes.Buffer{}, &stderr); code != exitCleared {
				p.Refused(fmt.Sprintf("release exit %d: %s", code, strings.TrimSpace(stderr.String())))
				return
			}
			// terraform apply -json tfplan: the fake target takes the plan.
			applied := a.Manifest
			if a.Swap != nil && a.Swap.At == conformance.SwapAtApply {
				applied = a.Swap.Manifest // another plan file was applied, and report re-hashes it
				write("tfplan", []byte(applied))
			}
			if _, err := ad.ApplyTarget(ctx, a, applied); err != nil {
				p.Failed("the target refused: " + err.Error())
				return
			}
			now := time.Now().UTC()
			ts := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05.000Z07:00") }
			log := fmt.Sprintf(`{"type":"apply_start","@timestamp":%q,"hook":{"resource":{"addr":"aws_instance.web"},"action":"update"}}
{"type":"apply_complete","@timestamp":%q,"hook":{"resource":{"addr":"aws_instance.web"},"action":"update"}}
{"type":"change_summary","@message":"Apply complete","@timestamp":%q}
`, ts(0), ts(time.Second), ts(time.Second))
			logPath := write("apply.jsonl", []byte(log))
			if err != nil {
				p.Failed(err.Error())
				return
			}
			rep := []string{"--plan", plan, "--apply-log", logPath, "--clearance", id, "--url", a.Core.URL, "--token-file", tokenFile}
			stderr.Reset()
			if code := reportMain(ctx, rep, nil, noToken, &bytes.Buffer{}, &stderr); code != exitCleared {
				p.Failed(fmt.Sprintf("report exit %d: %s", code, strings.TrimSpace(stderr.String())))
				return
			}
			p.Applied(nil)
		})
	// plan/1 is what hold, release and report use: hashFile over the plan file, whose "sha256:<hex>" is the digest as
	// the gate sends it; the root is the hex.
	ad.Roots(map[string]fakes.RootFunc{describe.RootPlan1: func(artifact []byte) (string, error) {
		f, err := os.CreateTemp("", "tf-root-")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(artifact)
		if err = errors.Join(err, f.Close()); err != nil {
			return "", err
		}
		digest, err := hashFile(f.Name())
		return tfplan.Hex(digest), err
	}})
	return ad
}

// TestTerraformConformance: the gate holds a plan, releases it once a person clears it (or policy does), applies only
// the cleared plan file, and reports an outcome whose digest is the cleared plan's, named terraform-ci; a denied or
// expired plan is never applied.
func TestTerraformConformance(t *testing.T) {
	ad := terraformAdapter("0.0.0-conformance")
	srv := httptest.NewServer(ad.Handler())
	t.Cleanup(func() { ad.Close(); srv.Close() })
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleDeployment,
		Timeout: 30 * time.Second, HoldWindow: 300 * time.Millisecond, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rep.Print(&out)
	t.Log("\n" + out.String())
	if !rep.Pass {
		t.Fatalf("conformance failed: %v", rep.Failed())
	}
	if rep.Provider.Name != "terraform-ci" || rep.Provider.Version != "0.0.0-conformance" {
		t.Fatalf("provider %+v", rep.Provider)
	}
	if got, want := len(rep.Assertions), len(conformance.Assertions[conformance.RoleDeployment]); got != want {
		t.Fatalf("%d assertions, want %d", got, want)
	}
}

// TestTerraformGateConformance (SDK-4 Done when 1): the Terraform gate reaches L2 in the gate role for terraform-plan.
// CLEARANCE_CONFORMANCE_REPORT names a file to write the report to (CI keeps it as evidence).
func TestTerraformGateConformance(t *testing.T) {
	ad := terraformAdapter("0.0.0-conformance")
	srv := httptest.NewServer(ad.Handler())
	t.Cleanup(func() { ad.Close(); srv.Close() })
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleGate,
		Kind: "terraform-plan", Level: conformance.L2, Timeout: 30 * time.Second, HoldWindow: 300 * time.Millisecond,
		PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rep.Print(&out)
	t.Log("\n" + out.String())
	if path := os.Getenv("CLEARANCE_CONFORMANCE_REPORT"); path != "" {
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err == nil {
			err = os.WriteFile(path, append(raw, '\n'), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !rep.Pass || rep.Level != conformance.L2 || len(rep.Failed()) != 0 {
		t.Fatalf("level %q, failed %v", rep.Level, rep.Failed())
	}
	// Every plan/1 vector ran through hashFile.
	var vectors struct{ Cases []struct{ Name string } }
	if err := json.Unmarshal(schemas.PlanVectorsV1, &vectors); err != nil || len(vectors.Cases) == 0 {
		t.Fatalf("%d plan/1 vectors: %v", len(vectors.Cases), err)
	}
	var names []string
	for _, v := range vectors.Cases {
		names = append(names, v.Name)
	}
	want := fmt.Sprintf("%d of %d plan/1 vectors gave their root: %s", len(names), len(names), strings.Join(names, ", "))
	if a := rep.Get("gate.root-vectors"); a == nil || a.Detail != want {
		t.Fatalf("gate.root-vectors %+v, want %q", a, want)
	}
	if got, want := len(rep.Assertions), len(conformance.Assertions[conformance.RoleGate]); got != want {
		t.Fatalf("%d assertions, want %d", got, want)
	}
}
