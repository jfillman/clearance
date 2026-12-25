package main

// `clearance conformance` loads kind packs from the core's own variables (CLEARANCE_KIND_PACKS and its companions),
// so a gate of a pack kind is tested from a shell.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
)

// setPackEnv sets every variable the command reads for packs, so none comes from the shell that runs the test.
func setPackEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	for _, k := range []string{"CLEARANCE_KIND_PACKS", "CLEARANCE_KIND_SIGNERS", "CLEARANCE_KIND_TRUSTED_ROOT",
		"CLEARANCE_BUNDLE_SOURCES", "CLEARANCE_BUNDLE_SOURCE_WAIT"} {
		t.Setenv(k, vars[k])
	}
}

func keySigners(publicKeyFile string) string {
	return `[{"publicKeyFile": ` + strconv.Quote(publicKeyFile) + `}]`
}

func TestConformanceCommandLoadsKindPacks(t *testing.T) {
	for _, ex := range gateExamples {
		for _, role := range []string{conformance.RoleGate, conformance.RoleDeployment} {
			t.Run(ex.name+"/"+role, func(t *testing.T) {
				cfg := examplePack(t, ex.name)
				setPackEnv(t, map[string]string{"CLEARANCE_KIND_PACKS": cfg.Entries[0],
					"CLEARANCE_KIND_SIGNERS": keySigners(cfg.Signers[0].PublicKeyFile)})
				ad := gateAdapter(t, ex, "0.0.0-conformance")
				srv := httptest.NewServer(ad.Handler())
				t.Cleanup(func() { ad.Close(); srv.Close() })
				report := filepath.Join(t.TempDir(), "report.json")
				args := []string{"conformance", "--provider", srv.URL, "--role", role, "--timeout", "30s",
					"--hold-window", "300ms", "--poll-interval", "20ms", "--report", report}
				if role == conformance.RoleGate {
					args = append(args, "--kind", ex.kind, "--level", "L1")
				}
				var out, errb bytes.Buffer
				if code := cli.Main(context.Background(), args, &out, &errb); code != 0 {
					t.Fatalf("exit %d, want 0\n%s%s", code, out.String(), errb.String())
				}
				raw, err := os.ReadFile(report)
				if err != nil {
					t.Fatal(err)
				}
				var rep conformance.Report
				if err := json.Unmarshal(raw, &rep); err != nil {
					t.Fatal(err)
				}
				if !rep.Pass || len(rep.Assertions) != len(conformance.Assertions[role]) {
					t.Fatalf("pass %v, %d assertions:\n%s", rep.Pass, len(rep.Assertions), out.String())
				}
				if role == conformance.RoleGate && (!rep.Level.AtLeast(conformance.L1) || rep.Kind != ex.kind) {
					t.Fatalf("level %q, kind %q", rep.Level, rep.Kind)
				}
			})
		}
	}
}

func TestConformanceCommandRefusesKindPackSettings(t *testing.T) {
	key, other := kindstest.NewKey(t), kindstest.NewKey(t)
	dir := t.TempDir()
	pack := kindstest.Pack(t)
	good := kindstest.WritePack(t, dir, "good.json", pack, key.Sign(t, pack))
	unsigned := kindstest.WritePack(t, dir, "unsigned.json", pack, nil)
	unlisted := kindstest.WritePack(t, dir, "unlisted.json", pack, other.Sign(t, pack))
	signers := keySigners(kindstest.Write(t, dir, "signer.pem", key.PEM))
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()

	// A case that is refused before the run never calls the provider.
	var calls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(provider.Close)

	vars := func(packs string) map[string]string {
		return map[string]string{"CLEARANCE_KIND_PACKS": packs, "CLEARANCE_KIND_SIGNERS": signers}
	}
	for _, tc := range []struct {
		name string
		vars map[string]string
		kind string
		want []string
	}{
		{"no packs set", nil, kindstest.KindName,
			[]string{"CLEARANCE_KIND_PACKS", "CLEARANCE_KIND_SIGNERS", strconv.Quote(kindstest.KindName)}},
		{"a pack with no bundle", vars(unsigned), kindstest.KindName, []string{"unsigned.json", "unsigned"}},
		{"a pack signed by an unlisted key", vars(unlisted), kindstest.KindName, []string{"no listed signer"}},
		{"packs without signers", map[string]string{"CLEARANCE_KIND_PACKS": good}, kindstest.KindName,
			[]string{"CLEARANCE_KIND_PACKS needs CLEARANCE_KIND_SIGNERS"}},
		{"a kind in no loaded pack", vars(good), "com.example.other",
			[]string{`no pack the run loads has kind "com.example.other"`, kindstest.KindName}},
		{"a source that does not answer", map[string]string{"CLEARANCE_KIND_PACKS": "source:kinds",
			"CLEARANCE_KIND_SIGNERS": signers, "CLEARANCE_BUNDLE_SOURCE_WAIT": "0s",
			"CLEARANCE_BUNDLE_SOURCES": `{"kinds": {"url": "` + down.URL + `/pack.json"}}`}, kindstest.KindName,
			[]string{strconv.Quote(kindstest.KindName), "did not answer: source:kinds"}},
		{"a bad setting", map[string]string{"CLEARANCE_BUNDLE_SOURCES": "{"}, "manifest-tree",
			[]string{"CLEARANCE_BUNDLE_SOURCES:"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setPackEnv(t, tc.vars)
			calls.Store(0)
			report := filepath.Join(t.TempDir(), "report.json")
			var out, errb bytes.Buffer
			code := cli.Main(context.Background(), []string{"conformance", "--provider", provider.URL, "--role", "gate",
				"--kind", tc.kind, "--report", report}, &out, &errb)
			if code != 2 {
				t.Fatalf("exit %d, want 2\n%s%s", code, out.String(), errb.String())
			}
			t.Log(errb.String())
			for _, s := range tc.want {
				if !strings.Contains(errb.String(), s) {
					t.Errorf("stderr does not say %q:\n%s", s, errb.String())
				}
			}
			if out.Len() > 0 || calls.Load() != 0 {
				t.Errorf("an assertion ran: %d calls to the provider, stdout %q", calls.Load(), out.String())
			}
			if _, err := os.Stat(report); !os.IsNotExist(err) {
				t.Errorf("a report was written: %v", err)
			}
		})
	}
}

// The deployment role loads the packs when it starts its core, so a refused pack ends the run there; the runtime role
// reads none of the variables.
func TestConformanceCommandKindPacksByRole(t *testing.T) {
	dir := t.TempDir()
	unsigned := kindstest.WritePack(t, dir, "unsigned.json", kindstest.Pack(t), nil)
	signers := keySigners(kindstest.Write(t, dir, "signer.pem", kindstest.NewKey(t).PEM))

	t.Run("deployment refuses an unsigned pack", func(t *testing.T) {
		setPackEnv(t, map[string]string{"CLEARANCE_KIND_PACKS": unsigned, "CLEARANCE_KIND_SIGNERS": signers})
		ad := gateAdapter(t, gateExamples[0], "0.0.0-conformance")
		srv := httptest.NewServer(ad.Handler())
		t.Cleanup(func() { ad.Close(); srv.Close() })
		var out, errb bytes.Buffer
		code := cli.Main(context.Background(), []string{"conformance", "--provider", srv.URL, "--role", "deployment"}, &out, &errb)
		if code != 2 || out.Len() > 0 || !strings.Contains(errb.String(), "unsigned") {
			t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
		}
		t.Log(errb.String())
	})
	t.Run("runtime reads none", func(t *testing.T) {
		setPackEnv(t, map[string]string{"CLEARANCE_KIND_PACKS": unsigned, "CLEARANCE_BUNDLE_SOURCES": "{"})
		srv := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(srv.Close)
		var out, errb bytes.Buffer
		code := cli.Main(context.Background(), []string{"conformance", "--provider", srv.URL, "--role", "runtime"}, &out, &errb)
		if code != 1 || !strings.Contains(out.String(), "FAIL control.info") {
			t.Fatalf("exit %d, want the run to reach the provider\n%s%s", code, out.String(), errb.String())
		}
	})
}
