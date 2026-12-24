package agent_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// CF-39: an object whose newest write is by a field manager on Config.IgnoreManagers is not an exception; by any other
// manager it is. The skip is counted in the scan's log line, so it is not silent.
func TestExceptionScanIgnoresListedFieldManagers(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	mk := func(name, mgr string) agent.ObjectDetail {
		return agent.ObjectDetail{Object: agent.Object{APIVersion: "v1", Kind: "ConfigMap", Namespace: "app-a", Name: name, Manager: mgr}}
	}
	w.kube.objs["app-a"] = []agent.ObjectDetail{
		mk("platform-a", "pull-secrets-controller"),
		mk("platform-b", "service-ca-operator"),
		mk("by-hand", "kubectl"),
		mk("no-manager", ""),
	}
	var logs bytes.Buffer
	cfg := agent.Config{Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		IgnoreManagers: []string{"pull-secrets-controller", "service-ca-operator"}}
	a, err := agent.New(cfg, w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.MultiWriter(&logs), nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.core.windows = nil
	if err := a.ScanExceptions(bg); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range w.core.of("deploy.exception") {
		for _, o := range r.Record.Exception["objects"].([]map[string]any) {
			got[o["name"].(string)] = true
		}
	}
	if len(got) != 2 || !got["by-hand"] || !got["no-manager"] {
		t.Errorf("exceptions %v, want by-hand and no-manager only", got)
	}
	if !strings.Contains(logs.String(), "skipped objects written by ignored field managers") || !strings.Contains(logs.String(), "objects=2") {
		t.Errorf("the scan's log does not count the ignored writes:\n%s", logs.String())
	}

	// Default empty: the same objects are all reported.
	w2 := newWorld(t)
	w2.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w2.kube.objs["app-a"] = w.kube.objs["app-a"]
	w2.core.windows = nil
	if err := w2.a.ScanExceptions(bg); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range w2.core.of("deploy.exception") {
		n += len(r.Record.Exception["objects"].([]map[string]any))
	}
	if n != 4 {
		t.Errorf("with no ignored managers %d objects reported, want 4", n)
	}
}

// A listed manager skips only an unstamped object: a stamped object whose stamp no grant lists is still reported, so a
// client-set field manager name cannot hide a gated object.
func TestExceptionScanIgnoredManagerDoesNotSkipStampedObjects(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	w.kube.objs["app-a"] = []agent.ObjectDetail{{
		Object: agent.Object{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "app-a", Name: "web", Manager: "service-ca-operator",
			Annotations: map[string]string{agent.AnnRendered: "sha256:" + strings.Repeat("ab", 32)}}}}
	cfg := agent.Config{Cluster: "hangar-prod", Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin,
		ArgoNamespace: "argocd-apps", Projects: []string{"tenants"}, StateNS: "clearance-system",
		IgnoreManagers: []string{"service-ca-operator"}}
	a, err := agent.New(cfg, w.kube, w.feeds, w.core, w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.core.windows = nil
	if err := a.ScanExceptions(bg); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range w.core.of("deploy.exception") {
		n += len(r.Record.Exception["objects"].([]map[string]any))
	}
	if n != 1 {
		t.Errorf("%d objects reported, want the stamped object with an unlisted stamp", n)
	}
}
