package agent_test

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// httpRecords is the world's core with its records sent over HTTP through HTTPCore, as the agent's main wires it.
type httpRecords struct {
	*fakeCore
	h *agent.HTTPCore
}

func (c httpRecords) Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error) {
	return c.h.Record(ctx, req)
}

// SC-5, SC-9: the core answers the agent's deploy.outcome 429 twice (over its records rate) or 503 with Retry-After
// twice (busy), writing nothing, then takes it: the agent waits each Retry-After and the outcome is delivered once.
func TestA429OrA503ThenSuccessDeliversTheOutcomeOnce(t *testing.T) {
	for _, status := range retrytest.Statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			w := newWorld(t)
			core := retrytest.NewStatus(t, status, 2, func(req *client.RecordRequest) (*client.RecordRef, error) { return w.core.Record(bg, req) })
			a, err := agent.New(agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "hangar-prod",
				Environment: "prod", Version: "0.0.0-test", Wait: agent.TestWaitPin, ArgoNamespace: "argocd-apps", Projects: []string{"tenants"},
				StateNS: "clearance-system"}, w.kube, w.feeds, httpRecords{w.core, &agent.HTTPCore{Client: core.Client(t, agent.ProviderName)}},
				w.clock.now, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Load(bg); err != nil {
				t.Fatal(err)
			}
			w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
			tree := hex("c")
			d, _ := stamped(t, "Deployment", "web", "app-a", "web", ch2, tree)
			w.kube.objs["app-a"] = []agent.ObjectDetail{d}
			if err := a.HandleApplication(bg, webApp(succeeded("2026-11-07T12:00:00Z"))); err != nil {
				t.Fatal(err)
			}
			if n := len(w.core.of("deploy.outcome")); n != 1 || core.Posts() != 3 || len(core.Written()) != 1 {
				t.Fatalf("%d outcomes recorded, %d posts, %d written", n, core.Posts(), len(core.Written()))
			}
		})
	}
}
