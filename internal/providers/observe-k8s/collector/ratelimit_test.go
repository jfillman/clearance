package collector

import (
	"context"
	"strconv"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// SC-5, SC-9: the core answers the collector's observation 429 twice (over its records rate) or 503 with Retry-After
// twice (busy), writing nothing, then takes it. Over HTTP through HTTPCore, as main wires it: the collector waits each
// Retry-After, the event stays in its queue until it is posted, and the observation and its assessment are each
// delivered once.
func TestA429OrA503ThenSuccessDeliversTheObservationOnce(t *testing.T) {
	for _, status := range retrytest.Statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var core *retrytest.Core
			r := newRig(t, func(_ *Config, d *Deps) {
				fake := d.Core.(*fakeCore)
				core = retrytest.NewStatus(t, status, 2, func(req *client.RecordRequest) (*client.RecordRef, error) {
					return fake.Record(context.Background(), req)
				})
				d.Core = &agent.HTTPCore{Client: core.Client(t, ProviderName)}
			})
			r.push(auditEv(human, "kubectl/v1.36.0", "update", "configmaps", "shop", "x", 200, map[string]any{"responseObject": configMap("shop", "x", "5", nil)}))
			if n := r.drain(); n != 1 {
				t.Fatalf("handled %d", n)
			}
			if obs, as := r.core.kind("observation"), r.core.kind("assessment"); len(obs) != 1 || len(as) != 1 {
				t.Fatalf("%d observations, %d assessments", len(obs), len(as))
			}
			if core.Posts() != 4 || len(core.Written()) != 2 {
				t.Fatalf("%d posts, %d written: want the two refusals and each record once", core.Posts(), len(core.Written()))
			}
			if st := r.q.Stats(); st.Pending != 0 {
				t.Fatalf("pending %d after the post", st.Pending)
			}
		})
	}
}
