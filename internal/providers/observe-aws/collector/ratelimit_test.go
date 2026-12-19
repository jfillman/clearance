package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// SC-5: the core answers the collector's first record 429 twice (over its records rate, nothing written), then takes it.
// Over HTTP through the Go client, as main wires it: the collector waits each Retry-After and every record of the change
// is delivered once.
func TestA429ThenSuccessDeliversEachRecordOnce(t *testing.T) {
	r := newRig(t)
	core := retrytest.New(t, 2, func(req *client.RecordRequest) (*client.RecordRef, error) {
		return r.co.Record(context.Background(), req)
	})
	r.c.Core = core.Client(t, ProviderName)
	r.ingest(consoleSG("ev-console", t0).envelope(), t0)
	r.ingest(sgConfig(t0.Add(30*time.Second), "ev-console").envelope(), t0)
	r.settle()
	if got := strings.Join(r.co.kinds(), ","); got != "observation,assessment,resolution" {
		t.Fatalf("records %s", got)
	}
	if core.Posts() != 5 || len(core.Written()) != 3 {
		t.Fatalf("%d posts, %d written: want the two refusals and each record once", core.Posts(), len(core.Written()))
	}
}
