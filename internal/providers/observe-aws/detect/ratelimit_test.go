package detect

import (
	"context"
	"strconv"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// SC-5, SC-9: the core answers the detector's deploy.exception 429 twice (over its records rate) or 503 with
// Retry-After twice (busy), writing nothing, then takes it: the detector waits each Retry-After and the exception is
// filed once.
func TestA429OrA503ThenSuccessFilesTheExceptionOnce(t *testing.T) {
	for _, status := range retrytest.Statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			d, c := detector(fakePlan{exit: 2, addrs: []string{"aws_security_group.web"}}, nil, nil, fakeEv{})
			core := retrytest.NewStatus(t, status, 2, func(req *client.RecordRequest) (*client.RecordRef, error) { return c.Record(context.Background(), req) })
			d.Core = core.Client(t, ProviderName)
			if err := d.Drift(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(c.reqs) != 1 || c.reqs[0].Kind != "deploy.exception" || core.Posts() != 3 || len(core.Written()) != 1 {
				t.Fatalf("%d filed, %d posts, %d written", len(c.reqs), core.Posts(), len(core.Written()))
			}
		})
	}
}
