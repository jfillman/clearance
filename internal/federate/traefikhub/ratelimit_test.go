package traefikhub_test

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jfillman/clearance/internal/federate/traefikhub"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// SC-5, SC-9: the core answers the adapter's first record 429 twice (over its records rate) or 503 with Retry-After
// twice (busy), writing nothing, then takes it: the adapter waits each Retry-After, every record is delivered once and
// marked in the state once.
func TestA429OrA503ThenSuccessDeliversEachRecordOnce(t *testing.T) {
	for _, status := range retrytest.Statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			recs, _, err := traefikhub.Ingest(open(t, "published-hub.log"), open(t, "published-access.log"), traefikhub.Options{})
			if err != nil || len(recs) == 0 {
				t.Fatalf("%d records, %v", len(recs), err)
			}
			core := retrytest.NewStatus(t, status, 2, nil)
			state, closer, err := traefikhub.OpenState(filepath.Join(t.TempDir(), "state"))
			if err != nil {
				t.Fatal(err)
			}
			defer closer.Close()
			st, err := traefikhub.PostCounted(context.Background(), core.Client(t, "traefik-hub"), recs, state)
			if err != nil {
				t.Fatal(err)
			}
			if st.Posted != len(recs) || len(core.Written()) != len(recs) || core.Posts() != len(recs)+2 {
				t.Fatalf("posted %d of %d, %d written, %d posts", st.Posted, len(recs), len(core.Written()), core.Posts())
			}
			// Sent again, nothing is posted: each was marked once delivered.
			if st, err := traefikhub.PostCounted(context.Background(), core.Client(t, "traefik-hub"), recs, state); err != nil || st.Posted != 0 {
				t.Fatalf("a second run posted %d (%v)", st.Posted, err)
			}
		})
	}
}
