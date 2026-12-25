package pg

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Why a session and a task id have a cap: each is an index key, and Postgres refuses the row when a btree entry is over
// about 2700 bytes. The value is random hex, which does not compress to under that.
func TestASessionTooLongForItsIndexIsRefusedByPostgres(t *testing.T) {
	s := open(t, newDB(t))
	b := make([]byte, 8<<10)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	long := hex.EncodeToString(b)
	add := func(ev store.Event) error {
		return s.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, ev, evidence.Core("test"))
			return err
		})
	}
	for _, k := range []string{"session", "task_id"} {
		if err := add(store.Event{"tool": "t", k: long}); err == nil {
			t.Errorf("%s: 16 KiB was stored: the index is gone, or the reason for the cap is", k)
		}
		if err := add(store.Event{"tool": "t", k: long[:evidence.MaxSessionID]}); err != nil {
			t.Errorf("%s at the cap: %v", k, err)
		}
	}
}
