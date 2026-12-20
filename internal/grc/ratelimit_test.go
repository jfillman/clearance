package grc_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jfillman/clearance/internal/grc"
	"github.com/jfillman/clearance/internal/recordretry/retrytest"
)

// SC-5, SC-9: the core answers the push's ledger record 429 twice (over its records rate) or 503 with Retry-After twice
// (busy), writing nothing, then takes it: the ledger waits each Retry-After and the record is written once.
func TestA429OrA503ThenSuccessWritesTheLedgerRecordOnce(t *testing.T) {
	for _, status := range retrytest.Statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			core := retrytest.NewStatus(t, status, 2, nil)
			tok := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tok, []byte("t"), 0o600); err != nil {
				t.Fatal(err)
			}
			l := &grc.Ledger{Core: core.URL, TokenFile: tok, Provider: "clearance-grc", HTTP: http.DefaultClient}
			dup, err := l.Write(context.Background(), grc.Record{Kind: grc.KindPush, Target: "vanta", Result: "pushed", EventID: "vanta:set:1"})
			if err != nil || dup {
				t.Fatalf("dup %v, %v", dup, err)
			}
			if core.Posts() != 3 || len(core.Written()) != 1 {
				t.Fatalf("%d posts, %d written", core.Posts(), len(core.Written()))
			}
		})
	}
}
